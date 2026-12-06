//! One HTTP publication owner. Downloaded bytes stay durable while the host
//! runs optional hooks or a filesystem temporarily refuses the final name.
//! The download driver waits here without occupying a payload admission slot.
use super::TaskNotice;
use super::http_task::{HttpLive, HttpPersistConfig, HttpTaskRun, PersistJournal};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use taiji_http::error::HttpError;
use taiji_http::finalize::{FinalizeOutcome, Finalizer, RenameIntent, RenameJournal};
use taiji_http::naming::IncompleteSuffix;
use taiji_http::partfile::HandlesClosed;
use taiji_store::persist::{
    HttpTaskRow, HttpTaskSnapshot, PersistHandle, PersistOutcome, TaskPhase,
};
use tokio::sync::Notify;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PublicationPhase {
    Ready,
    Publishing,
    Published,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PublicationRecord {
    pub intent: RenameIntent,
    pub phase: PublicationPhase,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Default)]
pub(super) struct OutputControl {
    record: Mutex<Option<PublicationRecord>>,
    pub changed: Notify,
    pub io_gate: Arc<tokio::sync::Mutex<()>>,
}
impl OutputControl {
    pub fn record(&self) -> Option<PublicationRecord> {
        crate::lock(&self.record).clone()
    }
    pub fn set(&self, record: PublicationRecord) {
        *crate::lock(&self.record) = Some(record);
    }
    pub fn request(&self, target: PathBuf, external: bool) -> Result<PublicationRecord, String> {
        let mut record = self.record().ok_or("HTTP data is not ready")?;
        if record.phase == PublicationPhase::Ready {
            record.intent.final_path = target;
            record.phase = PublicationPhase::Publishing;
            record.external = external;
            record.error = None;
        }
        Ok(record)
    }
}

pub(super) async fn store(
    run: &HttpTaskRun,
    mirror: &Arc<Mutex<HttpTaskRow>>,
    record: &PublicationRecord,
) -> Result<(), HttpError> {
    let row = {
        let mut row = crate::lock(mirror).clone();
        let mut cfg = HttpPersistConfig::from_json(&row.config_json);
        cfg.publication = Some(record.clone());
        cfg.rename_pending = record.phase != PublicationPhase::Published;
        row.config_json = cfg.to_json();
        row.total_done = record.intent.expected_len as i64;
        row.state = if record.phase == PublicationPhase::Published {
            TaskPhase::Done
        } else {
            TaskPhase::Finalizing
        }
        .as_v1_str()
        .into();
        row.updated_at = super::now_epoch();
        if record.phase == PublicationPhase::Published {
            if let Some(parent) = record.intent.final_path.parent() {
                row.dir = parent.display().to_string();
            }
            row.out = record
                .intent
                .final_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
        }
        row.clone()
    };
    if let Some(persist) = &run.persist {
        persist
            .upsert_http_task(row.clone())
            .await
            .map_err(|error| HttpError::Disk(error.to_string()))?;
    }
    *crate::lock(mirror) = row;
    Ok(())
}

/// Rows written before HTTP publication existed recorded a pending
/// rename as `done` + `rename_pending=true`, with no record. The startup
/// read loads the active word set only, so such a row would surface as
/// an ordinary completed task with its data still in the `.part`. Adopt
/// it: rebuild the record from the row and move it to `finalizing` in
/// the same write — the restore path drives it from there. Returns the
/// adopted gids: an adopted row re-entered the active set, so the caller
/// reads it back.
///
/// `active` is the active set as just loaded: a legacy row whose output
/// paths are in use by an active task — or by a legacy row adopted just
/// before it — is left alone. Its `.part` is then that task's live file,
/// not the legacy task's data.
pub(super) async fn adopt_pending_renames(
    persist: &PersistHandle,
    active: &[HttpTaskSnapshot],
) -> Vec<String> {
    let rows = match persist.load_http_pending_rename_rows().await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(target: "taiji::core::session", %error,
                "startup read of pending-rename rows failed (rows left as they are)");
            return Vec::new();
        }
    };
    // Nothing to adopt: no path is resolved, no file is looked at.
    if rows.is_empty() {
        return Vec::new();
    }
    let mut taken: Vec<OutputPaths> = Vec::new();
    for snap in active {
        let cfg = HttpPersistConfig::from_json(&snap.row.config_json);
        let suffix = IncompleteSuffix::restore_from_config(
            Some(&cfg.incomplete_suffix),
            &IncompleteSuffix::default(),
        )
        .map(|s| s.as_str().to_string())
        .unwrap_or(cfg.incomplete_suffix);
        if let Some(paths) = output_paths(&snap.row.dir, &snap.row.out, &suffix).await {
            taken.push(paths);
        }
        // A storage move the restart finds in flight: the file may sit in
        // the row's directory or already in the target one.
        if let Some(pending) = &cfg.move_pending {
            if let Some(paths) = output_paths(&pending.to_dir, &snap.row.out, &suffix).await {
                taken.push(paths);
            }
        }
    }
    let mut adopted = Vec::new();
    for row in rows {
        let Some(record) = legacy_record(&row, &taken).await else {
            continue;
        };
        let adopted_paths = OutputPaths::new(
            record.intent.part_path.clone(),
            record.intent.final_path.clone(),
        )
        .await;
        let payload = {
            let mut cfg = HttpPersistConfig::from_json(&row.config_json);
            cfg.publication = Some(record);
            cfg.to_json()
        };
        let gid = row.gid.clone();
        match persist
            .reopen_http_task_with(&gid, TaskPhase::Finalizing.as_v1_str(), &payload)
            .await
        {
            Ok(PersistOutcome::Written) => {
                tracing::info!(target: "taiji::core::session", gid = %gid,
                    "pre-publication pending-rename row adopted (finalizing)");
                taken.push(adopted_paths);
                adopted.push(gid);
            }
            Ok(_) => {
                tracing::warn!(target: "taiji::core::session", gid = %gid,
                    "pending-rename row is no longer terminal; left as it is");
            }
            Err(error) => {
                tracing::warn!(target: "taiji::core::session", gid = %gid, %error,
                    "pending-rename row adoption write failed; retried at the next start");
            }
        }
    }
    adopted
}

/// The two paths a publication touches, each next to the key it is
/// compared by: the canonical path where it exists (one output reached
/// through a symlinked or differently spelled directory is still
/// recognised), the path as written where it does not.
#[derive(Clone)]
struct OutputPaths {
    part: PathBuf,
    final_path: PathBuf,
    key_part: PathBuf,
    key_final: PathBuf,
}

impl OutputPaths {
    async fn new(part: PathBuf, final_path: PathBuf) -> OutputPaths {
        let key_part = path_key(&part).await;
        let key_final = path_key(&final_path).await;
        OutputPaths {
            part,
            final_path,
            key_part,
            key_final,
        }
    }

    /// Either of one output's two paths being either of the other's.
    /// Across kinds too: an output name may end with the suffix, which
    /// puts one task's final file where another's `.part` goes.
    fn shares_a_path_with(&self, other: &OutputPaths) -> bool {
        self.keys().iter().any(|key| other.keys().contains(key))
    }

    fn keys(&self) -> [&PathBuf; 2] {
        [&self.key_part, &self.key_final]
    }
}

async fn path_key(path: &std::path::Path) -> PathBuf {
    let path = taiji_io::winpath::to_fs_path(path);
    if let Ok(key) = tokio::fs::canonicalize(&*path).await {
        return key;
    }
    // Not there yet (the usual case for a final path): its directory
    // still can be.
    if let Some(dir) = path.parent() {
        if let Ok(dir) = tokio::fs::canonicalize(dir).await {
            if let Some(name) = path.file_name() {
                return dir.join(name);
            }
        }
    }
    path.to_path_buf()
}

/// `<dir>/<out>` and the same with the incomplete suffix; None for a row
/// that names no output.
async fn output_paths(dir: &str, out: &str, suffix: &str) -> Option<OutputPaths> {
    if dir.is_empty() || out.is_empty() {
        return None;
    }
    let final_path = PathBuf::from(dir).join(out);
    let mut os = final_path.clone().into_os_string();
    os.push(suffix);
    Some(OutputPaths::new(PathBuf::from(os), final_path).await)
}

/// The record for a pre-publication pending-rename row, or None when the
/// row had better stay as it is.
///
/// The row is the authority. Its paths name the two files; its recorded
/// length says what they must measure up to — v0.2.0 wrote
/// `total_done = total_len` at the completion close-out of its range
/// paths (the block grid and the small-batch drive). The disk has to
/// agree with the row: the `.part` with exactly that length (the rename
/// never landed), or no `.part` and a final file of that length (the
/// rename landed and the flag was never cleared). The degraded
/// single-connection path of v0.2.0 closed out with no length; for those
/// rows (0 on record) the `.part` is the only evidence, and only while
/// it exists — a bare final file could be anybody's. And a `.part` must
/// not be newer than the row: the data was on disk before the close-out
/// wrote the row, and a file modified since — a re-added download's
/// leftover, anybody's file — is not what the row describes. The length
/// alone cannot tell those apart (`.part` files are preallocated to the
/// full length), hence the age rule for the shapes that rename. A final
/// file already in place is only confirmed, nothing moves, so its age is
/// not held against it. The age rule costs the adoption where the
/// storage stamps files with a clock of its own (some network file
/// systems): the row is then left as it is, and the warn names both
/// stamps. Anything else is not adopted either: a file of another
/// length, a non-regular file, or an output another task uses is left
/// where it is.
async fn legacy_record(row: &HttpTaskRow, taken: &[OutputPaths]) -> Option<PublicationRecord> {
    let cfg = HttpPersistConfig::from_json(&row.config_json);
    if cfg.publication.is_some() {
        return None;
    }
    if !cfg.rename_pending {
        // The store matched the pending flag as text, the payload did
        // not parse into it: the row is not understood here.
        tracing::warn!(target: "taiji::core::session", gid = %row.gid,
            "pending-rename row: config payload does not parse; left as it is");
        return None;
    }
    let suffix = match IncompleteSuffix::restore_from_config(
        Some(&cfg.incomplete_suffix),
        &IncompleteSuffix::default(),
    ) {
        Ok(suffix) => suffix,
        Err(error) => {
            tracing::warn!(target: "taiji::core::session", gid = %row.gid, %error,
                "pending-rename row: incomplete suffix is not valid; left as it is");
            return None;
        }
    };
    let Some(paths) = output_paths(&row.dir, &row.out, suffix.as_str()).await else {
        tracing::warn!(target: "taiji::core::session", gid = %row.gid,
            "pending-rename row names no output; left as it is");
        return None;
    };
    if taken.iter().any(|t| paths.shares_a_path_with(t)) {
        tracing::warn!(target: "taiji::core::session", gid = %row.gid,
            path = %paths.final_path.display(),
            "pending-rename row: its output is taken by another task; left as it is");
        return None;
    }
    let recorded = match u64::try_from(row.total_done) {
        Ok(0) => None,
        Ok(len) => Some(len),
        Err(_) => {
            tracing::warn!(target: "taiji::core::session", gid = %row.gid,
                recorded = row.total_done,
                "pending-rename row: no usable length; left as it is");
            return None;
        }
    };
    let (part, final_file) = (
        file_facts(&paths.part).await,
        file_facts(&paths.final_path).await,
    );
    let (expected_len, shape, renames, file) = match (recorded, part.as_ref(), final_file.as_ref())
    {
        (Some(len), Some(file), _) if file.len == len => {
            (len, "the rename never landed", true, file)
        }
        (Some(len), None, Some(file)) if file.len == len => {
            (len, "the rename landed, flag not cleared", false, file)
        }
        (None, Some(file), _) => (
            file.len,
            "no length on record: the temporary file as it is",
            true,
            file,
        ),
        (recorded, found_part, found_final) => {
            tracing::warn!(target: "taiji::core::session", gid = %row.gid,
                part = ?found_part, final = ?found_final, recorded = ?recorded,
                "pending-rename row: no file this row can vouch for; left as it is");
            return None;
        }
    };
    if renames && !file.not_newer_than(row.updated_at) {
        tracing::warn!(target: "taiji::core::session", gid = %row.gid,
            modified = ?file.modified, row = row.updated_at,
            "pending-rename row: the temporary file is newer than the row; left as it is");
        return None;
    }
    tracing::info!(target: "taiji::core::session", gid = %row.gid, shape,
        "pending-rename row: data found for the row");
    Some(PublicationRecord {
        intent: RenameIntent {
            gid: row.gid.clone(),
            part_path: paths.part,
            final_path: paths.final_path,
            expected_len,
            // Minted by the finalizer's own prepare step.
            reservation_token: String::new(),
            // The rule every publication follows ([`finish`]): imported
            // data meeting an occupied target is a conflict, never a
            // silent rename; anything else takes a numbered name.
            auto_rename: !cfg.imported_progress || cfg.host_finalize,
        },
        phase: PublicationPhase::Publishing,
        external: false,
        error: None,
    })
}

/// What one of the row's two paths holds on disk.
#[derive(Debug)]
struct FileFacts {
    len: u64,
    /// `None` where the platform cannot tell.
    modified: Option<std::time::SystemTime>,
}

/// How much later than the row a file may look: both stamps are whole
/// seconds taken from one clock at two moments close together.
const ROW_TIME_SLACK_SECS: i64 = 2;

impl FileFacts {
    /// The file was last written no later than the row (within the
    /// slack). A modification time that cannot be read is no evidence
    /// either way.
    fn not_newer_than(&self, row_updated_at: i64) -> bool {
        let Some(modified) = self.modified else {
            return true;
        };
        let secs = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(i64::MIN, |since| since.as_secs() as i64);
        secs <= row_updated_at.saturating_add(ROW_TIME_SLACK_SECS)
    }
}

/// A regular file's length and modification time. A symlink or any other
/// non-regular entry does not count: the finalizer's own probe rejects
/// those, and an adopted row has to be able to close out.
async fn file_facts(path: &std::path::Path) -> Option<FileFacts> {
    let meta = tokio::fs::symlink_metadata(taiji_io::winpath::to_fs_path(path))
        .await
        .ok()?;
    meta.is_file().then(|| FileFacts {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

pub(super) async fn finish(
    run: &HttpTaskRun,
    live: &Arc<HttpLive>,
    mirror: &Arc<Mutex<HttpTaskRow>>,
    proposed: RenameIntent,
    mut closed: Option<HandlesClosed>,
) -> Result<Option<PathBuf>, HttpError> {
    let cfg = HttpPersistConfig::from_json(&crate::lock(mirror).config_json);
    let journal = Arc::new(PersistJournal::new(run.persist.clone(), mirror.clone()));
    let finalizer = Finalizer::new(journal.clone());
    let mut record = match live.output.record().or(cfg.publication) {
        Some(record) => record,
        None => {
            let mut intent = finalizer.prepare_intent(&proposed);
            intent.auto_rename = !cfg.imported_progress || cfg.host_finalize;
            PublicationRecord {
                intent,
                phase: if cfg.host_finalize {
                    PublicationPhase::Ready
                } else {
                    PublicationPhase::Publishing
                },
                external: false,
                error: None,
            }
        }
    };
    live.host_controlled
        .store(cfg.host_finalize, Ordering::Relaxed);
    live.total_len
        .store(record.intent.expected_len, Ordering::Relaxed);
    live.done_bytes
        .store(record.intent.expected_len, Ordering::Relaxed);
    live.rate.store(0, Ordering::Relaxed);
    live.connections.store(0, Ordering::Relaxed);
    live.extents_active.store(0, Ordering::Relaxed);
    live.rename_pending.store(
        record.phase != PublicationPhase::Published,
        Ordering::Relaxed,
    );
    *crate::lock(&live.out_path) = record.intent.part_path.display().to_string();
    store(run, mirror, &record).await?;
    live.output.set(record.clone());
    if let Some(notices) = &run.notices {
        let _ = notices
            .send(TaskNotice::HttpFinalizing {
                gid: run.gid,
                host_ready: record.phase == PublicationPhase::Ready,
            })
            .await;
    }
    loop {
        if run.token.is_cancelled() {
            return Ok(None);
        }
        if let Some(request) = live.output.record() {
            record = request;
        }
        if record.phase == PublicationPhase::Published {
            return Ok(Some(record.intent.final_path));
        }
        if record.phase == PublicationPhase::Publishing {
            let _io = live.output.io_gate.lock().await;
            if run.token.is_cancelled() {
                return Ok(None);
            }
            // A request is journaled before publication. Retrying an accepted
            // request after restart must never restart the HTTP transfer.
            store(run, mirror, &record).await?;
            let result = if record.external {
                // Only the authenticated embedding host uses this acknowledgement
                // after its optional replacement/move transaction has committed.
                let path = record.intent.final_path.clone();
                tokio::task::spawn_blocking(move || {
                    std::fs::metadata(taiji_io::winpath::to_fs_path(&path))
                })
                .await
                .map_err(|error| HttpError::Disk(error.to_string()))?
                .map(|_| FinalizeOutcome::Completed {
                    final_path: record.intent.final_path.clone(),
                })
                .map_err(|error| HttpError::Disk(error.to_string()))
            } else if let Some(handles) = closed.take() {
                finalizer.finalize(&record.intent, handles).await
            } else {
                finalizer.resume(&record.intent).await
            };
            match result {
                Ok(FinalizeOutcome::Completed { final_path }) => {
                    record.intent.final_path = final_path.clone();
                    record.phase = PublicationPhase::Published;
                    record.error = None;
                    store(run, mirror, &record).await?;
                    live.output.set(record.clone());
                    *crate::lock(&live.out_path) = final_path.display().to_string();
                    live.rename_pending.store(false, Ordering::Relaxed);
                    taiji_http::partfile::release_part_claim(&record.intent.part_path);
                    taiji_http::partfile::release_all_final_claims(&record.intent.gid);
                    return Ok(Some(final_path));
                }
                Ok(FinalizeOutcome::RenamePending {
                    final_path,
                    last_error,
                }) => {
                    record.intent.final_path = final_path;
                    record.error = Some(last_error);
                }
                Err(error) => {
                    record.error = Some(error.to_string());
                }
            }
            // The finalizer may have selected another name; its persisted
            // receipt contains the actual target and reservation nonce.
            if let Some(intent) = journal.load_pending().await?.into_iter().next() {
                record.intent = intent;
            }
            store(run, mirror, &record).await?;
            live.output.set(record.clone());
        }
        tokio::select! {
            _ = run.token.cancelled() => return Ok(None),
            _ = live.output.changed.notified() => {},
            _ = tokio::time::sleep(Duration::from_secs(3)), if record.phase == PublicationPhase::Publishing => {},
        }
    }
}

pub(super) struct CompletedData {
    pub source: PathBuf,
    pub target: PathBuf,
    pub len: u64,
    pub closed: HandlesClosed,
    pub last_modified: Option<String>,
}

pub(super) async fn complete_download(
    run: &HttpTaskRun,
    live: &Arc<HttpLive>,
    mirror: &Arc<Mutex<HttpTaskRow>>,
    pause: &Arc<std::sync::atomic::AtomicBool>,
    data: CompletedData,
) -> super::http_task::DriveStop {
    let intent = RenameIntent::new(run.gid.to_string(), data.source, data.target, data.len);
    let result = finish(run, live, mirror, intent, Some(data.closed)).await;
    terminal_result(
        run,
        live,
        mirror,
        pause,
        result,
        data.len,
        data.last_modified,
    )
    .await
}

pub(super) async fn resume_download(
    run: &HttpTaskRun,
    live: &Arc<HttpLive>,
    mirror: &Arc<Mutex<HttpTaskRow>>,
    pause: &Arc<std::sync::atomic::AtomicBool>,
    record: PublicationRecord,
) -> super::http_task::DriveStop {
    let len = record.intent.expected_len;
    let result = finish(run, live, mirror, record.intent, None).await;
    terminal_result(run, live, mirror, pause, result, len, None).await
}

async fn terminal_result(
    run: &HttpTaskRun,
    live: &Arc<HttpLive>,
    mirror: &Arc<Mutex<HttpTaskRow>>,
    pause: &Arc<std::sync::atomic::AtomicBool>,
    result: Result<Option<PathBuf>, HttpError>,
    len: u64,
    last_modified: Option<String>,
) -> super::http_task::DriveStop {
    match result {
        Ok(Some(path)) => {
            let cfg = HttpPersistConfig::from_json(&crate::lock(mirror).config_json);
            if cfg.remote_time && !live.output.record().is_some_and(|r| r.external) {
                if let Some(value) = last_modified {
                    if let Err(error) =
                        taiji_http::remotetime::apply_remote_mtime(&path, &value).await
                    {
                        tracing::warn!(%error,"published file remote timestamp could not be set");
                    }
                }
            }
            super::http_task::DriveStop::Done {
                total_len: len,
                completed_len: len,
            }
        }
        // Cancel and failure both leave the publication unresolved: the
        // claims of the record go first (one arm, so the two exits
        // cannot drift apart).
        unresolved @ (Ok(None) | Err(_)) => {
            release_unresolved_claims(live.output.record());
            match unresolved {
                Ok(_) => super::http_task::cancelled_row(run, mirror, pause).await,
                Err(error) => {
                    super::http_task::fail(
                        run.persist.as_ref(),
                        mirror,
                        crate::session::view::EngineFailure::of_http_error(&error),
                        error.to_string(),
                    )
                    .await
                }
            }
        }
    }
}

/// The exits that leave a publication unresolved (cancel, failure) own
/// the release: after the renamePending handover
/// ([`HandlesClosed::hold_for_pending`]) no Drop is left to release the
/// `.part` claim, and a finished driver owns no output path. Idempotent —
/// an exit before the handover runs, the credential's own Drop releases
/// the `.part` claim too.
fn release_unresolved_claims(record: Option<PublicationRecord>) {
    let Some(record) = record else {
        return;
    };
    taiji_http::partfile::release_part_claim(&record.intent.part_path);
    taiji_http::partfile::release_all_final_claims(&record.intent.gid);
}

#[cfg(test)]
mod tests {
    use super::super::http_task::{ChainTrace, DriveStop, HttpTaskOpts};
    use super::*;
    use crate::session::metrics::SessionMetrics;
    use std::sync::atomic::AtomicBool;
    use taiji_domain::gid::Gid;
    use taiji_http::partfile::{
        FileAllocation, PartFile, PartOpenPolicy, claim_final_path, final_path_held_by_other,
        part_claim_held,
    };
    use tokio_util::sync::CancellationToken;

    /// The renamePending claim shape under a fresh temp dir: the
    /// credential handed the `.part` claim over, the final path is
    /// claimed under the record's gid. Returns the dir and the record
    /// (the paths to assert on ride with the record's intent).
    async fn handover_claims(tag: &str) -> (PathBuf, PublicationRecord) {
        let dir = std::env::temp_dir().join(format!("taiji-http-pub-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("tempdir: {e}"));
        let part_path = dir.join("claims.bin.part");
        let final_path = dir.join("claims.bin");
        let gid = format!("pub-{tag}-{}", std::process::id());
        let part = PartFile::open(
            part_path.clone(),
            Some(8),
            PartOpenPolicy::Restart,
            FileAllocation::None,
        )
        .await
        .unwrap_or_else(|e| panic!("open: {e}"));
        part.close().hold_for_pending();
        claim_final_path(&final_path, &gid).unwrap_or_else(|e| panic!("claim final: {e}"));
        assert!(
            part_claim_held(&part_path),
            "the handover keeps the .part claim"
        );
        assert!(
            final_path_held_by_other(&final_path, "another-task"),
            "the final path is claimed under the record's gid"
        );
        let record = PublicationRecord {
            intent: RenameIntent::new(gid, part_path, final_path, 8),
            phase: PublicationPhase::Publishing,
            external: false,
            error: None,
        };
        (dir, record)
    }

    /// Both claims of the record are gone (neither path is conflicted
    /// for a later task).
    fn claims_released(record: &PublicationRecord) -> bool {
        !part_claim_held(&record.intent.part_path)
            && !final_path_held_by_other(&record.intent.final_path, "another-task")
    }

    /// The smallest driver context the unresolved exits of
    /// [`terminal_result`] read: no persistence, no notices.
    fn toy_run() -> (
        HttpTaskRun,
        Arc<HttpLive>,
        Arc<Mutex<HttpTaskRow>>,
        Arc<AtomicBool>,
    ) {
        let run = HttpTaskRun {
            notices: None,
            gid: Gid::from_u64(0x8000_0000_0000_0001),
            uris: Vec::new(),
            dir: PathBuf::new(),
            out: None,
            restore: None,
            row_mirror: None,
            cookies: Vec::new(),
            task_cookies: taiji_http::cookies::CookieStore::new(),
            opts: HttpTaskOpts::default(),
            per_host: taiji_http::perhost::HostCap::default(),
            queue_pos: 0,
            persist: None,
            limiter: None,
            token: CancellationToken::new(),
            metrics: Arc::new(SessionMetrics::default()),
            trace: ChainTrace::with_origin(std::time::Instant::now()),
        };
        let live = Arc::new(HttpLive::new(&[]));
        let mirror = Arc::new(Mutex::new(HttpTaskRow {
            gid: run.gid.to_string(),
            url: String::new(),
            final_url: String::new(),
            mirrors_json: None,
            state: TaskPhase::Finalizing.as_v1_str().to_string(),
            queue_pos: 0,
            dir: String::new(),
            out: "claims.bin".into(),
            config_json: "{}".into(),
            probe_json: None,
            validator_digest: None,
            block_size: 0,
            block_bitmap: None,
            block_count: None,
            total_done: 8,
            error_code: None,
            error_msg: None,
            created_at: 0,
            updated_at: 0,
        }));
        let pause = Arc::new(AtomicBool::new(false));
        (run, live, mirror, pause)
    }

    /// The exits themselves (not only the release helper): the driver's
    /// landing on a failure and on a cancel both release the handover
    /// claims of the record. Before the fix the failure exit skipped it,
    /// and once the handover keeps the `.part` claim (instead of the
    /// credential's Drop dropping it) that left both paths conflicted
    /// for every later task.
    #[tokio::test]
    async fn failure_and_cancel_exits_release_the_handover_claims() {
        let (run, live, mirror, pause) = toy_run();

        // Failure: the rename stayed refused past its retries.
        let (dir, record) = handover_claims("landing-fail").await;
        live.output.set(record.clone());
        let stop = terminal_result(
            &run,
            &live,
            &mirror,
            &pause,
            Err(HttpError::Disk("rename refused".into())),
            8,
            None,
        )
        .await;
        assert!(
            matches!(stop, DriveStop::Failed { .. }),
            "the failure exit lands the Failed stop"
        );
        assert_eq!(
            crate::lock(&mirror).state,
            TaskPhase::Error.as_v1_str(),
            "the failure exit lands the error row state"
        );
        assert!(
            claims_released(&record),
            "the failure exit must release the .part and final-path claims"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Cancel: the token fired while the publication waited.
        let (dir, record) = handover_claims("landing-cancel").await;
        live.output.set(record.clone());
        let stop = terminal_result(&run, &live, &mirror, &pause, Ok(None), 8, None).await;
        assert!(matches!(stop, DriveStop::Cancelled));
        assert!(
            claims_released(&record),
            "the cancel exit must release the .part and final-path claims"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The release helper on its own: a record releases both claims, and
    /// is idempotent with the credential's own Drop (an exit before the
    /// handover runs releases the `.part` claim there; no record means
    /// nothing to release).
    #[tokio::test]
    async fn release_helper_follows_the_record() {
        let (dir, record) = handover_claims("helper").await;

        // No record (the exit preceded the first journal write): nothing
        // to release — the credential's own Drop owns the claim then.
        release_unresolved_claims(None);
        assert!(!claims_released(&record), "no record = nothing to release");

        release_unresolved_claims(Some(record.clone()));
        assert!(claims_released(&record), "the record's claims go");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
