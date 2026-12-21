//! Play-while-downloading preview (the download line's read path).
//!
//! The download line already keeps every track as one archive that
//! grows as a **contiguous prefix** of the presentation: the (b) layer
//! appends strictly in playlist order and decrypts at the delivery
//! boundary, and the init sections land before the first segment. A
//! player can therefore open what is on disk at any moment once it
//! has an HLS playlist addressing those bytes —
//! `#EXT-X-BYTERANGE:<len>@<offset>` into the archive plus the
//! `EXT-X-MAP` init files, the rewrite the synthesis line produces
//! after the download ([`crate::rewrite`]).
//!
//! Pieces:
//!
//! * [`SegmentPrefix`] — the live delivered-prefix cursor of one
//!   track, advanced by the (b)-layer sink at every delivery. The (a)
//!   layer writes positionally and has no ordered prefix while it
//!   runs, so its cursor stays empty until the track completes.
//! * [`PreviewFeed`] — the driver → session registry: the whole track
//!   plan plus each started track's cursor, read by the session's
//!   preview and progress faces without touching the driver.
//! * [`materialize_preview`] — the blocking half: parse the archived
//!   per-track playlists, cut every track to the covered duration the
//!   included tracks share, and write the snapshot playlists into the
//!   task's staging directory.
//!
//! Snapshot form (a deliberate ruling): the playlist is a **VOD
//! snapshot with `#EXT-X-ENDLIST`** covering exactly the segments on
//! disk when the request arrived. Every HLS player starts a VOD
//! playlist at its first segment. The growing EVENT form is left out
//! on purpose: players disagree on where playback starts when a
//! playlist carries no end marker (ffmpeg's demuxer starts an
//! unfinished playlist near its end), and the behavior is the
//! player's, not ours. A host that wants the newer part asks again
//! and opens the returned path once more.
//!
//! File naming: fixed names — `preview.m3u8` (the entry playlist) and
//! `preview-<label>.m3u8` (one track's playlist under a master). A host
//! reopens the same path to get the newer snapshot, and a player that
//! remembers its position per path picks up where it stopped. A
//! changed playlist replaces the previous one atomically (write under
//! a temporary name, rename into place); an unchanged one is not
//! rewritten. A file a player holds against replacement fails that
//! request (the next one retries) rather than being written around
//! under another name.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::MediaError;
use crate::m3u8::model::MediaPlaylist;
use crate::m3u8::{Playlist, parse_manifest};
use crate::rewrite::{RewriteEntry, render_text};
use crate::staging::{plan_file_path, track_playlist_path};
use crate::trackdl::{SegmentRecord, TrackRecord, duration_ms, unpack_bitmap_prefix};
use crate::trackset::TrackKind;
use serde::{Deserialize, Serialize};

/// The live delivered-prefix cursor of one track. Lock-free for
/// readers in spirit: one short standard mutex, never held across an
/// await (the sink advances it inside the delivery boundary).
#[derive(Debug)]
pub struct SegmentPrefix {
    state: StdMutex<PrefixState>,
}

#[derive(Debug, PartialEq, Eq)]
struct PrefixState {
    /// Plaintext lengths of the delivered segments, playlist order.
    lens: Vec<u64>,
    /// The track's segment count.
    total: usize,
    /// The driver advances the cursor at every delivery (the (b)
    /// layer's ordered append).
    live: bool,
}

impl SegmentPrefix {
    /// A cursor over `total` segments. `live` = the driver reports
    /// every delivery; otherwise the cursor is seeded/finalized only.
    pub fn new(total: usize, live: bool) -> Self {
        Self {
            state: StdMutex::new(PrefixState {
                lens: Vec::new(),
                total,
                live,
            }),
        }
    }

    /// Seed the resumed prefix. Called after the archive was
    /// reconciled against the ledger, so the cursor never names bytes
    /// the reconciliation is about to cut.
    pub fn seed(&self, resumed_lens: impl IntoIterator<Item = u64>) {
        let mut st = self.lock();
        let total = st.total;
        st.lens.clear();
        st.lens.extend(resumed_lens.into_iter().take(total));
    }

    /// One segment landed in the archive, in order. A cursor that is
    /// not live (the positional layer) ignores the call: its prefix
    /// arrives through [`Self::finish`] alone.
    pub fn advance(&self, plain_len: u64) {
        let mut st = self.lock();
        if st.live && st.lens.len() < st.total {
            st.lens.push(plain_len);
        }
    }

    /// The whole track's final lengths (the run completed).
    pub fn finish(&self, lens: Vec<u64>) {
        let mut st = self.lock();
        let total = st.total;
        st.lens = lens;
        st.lens.truncate(total);
    }

    /// The cursor's current state.
    pub fn snapshot(&self) -> PrefixSnapshot {
        let st = self.lock();
        PrefixSnapshot {
            lens: st.lens.clone(),
            total: st.total,
            live: st.live,
        }
    }

    /// `(segments on disk, plaintext bytes on disk)` — the progress
    /// faces' read, without materializing the lengths.
    pub fn progress(&self) -> (usize, u64) {
        let st = self.lock();
        (st.lens.len(), st.lens.iter().sum())
    }

    /// Whether the driver advances this cursor at every delivery.
    pub fn is_live(&self) -> bool {
        self.lock().live
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PrefixState> {
        // Held for a vector push; no panic path inside.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A read of a [`SegmentPrefix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixSnapshot {
    /// Plaintext lengths of the delivered segments, playlist order.
    pub lens: Vec<u64>,
    /// The track's segment count.
    pub total: usize,
    /// The cursor is advancing per delivery.
    pub live: bool,
}

impl PrefixSnapshot {
    /// Segments on disk.
    pub fn delivered(&self) -> usize {
        self.lens.len()
    }

    /// Plaintext bytes on disk.
    pub fn bytes(&self) -> u64 {
        self.lens.iter().sum()
    }

    /// Every segment of the track is delivered.
    pub fn is_complete(&self) -> bool {
        self.total > 0 && self.lens.len() >= self.total
    }

    fn empty() -> Self {
        Self {
            lens: Vec::new(),
            total: 0,
            live: false,
        }
    }
}

/// The master-playlist facts the preview's master playlist needs
/// (the selected variant row; `None` fields are left out of the
/// rendering).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewVariant {
    /// `BANDWIDTH` of the variant stream, bits per second.
    pub bandwidth: Option<u64>,
    /// `RESOLUTION` as (width, height).
    pub resolution: Option<(u32, u32)>,
    /// `CODECS`, verbatim.
    pub codecs: Option<String>,
}

/// A started track on the feed.
#[derive(Debug, Clone)]
pub struct FeedTrackRun {
    /// Archive file name inside staging.
    pub archive: String,
    /// Init-section file names inside staging.
    pub init_files: Vec<String>,
    /// The track's delivered-prefix cursor.
    pub prefix: Arc<SegmentPrefix>,
}

/// A track's state on the feed.
#[derive(Debug, Clone)]
pub enum FeedTrackState {
    /// Planned for this run, not started yet.
    Planned,
    /// Its playlist is archived and its cursor is live.
    Started(FeedTrackRun),
}

/// One planned track on the feed.
#[derive(Debug, Clone)]
pub struct FeedTrack {
    /// Track label (`v`, `a`, `s0`).
    pub label: String,
    pub kind: TrackKind,
    pub language: Option<String>,
    /// The track has an archived HLS media playlist to render. A DASH
    /// expansion has none.
    pub hls: bool,
    pub state: FeedTrackState,
}

/// The driver → session registry.
#[derive(Debug, Default)]
pub struct PreviewFeed {
    inner: StdMutex<FeedInner>,
}

#[derive(Debug, Default)]
struct FeedInner {
    variant: Option<PreviewVariant>,
    tracks: Vec<FeedTrack>,
}

impl PreviewFeed {
    /// An empty feed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the plan: called once at the start of every run, so a
    /// resumed task never shows the previous run's cursors.
    pub fn reset(&self, variant: Option<PreviewVariant>, tracks: Vec<FeedTrack>) {
        *self.lock() = FeedInner { variant, tracks };
    }

    /// A started track's live progress, `(segments, bytes)` on disk.
    /// `None` = the track is not started, or its cursor does not
    /// advance per delivery (the positional layer).
    pub fn live_progress(&self, label: &str) -> Option<(usize, u64)> {
        let feed = self.lock();
        let track = feed.tracks.iter().find(|t| t.label == label)?;
        match &track.state {
            FeedTrackState::Started(run) if run.prefix.is_live() => Some(run.prefix.progress()),
            _ => None,
        }
    }

    /// Mark a track started. An unknown label is a no-op and answers
    /// `false` (the caller's plan and the start disagree — surfaced,
    /// not papered over).
    pub fn start(&self, label: &str, run: FeedTrackRun) -> bool {
        let mut feed = self.lock();
        let Some(track) = feed.tracks.iter_mut().find(|t| t.label == label) else {
            return false;
        };
        track.state = FeedTrackState::Started(run);
        true
    }

    /// The current plan, as comparable values.
    pub fn plan(&self) -> PreviewPlan {
        let feed = self.lock();
        PreviewPlan {
            variant: feed.variant.clone(),
            tracks: feed
                .tracks
                .iter()
                .map(|t| PlanTrack {
                    label: t.label.clone(),
                    kind: t.kind,
                    language: t.language.clone(),
                    hls: t.hls,
                    archive: match &t.state {
                        FeedTrackState::Planned => String::new(),
                        FeedTrackState::Started(run) => run.archive.clone(),
                    },
                    init_files: match &t.state {
                        FeedTrackState::Planned => Vec::new(),
                        FeedTrackState::Started(run) => run.init_files.clone(),
                    },
                    prefix: match &t.state {
                        FeedTrackState::Planned => PrefixSnapshot::empty(),
                        FeedTrackState::Started(run) => run.prefix.snapshot(),
                    },
                })
                .collect(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FeedInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The registry's content minus the cursors.
    pub fn to_plan_file(&self) -> PlanFile {
        let feed = self.lock();
        PlanFile {
            variant: feed.variant.clone(),
            tracks: feed
                .tracks
                .iter()
                .map(|t| PlanFileTrack {
                    label: t.label.clone(),
                    kind: t.kind.as_str().to_string(),
                    language: t.language.clone(),
                    hls: t.hls,
                    archive: match &t.state {
                        FeedTrackState::Planned => String::new(),
                        FeedTrackState::Started(run) => run.archive.clone(),
                    },
                    init_files: match &t.state {
                        FeedTrackState::Planned => Vec::new(),
                        FeedTrackState::Started(run) => run.init_files.clone(),
                    },
                })
                .collect(),
        }
    }

    /// Persist the plan into the task's staging tree (atomic replace:
    /// a reader sees the previous plan or this one, never a partial
    /// file). The driver calls it at the start of a run and again
    /// whenever a track starts.
    pub fn write_plan_file(&self, gid_dir: &Path) -> Result<(), MediaError> {
        let body = serde_json::to_vec(&self.to_plan_file())
            .map_err(|e| MediaError::Staging(format!("preview: encode {}: {e}", PLAN_FILE_NAME)))?;
        publish_file(gid_dir, PLAN_FILE_NAME, &body)
    }
}

/// The persisted plan (`plan.json` in the task's staging tree): the
/// registry's content minus the cursors. A task no run covers in the
/// current session (paused or failed before a restart) reads its
/// track plan from here — the ledger alone only holds the tracks that
/// finished, and a plan built from those alone would mistake a task
/// interrupted on its video track for an audio-only one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFile {
    pub variant: Option<PreviewVariant>,
    pub tracks: Vec<PlanFileTrack>,
}

/// One track of a [`PlanFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFileTrack {
    pub label: String,
    /// `video` | `audio` | `subtitle`.
    pub kind: String,
    pub language: Option<String>,
    pub hls: bool,
    /// Archive file name inside staging (empty = not started).
    #[serde(default)]
    pub archive: String,
    /// Init-section file names inside staging.
    #[serde(default)]
    pub init_files: Vec<String>,
}

impl PlanFile {
    /// The plan file of a staging tree; `None` = absent (a tree written
    /// before the plan file existed — the ledger-only face then).
    pub fn read(gid_dir: &Path) -> Result<Option<Self>, MediaError> {
        let path = plan_file_path(gid_dir);
        let body = match std::fs::read(taiji_io::winpath::to_fs_path(&path)) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(MediaError::Staging(format!(
                    "preview: read {}: {e}",
                    path.display()
                )));
            }
        };
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|e| MediaError::Staging(format!("preview: parse {}: {e}", path.display())))
    }

    /// The plan with every ledger prefix merged in. A track the file
    /// shows as started but the ledger has no rows for was
    /// interrupted before its ledger was written: it stays started
    /// with an empty prefix, so the preview says so instead of
    /// skipping it.
    pub fn with_ledger(&self, rows: &[(TrackRecord, Vec<SegmentRecord>)]) -> PreviewPlan {
        PreviewPlan {
            variant: self.variant.clone(),
            tracks: self
                .tracks
                .iter()
                .filter_map(|track| {
                    let kind = kind_of(&track.kind)?;
                    let row = rows.iter().find(|(record, _)| {
                        record.kind == track.kind
                            && label_of_archive(&record.local_name) == track.label
                    });
                    let started = !track.archive.is_empty() || row.is_some();
                    if !started {
                        return Some(PlanTrack {
                            label: track.label.clone(),
                            kind,
                            language: track.language.clone(),
                            hls: track.hls,
                            archive: String::new(),
                            init_files: Vec::new(),
                            prefix: PrefixSnapshot::empty(),
                        });
                    }
                    let (archive, init_files, prefix) = match row {
                        Some((record, segments)) => (
                            record.local_name.clone(),
                            record.init_files.clone(),
                            PrefixSnapshot {
                                lens: segments
                                    .iter()
                                    .take(unpack_bitmap_prefix(&record.seg_bitmap))
                                    .map(|s| s.seg_len)
                                    .collect(),
                                total: segments.len(),
                                live: false,
                            },
                        ),
                        None => (
                            track.archive.clone(),
                            track.init_files.clone(),
                            PrefixSnapshot::empty(),
                        ),
                    };
                    Some(PlanTrack {
                        label: track.label.clone(),
                        kind,
                        language: track.language.clone(),
                        hls: track.hls,
                        archive,
                        init_files,
                        prefix,
                    })
                })
                .collect(),
        }
    }
}

fn kind_of(word: &str) -> Option<TrackKind> {
    match word {
        "video" => Some(TrackKind::Video),
        "audio" => Some(TrackKind::Audio),
        "subtitle" => Some(TrackKind::Subtitle),
        _ => None,
    }
}

/// One track of a [`PreviewPlan`]: what the session hands the
/// blocking half, already resolved off the feed or the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanTrack {
    pub label: String,
    pub kind: TrackKind,
    pub language: Option<String>,
    /// The track has an archived HLS media playlist to render.
    pub hls: bool,
    /// Archive file name inside staging (empty = not started).
    pub archive: String,
    /// Init-section file names inside staging.
    pub init_files: Vec<String>,
    /// The delivered prefix.
    pub prefix: PrefixSnapshot,
}

impl PlanTrack {
    /// The track's driver started (its archive is named).
    pub fn started(&self) -> bool {
        !self.archive.is_empty()
    }
}

/// The input of [`materialize_preview`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreviewPlan {
    pub variant: Option<PreviewVariant>,
    pub tracks: Vec<PlanTrack>,
}

/// Build the plan of a task no run covers in the current session: the
/// persisted plan file with the ledger prefixes merged in. Without a
/// plan file (a staging tree from before it existed) the rows stand
/// alone — only finished tracks have rows, and the label is read back
/// off the archive name.
pub fn plan_from_ledger(
    kind: &str,
    rows: &[(TrackRecord, Vec<SegmentRecord>)],
    plan_file: Option<&PlanFile>,
) -> PreviewPlan {
    match plan_file {
        Some(file) => file.with_ledger(rows),
        None => ledger_only_plan(kind, rows),
    }
}

fn ledger_only_plan(kind: &str, rows: &[(TrackRecord, Vec<SegmentRecord>)]) -> PreviewPlan {
    let hls = kind == "hls";
    PreviewPlan {
        variant: None,
        tracks: rows
            .iter()
            .filter_map(|(track, segments)| {
                let kind = kind_of(&track.kind)?;
                let done = unpack_bitmap_prefix(&track.seg_bitmap);
                Some(PlanTrack {
                    label: label_of_archive(&track.local_name),
                    kind,
                    language: None,
                    hls,
                    archive: track.local_name.clone(),
                    init_files: track.init_files.clone(),
                    prefix: PrefixSnapshot {
                        lens: segments.iter().take(done).map(|s| s.seg_len).collect(),
                        total: segments.len(),
                        live: false,
                    },
                })
            })
            .collect(),
    }
}

/// The track label behind an archive name (`archive-v.ts` → `v`,
/// `archive-x-a0.m4s` → `x-a0`); a name without the face is returned
/// as is.
fn label_of_archive(local_name: &str) -> String {
    let stem = local_name.strip_prefix("archive-").unwrap_or(local_name);
    stem.rsplit_once('.')
        .map_or(stem, |(head, _)| head)
        .to_string()
}

/// Whether the preview can be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewStatus {
    /// The playlist is written; `playlist` names it.
    Ready,
    /// The task is previewable but nothing of its primary track is on
    /// disk yet.
    Pending,
    /// The task has no HLS media playlist to render (a DASH source),
    /// or the staging tree predates playlist archiving.
    Unsupported,
}

/// One track's rollup in a [`PreviewMaterial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewTrackInfo {
    pub label: String,
    pub kind: TrackKind,
    /// Segments the written playlist lists (0 = the track was left
    /// out: not started, empty, or not renderable).
    pub segments_listed: usize,
    /// Segments on disk.
    pub segments_delivered: usize,
    /// The track's segment count (0 while the track is not started).
    pub segments_total: usize,
    /// Plaintext bytes on disk.
    pub bytes: u64,
}

/// The product of [`materialize_preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewMaterial {
    pub status: PreviewStatus,
    /// Why the status is not `Ready` (`None` when it is).
    pub reason: Option<String>,
    /// The entry playlist's absolute path (`Ready` only).
    pub playlist: Option<PathBuf>,
    /// Every HLS track of the task is complete: the playlist is the
    /// whole presentation.
    pub complete: bool,
    /// Playback time the written playlists cover.
    pub duration_ms: u64,
    /// Playback time of the whole presentation (the primary track's
    /// Σ EXTINF; 0 while its playlist is not on disk).
    pub total_duration_ms: u64,
    pub tracks: Vec<PreviewTrackInfo>,
}

/// File-name prefix of every preview product in a task's staging
/// directory (the fixed entry name and the per-track names).
const PREVIEW_FILE_PREFIX: &str = "preview";

/// The persisted plan's file name in the staging directory.
const PLAN_FILE_NAME: &str = "plan.json";

/// The temporary suffix: a file is written under a temporary name and
/// renamed into place, so a reader never sees a partial file.
const PREVIEW_TEMP_SUFFIX: &str = ".tmp";

/// Distinguishes the temporary names of concurrent publishes (two
/// preview requests of one task may materialize at the same time).
static PUBLISH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write a playlist under its fixed name unless the same text is
/// already there. An unchanged playlist is never rewritten: no churn,
/// and fewer moments at which a reader could hold the file.
fn write_playlist_if_changed(gid_dir: &Path, name: &str, text: &str) -> Result<(), MediaError> {
    if let Ok(body) = std::fs::read(taiji_io::winpath::to_fs_path(&gid_dir.join(name)))
        && body == text.as_bytes()
    {
        return Ok(());
    }
    publish_file(gid_dir, name, text.as_bytes())
}

/// Atomic replace inside a staging tree: write under a temporary name
/// unique to this call, rename into place.
fn publish_file(gid_dir: &Path, name: &str, body: &[u8]) -> Result<(), MediaError> {
    let seq = PUBLISH_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = gid_dir.join(format!("{name}.{seq}{PREVIEW_TEMP_SUFFIX}"));
    let target = gid_dir.join(name);
    crate::staging::write_file(&temp, body)?;
    if let Err(e) = std::fs::rename(
        taiji_io::winpath::to_fs_path(&temp),
        taiji_io::winpath::to_fs_path(&target),
    ) {
        let _ = std::fs::remove_file(taiji_io::winpath::to_fs_path(&temp));
        return Err(MediaError::Staging(format!(
            "preview: publish {}: {e}",
            target.display()
        )));
    }
    Ok(())
}

/// `preview.m3u8` — the entry playlist.
fn preview_entry_name() -> String {
    format!("{PREVIEW_FILE_PREFIX}.m3u8")
}

/// `preview-<label>.m3u8` — one track's media playlist under a
/// master.
fn preview_track_name(label: &str) -> String {
    format!("{PREVIEW_FILE_PREFIX}-{label}.m3u8")
}

/// Write the snapshot playlists for a plan into the task's staging
/// directory. Blocking (file reads, a playlist parse, file writes) —
/// the caller runs it off the async context.
///
/// The cut rule: no track runs past the primary track's own prefix,
/// and a still-downloading audio/video track holds the others to the
/// time it covers — its playlist would otherwise end early and leave a
/// silent tail. A complete track never constrains (a rendition shorter
/// than the variant is the source's own shape).
pub fn materialize_preview(
    gid_dir: &Path,
    plan: &PreviewPlan,
) -> Result<PreviewMaterial, MediaError> {
    let hls: Vec<&PlanTrack> = plan.tracks.iter().filter(|t| t.hls).collect();
    let Some(primary) = hls
        .iter()
        .find(|t| t.kind == TrackKind::Video)
        .or_else(|| hls.first())
        .copied()
    else {
        return Ok(unready(
            PreviewStatus::Unsupported,
            "the task has no track with an HLS media playlist",
            &hls,
        ));
    };
    if !primary.started() || primary.prefix.delivered() == 0 {
        // A started track whose cursor never advances per delivery and
        // still has no prefix is a restored task's interrupted track:
        // its bytes may be on disk, but nothing durable says where a
        // segment ends, so the honest answer is the checkpoint gap.
        let reason = if primary.started() && !primary.prefix.live {
            "the primary track's downloaded part has no ledger checkpoint yet (the track was \
             interrupted before its ledger was written; resume the task once to preview it)"
        } else {
            "no media segment of the primary track is on disk yet"
        };
        return Ok(unready(PreviewStatus::Pending, reason, &hls));
    }

    let mut parsed: Vec<(&PlanTrack, MediaPlaylist)> = Vec::new();
    for track in &hls {
        if !track.started() || track.prefix.delivered() == 0 {
            continue;
        }
        match read_archived_playlist(gid_dir, &track.label) {
            Ok(body) => parsed.push((track, parse_media_playlist(&body)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if track.label == primary.label {
                    return Ok(unready(
                        PreviewStatus::Unsupported,
                        "the primary track's media playlist is not archived (the task's staging \
                         predates playlist archiving; resume the task once)",
                        &hls,
                    ));
                }
                // A side track without its archived playlist is left
                // out; the primary still plays.
            }
            Err(e) => {
                return Err(MediaError::Staging(format!(
                    "preview: read track playlist {}: {e}",
                    track_playlist_path(gid_dir, &track.label).display()
                )));
            }
        }
    }

    // The cut: no track runs past the primary track's own prefix, and
    // a still-downloading audio/video track holds the others to its
    // covered time (its playlist would otherwise end early and leave a
    // silent tail). A complete track does not constrain: a rendition
    // that is simply shorter than the variant is the source's shape.
    let primary_ms = parsed
        .iter()
        .filter(|(track, _)| track.label == primary.label)
        .map(|(track, playlist)| covered_ms(track, playlist))
        .next()
        .unwrap_or(0);
    let common_ms = parsed
        .iter()
        .filter(|(track, _)| track.kind != TrackKind::Subtitle && !track.prefix.is_complete())
        .map(|(track, playlist)| covered_ms(track, playlist))
        .fold(primary_ms, u64::min);
    let listed: Vec<ListedTrack<'_>> = parsed
        .iter()
        .filter_map(|(track, playlist)| {
            let entries = preview_entries(track, playlist, common_ms);
            (!entries.is_empty()).then_some(ListedTrack {
                track,
                playlist,
                entries,
            })
        })
        .collect();
    // The primary has bytes and parsed, so at least it is listed.
    if listed.is_empty() {
        return Ok(unready(
            PreviewStatus::Unsupported,
            "the primary track's archived playlist carries no segment",
            &hls,
        ));
    }
    let primary_total_ms: u64 = parsed
        .iter()
        .find(|(track, _)| track.label == primary.label)
        .map_or(0, |(_, playlist)| {
            playlist.segments.iter().map(duration_ms).sum()
        });

    let entry_name = if let [only] = listed.as_slice() {
        let name = preview_entry_name();
        write_playlist_if_changed(gid_dir, &name, &render_media_playlist(only))?;
        name
    } else {
        for track in &listed {
            write_playlist_if_changed(
                gid_dir,
                &preview_track_name(&track.track.label),
                &render_media_playlist(track),
            )?;
        }
        let name = preview_entry_name();
        write_playlist_if_changed(gid_dir, &name, &render_preview_master(plan, &listed))?;
        name
    };

    let listed_of = |label: &str| {
        listed
            .iter()
            .find(|l| l.track.label == label)
            .map_or(0, |l| l.entries.len())
    };
    Ok(PreviewMaterial {
        status: PreviewStatus::Ready,
        reason: None,
        playlist: Some(gid_dir.join(entry_name)),
        complete: hls.iter().all(|t| t.started() && t.prefix.is_complete()),
        duration_ms: common_ms,
        total_duration_ms: primary_total_ms,
        tracks: hls
            .iter()
            .map(|t| PreviewTrackInfo {
                label: t.label.clone(),
                kind: t.kind,
                segments_listed: listed_of(&t.label),
                segments_delivered: t.prefix.delivered(),
                segments_total: t.prefix.total,
                bytes: t.prefix.bytes(),
            })
            .collect(),
    })
}

/// The `Pending`/`Unsupported` shape over the plan's HLS tracks.
fn unready(status: PreviewStatus, reason: &str, hls: &[&PlanTrack]) -> PreviewMaterial {
    PreviewMaterial {
        status,
        reason: Some(reason.to_string()),
        playlist: None,
        complete: false,
        duration_ms: 0,
        total_duration_ms: 0,
        tracks: hls
            .iter()
            .map(|t| PreviewTrackInfo {
                label: t.label.clone(),
                kind: t.kind,
                segments_listed: 0,
                segments_delivered: t.prefix.delivered(),
                segments_total: t.prefix.total,
                bytes: t.prefix.bytes(),
            })
            .collect(),
    }
}

/// One track that made it into the written preview.
struct ListedTrack<'a> {
    track: &'a PlanTrack,
    playlist: &'a MediaPlaylist,
    entries: Vec<RewriteEntry>,
}

/// Playback time the delivered prefix of `track` covers.
fn covered_ms(track: &PlanTrack, playlist: &MediaPlaylist) -> u64 {
    playlist
        .segments
        .iter()
        .zip(&track.prefix.lens)
        .take_while(|(_, len)| **len > 0)
        .map(|(seg, _)| duration_ms(seg))
        .sum()
}

/// The playlist-order archive spans of a track's delivered prefix,
/// cut where the shared covered duration ends (the first segment is
/// always kept).
fn preview_entries(
    track: &PlanTrack,
    playlist: &MediaPlaylist,
    common_ms: u64,
) -> Vec<RewriteEntry> {
    let mut entries = Vec::new();
    let mut offset = 0u64;
    let mut before_ms = 0u64;
    for (seg, len) in playlist.segments.iter().zip(&track.prefix.lens) {
        // A zero length is an undelivered placeholder.
        if *len == 0 || (before_ms >= common_ms && !entries.is_empty()) {
            break;
        }
        entries.push(RewriteEntry {
            seg_idx: entries.len(),
            archive_offset: offset,
            archive_len: *len,
            duration_ms: duration_ms(seg),
            discontinuity: seg.discontinuity,
            map: seg.map,
        });
        offset = offset.saturating_add(*len);
        before_ms = before_ms.saturating_add(duration_ms(seg));
    }
    entries
}

/// The lowest protocol version the emitted tags need: `EXT-X-BYTERANGE`
/// needs 4, an `EXT-X-MAP` media playlist 6.
fn preview_min_version(playlist: &MediaPlaylist) -> u32 {
    if playlist.init_sections.is_empty() {
        4
    } else {
        6
    }
}

fn render_media_playlist(listed: &ListedTrack<'_>) -> String {
    render_text(
        listed.playlist,
        &listed.entries,
        &listed.track.archive,
        &listed.track.label,
        preview_min_version(listed.playlist),
    )
}

/// The master playlist over the listed tracks: the video variant
/// stream with the audio and subtitle renditions as `EXT-X-MEDIA`
/// groups. Without a video track every listed track is its own
/// variant stream.
fn render_preview_master(plan: &PreviewPlan, listed: &[ListedTrack<'_>]) -> String {
    let video = listed.iter().find(|l| l.track.kind == TrackKind::Video);
    let audios = listed
        .iter()
        .filter(|l| l.track.kind == TrackKind::Audio)
        .collect::<Vec<_>>();
    let subtitles = listed
        .iter()
        .filter(|l| l.track.kind == TrackKind::Subtitle)
        .collect::<Vec<_>>();

    let mut out = String::from("#EXTM3U\n#EXT-X-VERSION:7\n");
    if listed.iter().any(|l| l.playlist.independent_segments) {
        out.push_str("#EXT-X-INDEPENDENT-SEGMENTS\n");
    }
    for audio in &audios {
        let name = preview_track_name(&audio.track.label);
        let _ = writeln!(
            out,
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"{}\"{},DEFAULT=YES,\
             AUTOSELECT=YES,URI=\"{name}\"",
            audio.track.label,
            language_attr(audio.track.language.as_deref()),
        );
    }
    for subtitle in &subtitles {
        let name = preview_track_name(&subtitle.track.label);
        let _ = writeln!(
            out,
            "#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"{}\"{},DEFAULT=NO,\
             AUTOSELECT=YES,URI=\"{name}\"",
            subtitle.track.label,
            language_attr(subtitle.track.language.as_deref()),
        );
    }

    let variant = plan.variant.as_ref();
    let mut variant_line = |stream: &ListedTrack<'_>, groups: &str| {
        let bandwidth = variant
            .and_then(|v| v.bandwidth)
            .unwrap_or_else(|| measured_bandwidth(stream));
        let resolution = variant
            .and_then(|v| v.resolution)
            .map_or_else(String::new, |(w, h)| format!(",RESOLUTION={w}x{h}"));
        let codecs = match variant.and_then(|v| v.codecs.as_deref()) {
            Some(c) if is_safe_codecs(c) => format!(",CODECS=\"{c}\""),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "#EXT-X-STREAM-INF:BANDWIDTH={bandwidth}{resolution}{codecs}{groups}"
        );
        let _ = writeln!(out, "{}", preview_track_name(&stream.track.label));
    };
    if let Some(video) = video {
        let mut groups = String::new();
        if !audios.is_empty() {
            groups.push_str(",AUDIO=\"audio\"");
        }
        if !subtitles.is_empty() {
            groups.push_str(",SUBTITLES=\"subs\"");
        }
        variant_line(video, &groups);
    } else {
        for stream in listed {
            variant_line(stream, "");
        }
    }
    out
}

/// `,LANGUAGE="<tag>"` for a well-formed language tag; empty
/// otherwise (the attribute value is manifest-sourced text and is
/// only ever emitted in a quoted string).
fn language_attr(language: Option<&str>) -> String {
    language
        .filter(|l| is_safe_language(l))
        .map_or_else(String::new, |l| format!(",LANGUAGE=\"{l}\""))
}

fn is_safe_language(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 35
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The `CODECS` charset (RFC 6381 identifiers: letters, digits and
/// `.` `,` `-` `_`); anything else is left out rather than escaped
/// into the attribute.
fn is_safe_codecs(codecs: &str) -> bool {
    !codecs.is_empty()
        && codecs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b',' | b'-' | b'_'))
}

/// The listed prefix's average bitrate, bits per second — the
/// `BANDWIDTH` of a task whose entry was a bare media playlist (no
/// master row to read it from).
fn measured_bandwidth(stream: &ListedTrack<'_>) -> u64 {
    let ms: u64 = stream.entries.iter().map(|e| e.duration_ms).sum();
    let bytes: u64 = stream.entries.iter().map(|e| e.archive_len).sum();
    bytes
        .saturating_mul(8)
        .saturating_mul(1000)
        .checked_div(ms.max(1))
        .unwrap_or(1)
        .max(1)
}

fn read_archived_playlist(gid_dir: &Path, label: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(taiji_io::winpath::to_fs_path(&track_playlist_path(
        gid_dir, label,
    )))
}

fn parse_media_playlist(body: &[u8]) -> Result<MediaPlaylist, MediaError> {
    match parse_manifest(body)? {
        Playlist::Media(media) => Ok(media),
        Playlist::Master(_) => Err(MediaError::Staging(
            "preview: an archived track playlist classified as a master playlist".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trackdl::pack_bitmap;

    fn tempdir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "taiji-media-preview-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("tempdir: {e}"));
        path
    }

    fn read(path: &Path) -> String {
        String::from_utf8(
            std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
        )
        .unwrap_or_else(|e| panic!("utf8 {}: {e}", path.display()))
    }

    fn preview_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(PREVIEW_FILE_PREFIX))
            .collect();
        names.sort();
        names
    }

    /// Park a file's mtime far in the past: a later rewrite moves it
    /// back to now, an untouched file keeps the parked time.
    fn backdate(path: &Path) -> std::time::SystemTime {
        let parked = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
            .set_modified(parked)
            .unwrap_or_else(|e| panic!("set mtime {}: {e}", path.display()));
        parked
    }

    fn modified(path: &Path) -> std::time::SystemTime {
        std::fs::metadata(path)
            .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
            .modified()
            .unwrap_or_else(|e| panic!("mtime {}: {e}", path.display()))
    }

    fn media(text: &str) -> MediaPlaylist {
        match parse_manifest(text.as_bytes()).unwrap_or_else(|e| panic!("parse: {e}")) {
            Playlist::Media(m) => m,
            other => panic!("expected media, got {other:?}"),
        }
    }

    /// A TS VOD: four 1 s segments.
    const TS: &str = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n\
        #EXTINF:1.0,\ns0.ts\n#EXTINF:1.0,\ns1.ts\n\
        #EXTINF:1.0,\ns2.ts\n#EXTINF:1.0,\ns3.ts\n#EXT-X-ENDLIST\n";

    fn archive(gid_dir: &Path, label: &str, text: &str) {
        crate::staging::write_file(&track_playlist_path(gid_dir, label), text.as_bytes())
            .unwrap_or_else(|e| panic!("archive: {e}"));
    }

    fn started(label: &str, kind: TrackKind, lens: &[u64], total: usize) -> PlanTrack {
        PlanTrack {
            label: label.to_string(),
            kind,
            language: None,
            hls: true,
            archive: format!("archive-{label}.ts"),
            init_files: Vec::new(),
            prefix: PrefixSnapshot {
                lens: lens.to_vec(),
                total,
                live: true,
            },
        }
    }

    fn planned(label: &str, kind: TrackKind) -> PlanTrack {
        PlanTrack {
            label: label.to_string(),
            kind,
            language: None,
            hls: true,
            archive: String::new(),
            init_files: Vec::new(),
            prefix: PrefixSnapshot::empty(),
        }
    }

    #[test]
    fn prefix_cursor_tracks_the_delivered_prefix() {
        let prefix = SegmentPrefix::new(3, true);
        assert_eq!(prefix.snapshot().delivered(), 0);
        assert!(!prefix.snapshot().is_complete());
        // The resumed prefix is seeded only up to the track's size.
        prefix.seed([10, 20, 30, 40]);
        assert_eq!(prefix.snapshot().lens, vec![10, 20, 30]);
        // A cursor over a finished track ignores further deliveries.
        prefix.advance(99);
        assert_eq!(prefix.snapshot().lens, vec![10, 20, 30]);
        assert!(prefix.snapshot().is_complete());
        assert_eq!(prefix.snapshot().bytes(), 60);

        let fresh = SegmentPrefix::new(2, true);
        fresh.advance(7);
        fresh.advance(9);
        assert_eq!(fresh.snapshot().lens, vec![7, 9]);
        assert!(fresh.snapshot().live);

        // The positional layer: finalized once, never live.
        let positional = SegmentPrefix::new(2, false);
        positional.advance(5);
        assert!(positional.snapshot().lens.is_empty());
        positional.finish(vec![5, 6, 7]);
        assert_eq!(positional.snapshot().lens, vec![5, 6]);
        assert!(positional.snapshot().is_complete());
        assert!(!positional.snapshot().live);
    }

    #[test]
    fn feed_registers_the_plan_then_started_tracks() {
        let feed = PreviewFeed::new();
        assert!(feed.plan().tracks.is_empty());
        feed.reset(
            Some(PreviewVariant {
                bandwidth: Some(2_000_000),
                resolution: Some((1280, 720)),
                codecs: None,
            }),
            vec![
                FeedTrack {
                    label: "a".into(),
                    kind: TrackKind::Audio,
                    language: Some("en".into()),
                    hls: true,
                    state: FeedTrackState::Planned,
                },
                FeedTrack {
                    label: "v".into(),
                    kind: TrackKind::Video,
                    language: None,
                    hls: true,
                    state: FeedTrackState::Planned,
                },
            ],
        );
        let plan = feed.plan();
        assert_eq!(
            plan.variant.as_ref().map(|v| v.bandwidth),
            Some(Some(2_000_000))
        );
        assert_eq!(plan.tracks.len(), 2);
        assert!(!plan.tracks[0].started());
        assert_eq!(plan.tracks[0].prefix.delivered(), 0);

        // An unknown label is refused, not appended.
        let run = || FeedTrackRun {
            archive: "archive-a.ts".into(),
            init_files: Vec::new(),
            prefix: Arc::new(SegmentPrefix::new(4, true)),
        };
        assert!(!feed.start("nope", run()));
        assert!(feed.start("a", run()));
        let plan = feed.plan();
        assert!(plan.tracks[0].started());
        assert_eq!(plan.tracks[0].archive, "archive-a.ts");
        assert!(!plan.tracks[1].started());

        // The next run starts from a clean plan.
        feed.reset(None, Vec::new());
        assert!(feed.plan().tracks.is_empty());
    }

    #[test]
    fn ledger_plan_reads_the_label_and_the_bitmap_prefix() {
        let segment = |i: usize, len: u64| SegmentRecord {
            seg_idx: i,
            media_sequence: i as u64,
            uri: format!("s{i}.ts"),
            byte_range: None,
            key_id: None,
            seg_len: len,
            duration_ms: 1000,
            map: None,
            validator_digest: Vec::new(),
        };
        let track = TrackRecord {
            track_idx: 0,
            kind: "video".into(),
            playlist_uri: "v.m3u8".into(),
            local_name: "archive-x-a0.m4s".into(),
            init_files: vec!["init-x-a0-0.mp4".into()],
            seg_bitmap: pack_bitmap(2, 4),
            seg_count: 4,
        };
        let rows = vec![(
            track,
            vec![
                segment(0, 10),
                segment(1, 0),
                segment(2, 30),
                segment(3, 40),
            ],
        )];
        let plan = plan_from_ledger("hls", &rows, None);
        assert_eq!(plan.variant, None);
        assert_eq!(plan.tracks.len(), 1);
        let t = &plan.tracks[0];
        assert_eq!(t.label, "x-a0");
        assert_eq!(t.kind, TrackKind::Video);
        assert!(t.hls);
        assert!(t.started());
        assert_eq!(t.prefix.lens, vec![10, 0]);
        assert_eq!(t.prefix.delivered(), 2);
        assert_eq!(t.prefix.total, 4);
        assert_eq!(t.init_files, vec!["init-x-a0-0.mp4"]);

        // A DASH task has no HLS playlist to render.
        let dash = plan_from_ledger("dash", &rows, None);
        assert!(!dash.tracks[0].hls);
    }

    /// The plan file round-trips through the staging tree and carries
    /// the plan's membership past a restart: a track the file shows as
    /// started but the ledger has no rows for (interrupted before its
    /// ledger was written) stays in the plan with an empty prefix, so
    /// the preview reports the gap instead of mistaking the task for
    /// an audio-only one.
    #[test]
    fn plan_file_carries_the_plan_past_the_ledger_gap() {
        let dir = tempdir("plan-file");
        let feed = PreviewFeed::new();
        feed.reset(
            Some(PreviewVariant {
                bandwidth: Some(2_000_000),
                resolution: Some((1280, 720)),
                codecs: None,
            }),
            vec![
                FeedTrack {
                    label: "v".into(),
                    kind: TrackKind::Video,
                    language: None,
                    hls: true,
                    state: FeedTrackState::Planned,
                },
                FeedTrack {
                    label: "a".into(),
                    kind: TrackKind::Audio,
                    language: Some("en".into()),
                    hls: true,
                    state: FeedTrackState::Planned,
                },
            ],
        );
        feed.write_plan_file(&dir).unwrap_or_else(|e| panic!("{e}"));
        // The audio rendition started and finished (ledger rows), the
        // video track started and was interrupted (no rows).
        let cursor = || FeedTrackRun {
            archive: String::new(),
            init_files: Vec::new(),
            prefix: Arc::new(SegmentPrefix::new(4, true)),
        };
        let mut audio = cursor();
        audio.archive = "archive-a.ts".into();
        assert!(feed.start("a", audio));
        let mut video = cursor();
        video.archive = "archive-v.ts".into();
        assert!(feed.start("v", video));
        feed.write_plan_file(&dir).unwrap_or_else(|e| panic!("{e}"));

        let file = PlanFile::read(&dir)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("the plan file is on disk"));
        assert_eq!(file, feed.to_plan_file());
        assert_eq!(file.tracks.len(), 2);
        assert_eq!(file.tracks[1].archive, "archive-a.ts");

        let segment = |i: usize, len: u64| SegmentRecord {
            seg_idx: i,
            media_sequence: i as u64,
            uri: format!("s{i}.ts"),
            byte_range: None,
            key_id: None,
            seg_len: len,
            duration_ms: 1000,
            map: None,
            validator_digest: Vec::new(),
        };
        let rows = vec![(
            TrackRecord {
                track_idx: 1,
                kind: "audio".into(),
                playlist_uri: "a.m3u8".into(),
                local_name: "archive-a.ts".into(),
                init_files: Vec::new(),
                seg_bitmap: pack_bitmap(4, 4),
                seg_count: 4,
            },
            (0..4).map(|i| segment(i, 10)).collect(),
        )];
        let plan = plan_from_ledger("hls", &rows, Some(&file));
        assert_eq!(
            plan.variant.as_ref().map(|v| v.bandwidth),
            Some(Some(2_000_000))
        );
        // Plan order, kinds and languages come from the file.
        assert_eq!(plan.tracks[0].label, "v");
        assert!(plan.tracks[0].started());
        assert_eq!(plan.tracks[0].archive, "archive-v.ts");
        assert_eq!(plan.tracks[0].prefix.delivered(), 0);
        assert!(!plan.tracks[0].prefix.live);
        assert_eq!(plan.tracks[1].label, "a");
        assert_eq!(plan.tracks[1].language.as_deref(), Some("en"));
        assert_eq!(plan.tracks[1].prefix.delivered(), 4);
        assert!(plan.tracks[1].prefix.is_complete());

        // The preview names the checkpoint gap, never an audio-only
        // playlist.
        archive(&dir, "v", TS);
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Pending);
        assert!(
            out.reason
                .as_deref()
                .is_some_and(|r| r.contains("ledger checkpoint"))
        );
        assert!(preview_files(&dir).is_empty());

        // Without the plan file the rows stand alone (a tree from
        // before the file existed).
        let legacy = plan_from_ledger("hls", &rows, None);
        assert_eq!(legacy.tracks.len(), 1);
        assert_eq!(legacy.tracks[0].label, "a");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_stays_pending_until_the_primary_track_has_bytes() {
        let dir = tempdir("pending");
        // Audio-first order: the audio rendition is downloading, the
        // video track has not started.
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![
                started("a", TrackKind::Audio, &[10, 20], 4),
                planned("v", TrackKind::Video),
            ],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Pending);
        assert!(out.playlist.is_none());
        assert_eq!(out.tracks[0].segments_delivered, 2);
        assert_eq!(out.tracks[1].segments_delivered, 0);
        // Nothing is written while nothing is playable.
        assert_eq!(std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_is_unsupported_without_an_hls_playlist() {
        let dir = tempdir("dash");
        let mut track = started("v", TrackKind::Video, &[10, 20], 4);
        track.hls = false;
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![track],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Unsupported);
        assert!(out.reason.as_deref().is_some_and(|r| r.contains("HLS")));

        // A started primary track whose playlist was never archived
        // (a staging tree from before archiving existed).
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![started("v", TrackKind::Video, &[10], 4)],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Unsupported);
        assert!(
            out.reason
                .as_deref()
                .is_some_and(|r| r.contains("not archived"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_single_track_is_a_vod_snapshot_of_the_prefix() {
        let dir = tempdir("single");
        archive(&dir, "v", TS);
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![started("v", TrackKind::Video, &[100, 96], 4)],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Ready);
        assert!(out.reason.is_none());
        assert!(!out.complete);
        assert_eq!(out.duration_ms, 2000);
        assert_eq!(out.total_duration_ms, 4000);
        let path = out
            .playlist
            .clone()
            .unwrap_or_else(|| panic!("playlist path"));
        assert_eq!(path, dir.join("preview.m3u8"));
        let text = read(&path);
        assert!(text.starts_with("#EXTM3U\n#EXT-X-VERSION:4\n"), "{text}");
        assert!(text.contains("#EXTINF:1.000,\n#EXT-X-BYTERANGE:100@0\narchive-v.ts\n"));
        assert!(text.contains("#EXTINF:1.000,\n#EXT-X-BYTERANGE:96@100\narchive-v.ts\n"));
        assert!(text.trim_end().ends_with("#EXT-X-ENDLIST"));
        assert!(!text.contains("s2.ts"));
        assert!(!text.contains("EXT-X-KEY"));
        // The snapshot parses back as a VOD playlist of two segments.
        let back = media(&text);
        assert_eq!(back.segments.len(), 2);
        assert_eq!(
            back.segments[1].byte_range.map(|b| (b.length, b.offset)),
            Some((96, 100))
        );
        assert_eq!(back.version, Some(4));

        // The newer snapshot replaces the previous one under the same
        // name: one entry file, no leftover.
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![started("v", TrackKind::Video, &[100, 96, 120], 4)],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            out.playlist.as_deref(),
            Some(dir.join("preview.m3u8").as_path())
        );
        assert_eq!(out.tracks[0].segments_listed, 3);
        assert_eq!(read(&path).matches("archive-v.ts").count(), 3);
        assert_eq!(preview_files(&dir), vec!["preview.m3u8".to_string()]);

        // An unchanged playlist is not rewritten (its mtime is parked
        // in the past and stays there); a changed one is.
        let parked = backdate(&path);
        materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(modified(&path), parked);
        backdate(&path);
        materialize_preview(
            &dir,
            &PreviewPlan {
                variant: None,
                tracks: vec![started("v", TrackKind::Video, &[100, 96, 120, 80], 4)],
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(modified(&path) > parked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_keeps_map_and_discontinuity_and_raises_the_version() {
        let dir = tempdir("fmp4");
        let text = "#EXTM3U\n#EXT-X-VERSION:6\n#EXT-X-TARGETDURATION:2\n\
            #EXT-X-MEDIA-SEQUENCE:500\n#EXT-X-INDEPENDENT-SEGMENTS\n\
            #EXT-X-MAP:URI=\"init0.mp4\"\n\
            #EXTINF:2.0,\nr0.m4s\n#EXTINF:2.0,\nr1.m4s\n\
            #EXT-X-DISCONTINUITY\n#EXT-X-MAP:URI=\"init1.mp4\"\n\
            #EXTINF:2.0,\nr2.m4s\n#EXT-X-ENDLIST\n";
        archive(&dir, "v", text);
        let mut track = started("v", TrackKind::Video, &[64, 64, 64], 3);
        track.archive = "archive-v.m4s".into();
        track.init_files = vec!["init-v-0.mp4".into(), "init-v-1.mp4".into()];
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![track],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert!(out.complete);
        let text = read(out.playlist.as_deref().unwrap_or_else(|| panic!("path")));
        assert!(text.starts_with("#EXTM3U\n#EXT-X-VERSION:6\n"));
        assert!(text.contains("#EXT-X-INDEPENDENT-SEGMENTS\n"));
        assert!(text.contains("#EXT-X-MEDIA-SEQUENCE:500\n"));
        assert!(text.contains("#EXT-X-MAP:URI=\"init-v-0.mp4\"\n"));
        assert!(text.contains("#EXT-X-DISCONTINUITY\n#EXT-X-MAP:URI=\"init-v-1.mp4\"\n"));
        assert_eq!(text.matches("#EXT-X-BYTERANGE:64@").count(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_master_cuts_every_track_to_the_shared_duration() {
        let dir = tempdir("master");
        archive(&dir, "v", TS);
        archive(&dir, "a", TS);
        let plan = PreviewPlan {
            variant: Some(PreviewVariant {
                bandwidth: Some(2_000_000),
                resolution: Some((1280, 720)),
                codecs: Some("avc1.64001f,mp4a.40.2".into()),
            }),
            tracks: vec![
                PlanTrack {
                    language: Some("en-US".into()),
                    ..started("a", TrackKind::Audio, &[10, 10, 10, 10], 4)
                },
                started("v", TrackKind::Video, &[100, 96, 120], 4),
            ],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Ready);
        assert!(!out.complete);
        assert_eq!(out.duration_ms, 3000);
        assert_eq!(
            out.playlist.as_deref(),
            Some(dir.join("preview.m3u8").as_path())
        );

        let master = read(&dir.join("preview.m3u8"));
        assert_eq!(
            master,
            "#EXTM3U\n\
             #EXT-X-VERSION:7\n\
             #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"a\",LANGUAGE=\"en-US\",\
             DEFAULT=YES,AUTOSELECT=YES,URI=\"preview-a.m3u8\"\n\
             #EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720,\
             CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"audio\"\n\
             preview-v.m3u8\n",
            "{master}"
        );
        // The complete audio rendition is cut to the video prefix.
        let audio = read(&dir.join("preview-a.m3u8"));
        assert_eq!(audio.matches("archive-a.ts").count(), 3);
        assert_eq!(audio.matches("archive-v.ts").count(), 0);
        let video = read(&dir.join("preview-v.m3u8"));
        assert_eq!(video.matches("archive-v.ts").count(), 3);
        assert_eq!(
            preview_files(&dir),
            vec![
                "preview-a.m3u8".to_string(),
                "preview-v.m3u8".to_string(),
                "preview.m3u8".to_string()
            ]
        );
        assert_eq!(out.tracks[0].segments_listed, 3);
        assert_eq!(out.tracks[0].segments_delivered, 4);
        assert_eq!(out.tracks[1].segments_listed, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn materialize_master_lists_subtitle_renditions() {
        let dir = tempdir("subs");
        archive(&dir, "v", TS);
        archive(&dir, "a", TS);
        archive(&dir, "s0", TS);
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![
                PlanTrack {
                    language: Some("de".into()),
                    ..started("a", TrackKind::Audio, &[10; 4], 4)
                },
                PlanTrack {
                    language: Some("zh".into()),
                    ..started("s0", TrackKind::Subtitle, &[8; 4], 4)
                },
                started("v", TrackKind::Video, &[100, 96], 4),
            ],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, PreviewStatus::Ready);
        assert!(!out.complete);
        assert_eq!(out.duration_ms, 2000);
        // The complete audio and subtitle renditions do not constrain
        // the cut (the video prefix sets it) but are listed up to it,
        // like every track.
        assert_eq!(out.tracks[0].segments_listed, 2);
        assert_eq!(out.tracks[1].segments_listed, 2);
        assert_eq!(out.tracks[2].segments_listed, 2);
        let master = read(&dir.join("preview.m3u8"));
        assert!(
            master.contains(
                "#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"s0\",LANGUAGE=\"zh\",\
                 DEFAULT=NO,AUTOSELECT=YES,URI=\"preview-s0.m3u8\"\n"
            ),
            "{master}"
        );
        assert!(
            master.contains(
                "#EXT-X-STREAM-INF:BANDWIDTH=784,AUDIO=\"audio\",SUBTITLES=\"subs\"\n\
                 preview-v.m3u8\n"
            ),
            "{master}"
        );
        assert_eq!(
            read(&dir.join("preview-s0.m3u8"))
                .matches("archive-s0.ts")
                .count(),
            2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_complete_short_rendition_never_cuts_the_variant() {
        let dir = tempdir("short-audio");
        archive(&dir, "v", TS);
        archive(&dir, "a", TS);
        // Both tracks complete: the master's streams list everything
        // on disk, the cut is the variant's own length.
        let plan = PreviewPlan {
            variant: None,
            tracks: vec![
                started("a", TrackKind::Audio, &[10, 10], 2),
                started("v", TrackKind::Video, &[100, 100, 100, 100], 4),
            ],
        };
        let out = materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        assert!(out.complete);
        assert_eq!(out.duration_ms, 4000);
        assert_eq!(out.tracks[0].segments_listed, 2);
        assert_eq!(out.tracks[1].segments_listed, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_attributes_drop_unsafe_manifest_text() {
        let dir = tempdir("attrs");
        archive(&dir, "v", TS);
        archive(&dir, "a", TS);
        let plan = PreviewPlan {
            variant: Some(PreviewVariant {
                bandwidth: None,
                resolution: None,
                codecs: Some("avc1.64001f\"\n#EXT-X-ENDLIST".into()),
            }),
            tracks: vec![
                PlanTrack {
                    language: Some("en\"\n#EXT-X-ENDLIST".into()),
                    ..started("a", TrackKind::Audio, &[10; 4], 4)
                },
                started("v", TrackKind::Video, &[8000, 8000], 4),
            ],
        };
        materialize_preview(&dir, &plan).unwrap_or_else(|e| panic!("{e}"));
        let master = read(&dir.join("preview.m3u8"));
        assert!(!master.contains("ENDLIST"), "{master}");
        assert!(!master.contains("LANGUAGE="), "{master}");
        assert!(!master.contains("CODECS="), "{master}");
        // No declared bandwidth: the video prefix's measured average
        // (16000 bytes over 2 s).
        assert!(
            master.contains("#EXT-X-STREAM-INF:BANDWIDTH=64000,"),
            "{master}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
