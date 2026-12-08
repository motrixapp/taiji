//! http_task business-row write/read faces (the media data-model
//! increment): upsert + row-level-comparison skip-write
//! (observational created_at/updated_at excluded) + the startup recovery
//! read face (active set + task cookie set). The cookie faces moved to
//! [`super::write_cookie`] when the table unified across families;
//! this module keeps the http row faces and the
//! cookie **reads** that ride them, plus the paired delete.

use rusqlite::{Connection, OptionalExtension, params};
use std::sync::{Arc, Mutex};
use tracing::warn;

use crate::error::StoreError;

use super::job::PersistOutcome;
use super::rows::{HttpTaskRow, HttpTaskSnapshot};
use super::task_phase::{TaskFamily, TaskPhase};
use super::write_cookie::load_task_cookies;

/// Now, in epoch seconds — the writer-side time source for observational
/// columns.
fn now_epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_http_task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HttpTaskRow> {
    Ok(HttpTaskRow {
        gid: r.get(0)?,
        url: r.get(1)?,
        final_url: r.get(2)?,
        mirrors_json: r.get(3)?,
        state: r.get(4)?,
        queue_pos: r.get(5)?,
        dir: r.get(6)?,
        out: r.get(7)?,
        config_json: r.get(8)?,
        probe_json: r.get(9)?,
        validator_digest: r.get(10)?,
        block_size: r.get(11)?,
        block_bitmap: r.get(12)?,
        block_count: r.get(13)?,
        total_done: r.get(14)?,
        error_code: r.get(15)?,
        error_msg: r.get(16)?,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
    })
}

const HTTP_TASK_READ_COLS: &str = "gid, url, final_url, mirrors_json, state, queue_pos, dir, out,
        config_json, probe_json, validator_digest, block_size, block_bitmap, block_count,
        total_done, error_code, error_msg, created_at, updated_at";

/// Upsert one http_task row: all columns equal to the stored row
/// (observational columns excepted) -> skip (zero disk writes,
/// externally identical to digest dedup); otherwise a single transaction
/// (created_at keeps its initial value, updated_at = writer-side now).
/// The comparison reads the whole row back and normalizes it by taking
/// the stored values of the observational columns (tuple comparison is
/// capped at 12 elements; whole-struct comparison is equivalent and
/// readable).
///
/// **Terminal rows refuse downgrade writes** (a writer-side guard under
/// row serialization): if the stored row is terminal (done/error) and
/// the payload row is not -> skip. Read-judge + write complete
/// atomically inside the single write connection, which structurally
/// excludes the last-writer-wins race between mirror-face rewrites
/// (saveSession and kin) and the finalize terminal write (a stale mirror
/// row landing after the terminal write must not drag a done row back to
/// downloading); the only exit from a terminal state is the explicit
/// [`reopen_http_task`] (escaping a terminal state does not pass this
/// guard).
///
/// Write-point validation: the payload `state` must parse in the unified
/// vocabulary and belong to the http family
/// ([`super::validate_task_state`]) — an unknown or cross-family word is
/// an explicit error, never a silent row. The stored row's state is
/// parsed for the guard below with a poisoned-row policy: an
/// unparseable stored value reads as **non-terminal** (the exact
/// semantics the old word-set contains-check had) and the upsert
/// overwrites it — the poison is repaired, with a warn so the branch is
/// never silent.
pub(super) fn upsert_http_task(
    conn: &mut Connection,
    row: &HttpTaskRow,
) -> Result<PersistOutcome, StoreError> {
    if matches!(http_row_change(conn, row)?, RowChange::Unchanged) {
        return Ok(PersistOutcome::SkippedUnchanged);
    }
    let tx = conn.transaction()?;
    write_http_row(&tx, row)?;
    tx.commit()?;
    Ok(PersistOutcome::Written)
}

enum RowChange {
    Missing,
    Changed,
    Unchanged,
}

fn http_row_change(conn: &Connection, row: &HttpTaskRow) -> Result<RowChange, StoreError> {
    let phase = super::validate_task_state(&row.state, TaskFamily::Http, "http_task")?;
    let existing: Option<HttpTaskRow> = conn
        .prepare_cached(&format!(
            "SELECT {HTTP_TASK_READ_COLS} FROM http_task WHERE gid = ?1"
        ))?
        .query_row(params![row.gid], read_http_task_row)
        .optional()?;
    // The stored value comes from a single-row SELECT with no word-set
    // filter, so a hand-poisoned row is reachable here. Parse it: Ok ->
    // classify by variant; Err -> warn (gid + the raw value) and keep
    // the old contains=false reading — non-terminal, guard passes, the
    // overwrite repairs the row. No silent else.
    let Some(mut stored) = existing else {
        return Ok(RowChange::Missing);
    };
    let cur_terminal = match TaskPhase::parse_v1(&stored.state) {
        Ok(p) => p.is_terminal(),
        Err(_) => {
            warn!(target: "taiji::store::persist", gid = %row.gid, raw_state = %stored.state,
                "replacing an invalid HTTP task phase");
            false
        }
    };
    stored.created_at = row.created_at;
    stored.updated_at = row.updated_at;
    if (cur_terminal && !phase.is_terminal()) || stored == *row {
        Ok(RowChange::Unchanged)
    } else {
        Ok(RowChange::Changed)
    }
}

/// A bounded set of session snapshots. Retiring a task invalidates previously
/// submitted writes for that activation, including writes in a save batch.
pub struct HttpSaveBatch(Vec<ScopedMirror>);

struct ScopedMirror {
    gid: String,
    mirror: Arc<Mutex<HttpTaskRow>>,
    scope: Option<Arc<super::task_writes::TaskWrites>>,
}

impl HttpSaveBatch {
    pub(super) fn new(
        mirrors: &[Arc<Mutex<HttpTaskRow>>],
        sender: &super::task_writes::Sender,
    ) -> Self {
        Self(
            mirrors
                .iter()
                .map(|mirror| {
                    let gid = crate::lock(mirror).gid.clone();
                    ScopedMirror {
                        scope: sender.scope(&gid),
                        gid,
                        mirror: mirror.clone(),
                    }
                })
                .collect(),
        )
    }

    pub(super) fn flush(self, conn: &mut Connection) -> Result<(), StoreError> {
        let tx = conn.transaction()?;
        for saved in self.0 {
            if saved.scope.as_ref().is_some_and(|task| task.retired()) {
                return Err(StoreError::TaskWriterRetired);
            }
            // A queued save must not freeze the row at enqueue time and later
            // overwrite progress that the driver already published to its mirror.
            // Release the lock before doing any SQLite I/O.
            let row = crate::lock(&saved.mirror).clone();
            if row.gid != saved.gid {
                return Err(StoreError::Internal(
                    "HTTP mirror GID changed during save".into(),
                ));
            }
            match http_row_change(&tx, &row)? {
                RowChange::Changed => write_http_row(&tx, &row)?,
                RowChange::Unchanged => {}
                // A delayed checkpoint never admits a task removed in the meantime.
                RowChange::Missing => {
                    return Err(StoreError::Internal(format!(
                        "cannot checkpoint missing HTTP task {}",
                        row.gid
                    )));
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn write_http_row(conn: &Connection, row: &HttpTaskRow) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO http_task (
            gid, url, final_url, mirrors_json, state, queue_pos, dir, out,
            config_json, probe_json, validator_digest, block_size, block_bitmap,
            block_count, total_done, error_code, error_msg, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                  ?17, COALESCE((SELECT created_at FROM http_task WHERE gid = ?1), ?18), ?19)
        ON CONFLICT(gid) DO UPDATE SET
            url = excluded.url,
            final_url = excluded.final_url,
            mirrors_json = excluded.mirrors_json,
            state = excluded.state,
            queue_pos = excluded.queue_pos,
            dir = excluded.dir,
            out = excluded.out,
            config_json = excluded.config_json,
            probe_json = excluded.probe_json,
            validator_digest = excluded.validator_digest,
            block_size = excluded.block_size,
            block_bitmap = excluded.block_bitmap,
            block_count = excluded.block_count,
            total_done = excluded.total_done,
            error_code = excluded.error_code,
            error_msg = excluded.error_msg,
            updated_at = excluded.updated_at",
        params![
            row.gid,
            row.url,
            row.final_url,
            row.mirrors_json,
            row.state,
            row.queue_pos,
            row.dir,
            row.out,
            row.config_json,
            row.probe_json,
            row.validator_digest,
            row.block_size,
            row.block_bitmap,
            row.block_count,
            row.total_done,
            row.error_code,
            row.error_msg,
            row.created_at,
            now_epoch_secs(),
        ],
    )?;
    Ok(())
}

/// Startup recovery read face: all rows in the active set (the
/// http-family derivation [`TaskPhase::active_words`] — every
/// non-terminal member of the declared domain; queue_pos, created_at
/// order) + each row's task cookie set (the unified
/// task_cookie table: replayed deterministically in
/// name/domain/path order). Terminal rows (done/error) are not on this
/// face — persisted result rows remain as task facts that can be
/// purged/removed (matching the torrent recovery policy); their
/// cookies were already cleared at the terminal
/// ([`super::write_cookie::clear_task_cookies`]).
#[cfg(test)]
pub(super) fn load_http_tasks_at_startup(
    conn: &Connection,
) -> Result<Vec<HttpTaskSnapshot>, StoreError> {
    recover_http(conn)?.complete()
}

pub(super) fn recover_http(
    conn: &Connection,
) -> Result<super::StartupRows<HttpTaskSnapshot>, StoreError> {
    let terminal_states = TaskPhase::terminal_words();
    let placeholders = terminal_states
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {HTTP_TASK_READ_COLS} FROM http_task
         WHERE state NOT IN ({placeholders})
         ORDER BY queue_pos, created_at, gid"
    );
    let mut stmt = conn.prepare(&sql)?;
    let tasks = super::StartupRows::read(
        stmt.query(rusqlite::params_from_iter(&terminal_states))?,
        |r| {
            let row = read_http_task_row(r)?;
            super::validate_task_state(&row.state, TaskFamily::Http, "http_task")?;
            Ok(row)
        },
    )?;
    let mut errors = tasks.errors;
    let mut by_gid = std::collections::HashMap::<String, Vec<_>>::new();
    if !tasks.rows.is_empty() {
        // The subquery keeps the number of SQL parameters independent of the queue length.
        let sql = format!(
            "SELECT {cols} FROM task_cookie WHERE gid IN
             (SELECT gid FROM http_task WHERE state NOT IN ({placeholders})) ORDER BY gid, name, domain, path",
            cols = super::write_cookie::TASK_COOKIE_COLS,
        );
        let mut stmt = conn.prepare(&sql)?;
        let cookies = super::StartupRows::read(
            stmt.query(rusqlite::params_from_iter(&terminal_states))?,
            |r| Ok(super::write_cookie::read_cookie_row_of(r)?),
        )?;
        errors.extend(cookies.errors);
        for cookie in cookies.rows {
            by_gid.entry(cookie.gid.clone()).or_default().push(cookie);
        }
    }
    let rows = tasks
        .rows
        .into_iter()
        .filter(|r| !errors.contains_key(&r.gid))
        .map(|row| {
            let cookies = by_gid.remove(&row.gid).unwrap_or_default();
            HttpTaskSnapshot { row, cookies }
        })
        .collect();
    Ok(super::StartupRows { rows, errors })
}

/// Delete one http_task row (remove face): the **paired delete**
/// clears the gid's task_cookie rows inside the same transaction
/// (the unified table carries no FK, so the delete
/// paths pair their own cookie clear; the discipline is pinned by the
/// delete-face integration tests). The delete closure also clears
/// `imported_from` re-import marks pointing back at this gid (a mark
/// left behind after its row is deleted would block re-import forever —
/// session_kv has no gid-lookup index, so the hit face cannot tell a
/// live mark from a dead one; the HTTP and BT gid namespaces are
/// disjoint (the BT high-bit isolation), so BT-side marks are never
/// cleared by mistake). Row existed = `Written` (deleted); no row =
/// `SkippedUnchanged` (zero disk writes, idempotent).
pub(super) fn delete_http_task(
    conn: &mut Connection,
    gid: &str,
) -> Result<PersistOutcome, StoreError> {
    let tx = conn.transaction()?;
    let deleted = tx.execute("DELETE FROM http_task WHERE gid = ?1", params![gid])?;
    if deleted > 0 {
        tx.execute("DELETE FROM task_cookie WHERE gid = ?1", params![gid])?;
        tx.execute(
            "DELETE FROM session_kv WHERE key LIKE 'imported_from:%' AND value = ?1",
            params![gid],
        )?;
    }
    tx.commit()?;
    if deleted == 0 {
        Ok(PersistOutcome::SkippedUnchanged)
    } else {
        Ok(PersistOutcome::Written)
    }
}

/// Explicit reopen of a terminal row (the only terminal exit, for the
/// Error->unpause re-probe migration arm): state back to queued, error
/// fields cleared; bitmap/progress/resume digest preserved as-is (the
/// re-probe settles via the existing resume criteria — nothing
/// fabricated, nothing lost). Hit = `Written`; missing or non-terminal
/// row = `SkippedUnchanged` (idempotent). The SET word and the WHERE
/// terminal set both bind as parameters (words from the vocabulary's
/// emission/derivation faces — no quoted state literal rides the SQL
/// text).
pub(super) fn reopen_http_task(
    conn: &mut Connection,
    gid: &str,
) -> Result<PersistOutcome, StoreError> {
    let reopen_state = TaskPhase::Queued.as_v1_str();
    let terminal_states = TaskPhase::terminal_words();
    let placeholders = terminal_states
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let tx = conn.transaction()?;
    // Bind order: ?1 gid, ?2 the reopen word, ?3 updated_at, ?4.. the
    // terminal words (mixed str/i64 binds — the same slice shape
    // `params!` builds).
    let updated_at = now_epoch_secs();
    let mut binds: Vec<&dyn rusqlite::ToSql> = vec![&gid, &reopen_state, &updated_at];
    for word in &terminal_states {
        binds.push(word);
    }
    let reopened = tx.execute(
        &format!(
            "UPDATE http_task SET state = ?2, error_code = NULL, error_msg = NULL,
             updated_at = ?3
             WHERE gid = ?1 AND state IN ({placeholders})"
        ),
        binds.as_slice(),
    )?;
    tx.commit()?;
    if reopened > 0 {
        Ok(PersistOutcome::Written)
    } else {
        Ok(PersistOutcome::SkippedUnchanged)
    }
}

/// Explicit terminal exit with a replacement payload (the startup
/// adoption of a pre-publication pending-rename row): in one transaction
/// a terminal row takes the caller's non-terminal state and config
/// payload — error fields cleared, every other column kept. The record
/// and the state that puts the row back on the startup read land
/// together, so a crash can never leave a reopened row whose rename
/// nobody owns. Hit = `Written`; a missing or non-terminal row =
/// `SkippedUnchanged` (idempotent).
pub(super) fn reopen_http_task_with(
    conn: &mut Connection,
    gid: &str,
    state: &str,
    config_json: &str,
) -> Result<PersistOutcome, StoreError> {
    let phase = super::validate_task_state(state, TaskFamily::Http, "http_task")?;
    if phase.is_terminal() {
        return Err(StoreError::Internal(format!(
            "http_task row state {state:?} is terminal; a terminal exit needs a non-terminal state"
        )));
    }
    let terminal_states = TaskPhase::terminal_words();
    let placeholders = terminal_states
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let tx = conn.transaction()?;
    // Bind order: ?1 gid, ?2 the target state, ?3 the config payload,
    // ?4 updated_at, ?5.. the terminal words (mixed str/i64 binds — the
    // same slice shape `params!` builds).
    let updated_at = now_epoch_secs();
    let mut binds: Vec<&dyn rusqlite::ToSql> = vec![&gid, &state, &config_json, &updated_at];
    for word in &terminal_states {
        binds.push(word);
    }
    let reopened = tx.execute(
        &format!(
            "UPDATE http_task SET state = ?2, config_json = ?3, error_code = NULL,
             error_msg = NULL, updated_at = ?4
             WHERE gid = ?1 AND state IN ({placeholders})"
        ),
        binds.as_slice(),
    )?;
    tx.commit()?;
    if reopened > 0 {
        Ok(PersistOutcome::Written)
    } else {
        Ok(PersistOutcome::SkippedUnchanged)
    }
}

/// Read back the pending-rename rows of the pre-publication format (the
/// "DB as journal" read face of the startup adoption): `done` rows whose
/// config payload still carries the literal `"rename_pending":true` pair
/// (queue_pos, created_at, gid order). The payload is matched as text,
/// not interpreted — the caller parses it and decides. A current-format
/// row is `finalizing` while its rename is pending, so only the old
/// shape reaches this face; the prefilter keeps the stopped-task history
/// off the sweep.
pub(super) fn load_http_pending_rename_rows(
    conn: &Connection,
) -> Result<Vec<HttpTaskRow>, StoreError> {
    let sql = format!(
        "SELECT {HTTP_TASK_READ_COLS} FROM http_task
         WHERE state = ?1 AND instr(config_json, ?2) > 0
         ORDER BY queue_pos, created_at, gid"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![TaskPhase::Done.as_v1_str(), r#""rename_pending":true"#],
        read_http_task_row,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

/// Single-row read (any state; the row-fact source for the
/// Error->unpause re-probe migration arm): row + task cookie set (the
/// same shape as the recovery replay). Missing row = `Ok(None)`.
pub(super) fn load_http_task(
    conn: &Connection,
    gid: &str,
) -> Result<Option<HttpTaskSnapshot>, StoreError> {
    let existing: Option<HttpTaskRow> = conn
        .query_row(
            &format!("SELECT {HTTP_TASK_READ_COLS} FROM http_task WHERE gid = ?1"),
            params![gid],
            read_http_task_row,
        )
        .optional()?;
    let Some(row) = existing else {
        return Ok(None);
    };
    let cookies = load_task_cookies(conn, gid)?;
    Ok(Some(HttpTaskSnapshot { row, cookies }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::open_and_migrate;
    use crate::persist::writer::rows::{TASK_KIND_HTTP, TASK_KIND_MEDIA, TaskCookieRow};
    use crate::persist::writer::write_cookie::{clear_task_cookies, upsert_task_cookies};

    /// Unique tmp database path (the same scheme as the persist tests:
    /// pid + nanosecond tag).
    fn tmp_db(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "taiji-http-{}-{}-{}.sqlite3",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// Test-side Result unwrap (lints bar unwrap/expect).
    fn ok<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("{what}: {e}"),
        }
    }

    fn row(gid: &str, state: &str, total_done: i64) -> HttpTaskRow {
        HttpTaskRow {
            gid: gid.into(),
            url: "http://origin/f.bin".into(),
            final_url: "http://cdn/f.bin".into(),
            mirrors_json: Some(r#"[{"url":"http://m1/f.bin"}]"#.into()),
            state: state.into(),
            queue_pos: 0,
            dir: "/dl".into(),
            out: "f.bin".into(),
            config_json: r#"{"split":16}"#.into(),
            probe_json: Some(r#"{"length":1048576,"range":true}"#.into()),
            validator_digest: Some(vec![0x77; 32]),
            block_size: 4 * 1024 * 1024,
            block_bitmap: Some(vec![0b1010_1010, 0x00]),
            block_count: Some(16),
            total_done,
            error_code: None,
            error_msg: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        }
    }

    /// Direct write-face roundtrip + row-level-comparison dedup: upsert
    /// -> Written, identical rewrite -> SkippedUnchanged (zero disk
    /// writes), changed payload -> overwrite (created_at keeps its
    /// initial value, updated_at = the writer-side clock).
    #[test]
    fn http_task_roundtrip_dedupe_and_overwrite() {
        let path = tmp_db("roundtrip");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000200";
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "downloading", 0)),
                "upsert 1"
            ),
            PersistOutcome::Written
        );
        // Identical rewrite -> skip (different observational values do
        // not trigger a write either).
        let mut again = row(gid, "downloading", 0);
        again.updated_at = 1_700_000_999;
        assert_eq!(
            ok(upsert_http_task(&mut conn, &again), "rewrite"),
            PersistOutcome::SkippedUnchanged
        );
        // Payload change (bitmap advance + counter) -> overwrite.
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "downloading", 262_144)),
                "overwrite"
            ),
            PersistOutcome::Written
        );
        // Read back: business fields equal field for field (updated_at is
        // a writer-side observational column, compared after
        // normalization); created_at kept, updated_at not the payload's
        // observational value.
        let mut stmt = ok(
            conn.prepare(&format!(
                "SELECT {HTTP_TASK_READ_COLS} FROM http_task WHERE gid = ?1"
            )),
            "prepare read",
        );
        let loaded = ok(stmt.query_row(params![gid], read_http_task_row), "readback");
        let mut expected = row(gid, "downloading", 262_144);
        expected.updated_at = loaded.updated_at;
        assert_eq!(loaded, expected);
        assert_eq!(
            loaded.created_at, 1_700_000_000,
            "created_at keeps its initial value"
        );
        assert_ne!(
            loaded.updated_at, 1_700_000_999,
            "updated_at = the writer-side now"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Startup recovery read face: the active set
    /// (queued/probing/downloading/paused) read back in queue_pos order
    /// (ties broken by created_at then gid); terminal done/error rows
    /// are not rebuilt.
    #[test]
    fn http_task_startup_read_returns_active_set_ordered() {
        let path = tmp_db("startup");
        let mut conn = ok(open_and_migrate(&path), "open");
        let cases = [
            ("8000000000000210", "downloading", 1i64, 100i64),
            ("8000000000000211", "paused", 0, 100),
            ("8000000000000212", "done", 2, 100),
            ("8000000000000213", "error", 3, 100),
            ("8000000000000214", "queued", 4, 100),
            ("8000000000000215", "probing", 5, 100),
            // Identical queue_pos + created_at -> gid lexicographic
            // tie-break (the last determinism level; the replay never
            // drifts with insertion order).
            ("8000000000000217", "downloading", 9, 100),
            ("8000000000000216", "downloading", 9, 100),
        ];
        for (gid, state, pos, created) in cases {
            let mut r = row(gid, state, 0);
            r.queue_pos = pos;
            r.created_at = created;
            assert_eq!(
                ok(upsert_http_task(&mut conn, &r), "upsert"),
                PersistOutcome::Written
            );
        }
        let loaded = ok(load_http_tasks_at_startup(&conn), "load startup");
        let gids: Vec<&str> = loaded.iter().map(|s| s.row.gid.as_str()).collect();
        assert_eq!(
            gids,
            vec![
                "8000000000000211",
                "8000000000000210",
                "8000000000000214",
                "8000000000000215",
                "8000000000000216",
                "8000000000000217",
            ],
            "the active set ordered by queue_pos, created_at, gid; done/error rows are not rebuilt"
        );
        // Terminal rows stay in the DB (the persisted result face); they
        // merely stay off the recovery read face.
        let total: i64 = ok(
            conn.query_row("SELECT COUNT(*) FROM http_task", [], |r| r.get(0)),
            "count all",
        );
        assert_eq!(total, 8);
        let _ = std::fs::remove_file(&path);
    }

    /// Nothing lost across restart: write -> close all connections
    /// (equivalent to process exit) -> reopen and read back; bitmap and
    /// validator payload are bit-for-bit identical (a WAL commit is
    /// durable).
    #[test]
    fn http_task_survives_restart() {
        let path = tmp_db("restart");
        let gid = "8000000000000220";
        {
            let mut conn = ok(open_and_migrate(&path), "open 1");
            assert_eq!(
                ok(
                    upsert_http_task(&mut conn, &row(gid, "paused", 1024)),
                    "upsert"
                ),
                PersistOutcome::Written
            );
        }
        {
            let conn = ok(open_and_migrate(&path), "open 2");
            let loaded = ok(load_http_tasks_at_startup(&conn), "load after restart");
            // updated_at is a writer-side observational column, compared
            // after normalization; the business payload must be
            // bit-for-bit identical.
            let mut expected = row(gid, "paused", 1024);
            expected.updated_at = loaded[0].row.updated_at;
            assert_eq!(
                loaded,
                vec![HttpTaskSnapshot {
                    row: expected,
                    cookies: Vec::new(),
                }],
                "nothing lost across restart"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// Zero-disk-write measurement for skip-writes (SkippedUnchanged
    /// must have objective zero-write evidence): a second connection's
    /// `PRAGMA data_version` is the observer — that pragma advances only
    /// on commits from **other** connections (a connection's own writes
    /// do not advance its own view), so the observer connection is the
    /// only valid meter. The control arm (Written advances the observer)
    /// proves the meter itself works.
    #[test]
    fn http_task_skip_is_zero_disk_write_by_data_version() {
        let path = tmp_db("data-version");
        let mut conn = ok(open_and_migrate(&path), "open");
        let observer = ok(open_and_migrate(&path), "observer conn");
        let data_version = |conn: &Connection| -> i64 {
            ok(
                conn.query_row("PRAGMA data_version", [], |r| r.get(0)),
                "data_version",
            )
        };
        let dv0 = data_version(&observer);
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row("8000000000000221", "paused", 0)),
                "first write"
            ),
            PersistOutcome::Written
        );
        let dv1 = data_version(&observer);
        assert_ne!(
            dv1, dv0,
            "control: Written advances the observer's data_version"
        );
        // Identical rewrite = SkippedUnchanged -> the observer does not
        // advance (zero disk writes).
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row("8000000000000221", "paused", 0)),
                "skip rewrite"
            ),
            PersistOutcome::SkippedUnchanged
        );
        let dv2 = data_version(&observer);
        assert_eq!(
            dv2, dv1,
            "a skip-write must produce zero disk writes (data_version unmoved)"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Cookie row fixture (DDL field-for-field).
    fn cookie(gid: &str, name: &str, domain: &str, path: &str, value: &str) -> TaskCookieRow {
        TaskCookieRow {
            gid: gid.into(),
            task_kind: TASK_KIND_HTTP.into(),
            name: name.into(),
            domain: domain.into(),
            path: path.into(),
            value: value.into(),
            expires_utc: Some(1_800_000_000),
            secure: true,
            host_only: false,
            creation_utc: 1_700_000_000,
        }
    }

    /// Unified cookie write face: whole-set replacement
    /// (payload order irrelevant) + unchanged-set skip + empty-set
    /// clear-all + an idempotent Clear + an http payload with no
    /// http_task row = explicit error + a media payload without a row
    /// allowed (creation-time landing).
    #[test]
    fn task_cookie_set_replace_dedupe_and_clear() {
        let path = tmp_db("cookie-set");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000230";
        ok(
            conn.execute(
                "INSERT INTO http_task (gid, url, final_url, state, queue_pos, dir, out,
                     config_json, block_size, total_done, created_at, updated_at)
                 VALUES (?1, 'https://o/f', 'https://c/f', 'downloading', 0, '/dl', 'f',
                     '{}', 1048576, 0, 1, 1)",
                params![gid],
            ),
            "task fixture",
        );
        // First write (unordered payload) -> Written; the same set (a
        // different order) -> skip.
        let set1 = vec![
            cookie(gid, "sid", "cdn.example", "/", "v1"),
            cookie(gid, "auth", "origin.example", "/dl", "tok"),
            cookie(gid, "pref", "cdn.example", "/", "dark"),
        ];
        assert_eq!(
            ok(
                upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &set1),
                "cookie write 1"
            ),
            PersistOutcome::Written
        );
        let mut reordered = vec![set1[2].clone(), set1[0].clone(), set1[1].clone()];
        assert_eq!(
            ok(
                upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &reordered),
                "cookie rewrite (same set, other order)"
            ),
            PersistOutcome::SkippedUnchanged,
            "an unchanged set (order-insensitive) = zero disk writes"
        );
        // Change one value -> whole-set replace (single-transaction
        // DELETE + INSERT); the session cookie (expires_utc = NULL) and
        // the secure/host_only booleans read back exactly.
        reordered[0].value = "light".to_string();
        reordered[0].secure = false;
        reordered[0].host_only = true;
        reordered[0].expires_utc = None;
        assert_eq!(
            ok(
                upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &reordered),
                "cookie replace"
            ),
            PersistOutcome::Written
        );
        {
            let mut stmt = ok(
                conn.prepare(
                    "SELECT value, expires_utc, secure, host_only FROM task_cookie
                     WHERE gid = ?1 AND name = 'pref' AND domain = 'cdn.example'",
                ),
                "prepare cookie read",
            );
            let (value, expires, secure, host_only): (String, Option<i64>, i64, i64) = ok(
                stmt.query_row(params![gid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                }),
                "cookie readback",
            );
            assert_eq!(value, "light");
            assert_eq!(expires, None, "a session cookie = NULL expiry");
            assert_eq!((secure, host_only), (0, 1));
        }
        // Empty set = clear all; clearing again = SkippedUnchanged
        // (idempotent).
        assert_eq!(
            ok(
                upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &[]),
                "empty set"
            ),
            PersistOutcome::Written
        );
        assert_eq!(
            ok(clear_task_cookies(&mut conn, gid), "clear empty"),
            PersistOutcome::SkippedUnchanged,
            "clearing with no rows = idempotent"
        );
        // Dangling http task: no http_task row -> explicit error
        // (http cookies never outlive their task row).
        let orphan = vec![cookie("8000000000000231", "sid", "x.example", "/", "v")];
        assert!(
            upsert_task_cookies(&mut conn, "8000000000000231", TASK_KIND_HTTP, &orphan).is_err(),
            "a dangling http task must error"
        );
        // The media arm of the same face: no media_task row is legal at
        // creation time (addMedia lands cookies before Resolving writes
        // the row; the startup GC owns the orphan backstop).
        assert!(
            upsert_task_cookies(
                &mut conn,
                "8000000000000233",
                TASK_KIND_MEDIA,
                &[TaskCookieRow {
                    gid: "8000000000000233".into(),
                    task_kind: TASK_KIND_MEDIA.into(),
                    ..orphan[0].clone()
                }]
            )
            .is_ok(),
            "media creation-time landing (row not yet present) is legal"
        );
        // A payload mixing in another task's gid = a writer-side defense
        // error.
        let mut mixed = set1.clone();
        mixed.push(cookie("8000000000000232", "x", "y.example", "/", "z"));
        assert!(upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &mixed).is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// Clearing points + paired delete + restart replay:
    /// (1) the delete face pairs the cookie clear into the same
    /// transaction (raw DELETE FROM http_task alone leaves the rows —
    /// the unified table has no FK);
    /// (2) after Clear (clear on completion) a restart read face carries
    /// no cookies;
    /// (3) write cookies -> close all connections -> reopen and
    /// `load_http_tasks_at_startup` replays the task cookie store
    /// (bit-for-bit, in name/domain/path order).
    #[test]
    fn task_cookie_clear_paired_delete_and_restart_replay() {
        let path = tmp_db("cookie-lifecycle");
        let gid = "8000000000000240";
        {
            let mut conn = ok(open_and_migrate(&path), "open 1");
            ok(
                conn.execute(
                    "INSERT INTO http_task (gid, url, final_url, state, queue_pos, dir, out,
                         config_json, block_size, total_done, created_at, updated_at)
                     VALUES (?1, 'https://o/f', 'https://c/f', 'downloading', 0, '/dl', 'f',
                         '{}', 1048576, 0, 1, 1)",
                    params![gid],
                ),
                "task fixture",
            );
            let set1 = vec![
                cookie(gid, "auth", "origin.example", "/dl", "tok"),
                cookie(gid, "sid", "cdn.example", "/", "v1"),
            ];
            assert_eq!(
                ok(
                    upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &set1),
                    "seed cookies"
                ),
                PersistOutcome::Written
            );
            // Replay before all connections close: the read face carries
            // the cookie set in deterministic primary-key order.
            let loaded = ok(load_http_tasks_at_startup(&conn), "load with cookies");
            assert_eq!(loaded.len(), 1);
            assert_eq!(
                loaded[0].cookies,
                vec![
                    cookie(gid, "auth", "origin.example", "/dl", "tok"),
                    cookie(gid, "sid", "cdn.example", "/", "v1"),
                ],
                "cookies replay in name/domain/path order"
            );
            // No FK on the unified table: a raw task-row delete alone
            // leaves the cookie rows behind (the orphan the startup GC
            // clears); the delete FACE pairs the clear.
            ok(
                conn.execute("DELETE FROM http_task WHERE gid = ?1", params![gid]),
                "raw delete task (no face)",
            );
            let n: i64 = ok(
                conn.query_row(
                    "SELECT COUNT(*) FROM task_cookie WHERE gid = ?1",
                    params![gid],
                    |r| r.get(0),
                ),
                "count after cascade",
            );
            assert_eq!(
                n, 2,
                "the unified table has no FK: a raw delete leaves cookies (GC owns orphans)"
            );
        }
        // Clearing point (the explicit clear-on-completion face): task
        // row + cookies -> Clear -> the read face has no cookies and the
        // task row is untouched; nothing resurrects across restart.
        {
            let mut conn = ok(open_and_migrate(&path), "open 2");
            ok(
                conn.execute(
                    "INSERT INTO http_task (gid, url, final_url, state, queue_pos, dir, out,
                         config_json, block_size, total_done, created_at, updated_at)
                     VALUES (?1, 'https://o/f', 'https://c/f', 'downloading', 0, '/dl', 'f',
                         '{}', 1048576, 0, 1, 1)",
                    params![gid],
                ),
                "task fixture 2",
            );
            let set1 = vec![cookie(gid, "sid", "cdn.example", "/", "v1")];
            assert_eq!(
                ok(
                    upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &set1),
                    "seed 2"
                ),
                PersistOutcome::Written
            );
            assert_eq!(
                ok(clear_task_cookies(&mut conn, gid), "clear on complete"),
                PersistOutcome::Written,
                "clear-on-completion = Written"
            );
            assert_eq!(
                ok(clear_task_cookies(&mut conn, gid), "clear again"),
                PersistOutcome::SkippedUnchanged,
                "clearing again = idempotent"
            );
        }
        {
            let conn = ok(open_and_migrate(&path), "open 3 (restart)");
            let loaded = ok(load_http_tasks_at_startup(&conn), "load after clear");
            assert_eq!(loaded.len(), 1, "the task row is still there");
            assert!(
                loaded[0].cookies.is_empty(),
                "cleared cookies must not resurrect across restart"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// DeleteHttpTask row deletion (the remove closure): row present =
    /// Written with cookies cleared by the FK cascade; no row =
    /// SkippedUnchanged (idempotent).
    #[test]
    fn http_task_delete_cascades_cookies_and_is_idempotent() {
        let path = tmp_db("delete-http");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000250";
        ok(
            upsert_http_task(&mut conn, &row(gid, "downloading", 0)),
            "upsert",
        );
        let set1 = vec![cookie(gid, "sid", "cdn.example", "/", "v1")];
        assert_eq!(
            ok(
                upsert_task_cookies(&mut conn, gid, TASK_KIND_HTTP, &set1),
                "seed cookies"
            ),
            PersistOutcome::Written
        );
        assert_eq!(
            ok(delete_http_task(&mut conn, gid), "delete"),
            PersistOutcome::Written
        );
        let n: i64 = ok(
            conn.query_row("SELECT COUNT(*) FROM http_task", [], |r| r.get(0)),
            "count tasks",
        );
        let c: i64 = ok(
            conn.query_row("SELECT COUNT(*) FROM task_cookie", [], |r| r.get(0)),
            "count cookies",
        );
        assert_eq!((n, c), (0, 0), "row deleted + cookies cascade-cleared");
        assert_eq!(
            ok(delete_http_task(&mut conn, gid), "delete again"),
            PersistOutcome::SkippedUnchanged,
            "deleting with no row = idempotent"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The delete closure clears imported_from re-import marks pointing
    /// back at this gid (a leftover mark used to block re-import
    /// forever). Unrelated keys and other gids' marks are preserved.
    #[test]
    fn http_task_delete_cleans_imported_from_marks() {
        let path = tmp_db("delete-kv");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000260";
        ok(
            upsert_http_task(&mut conn, &row(gid, "downloading", 0)),
            "upsert",
        );
        ok(
            conn.execute_batch(
                &format!(
                    "INSERT INTO session_kv VALUES ('imported_from:db:/f.sqlite3#42', '{gid}');
                     INSERT INTO session_kv VALUES ('imported_from:db:/f.sqlite3#other', '8000000000000off');
                     INSERT INTO session_kv VALUES ('unrelated', 'value');"
                ),
            ),
            "seed kv marks",
        );
        assert_eq!(
            ok(delete_http_task(&mut conn, gid), "delete"),
            PersistOutcome::Written
        );
        let remaining: Vec<(String, String)> = {
            let mut stmt = ok(
                conn.prepare("SELECT key, value FROM session_kv ORDER BY key"),
                "prepare kv read",
            );
            let rows = ok(
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))),
                "query kv",
            );
            ok(rows.collect::<Result<Vec<_>, _>>(), "collect kv")
        };
        assert_eq!(
            remaining,
            vec![
                (
                    "imported_from:db:/f.sqlite3#other".to_string(),
                    "8000000000000off".to_string()
                ),
                ("unrelated".to_string(), "value".to_string()),
            ],
            "marks pointing back at this gid are cleared; unrelated keys and other gids kept"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Terminal rows refuse downgrade writes (writer-side guard): a
    /// non-terminal payload onto a stored terminal (done/error) row is
    /// skipped — the last-writer-wins race between stale saveSession
    /// mirror rows and the finalize terminal write is excluded by
    /// read-judge + write atomicity inside the single writer;
    /// terminal->terminal writes (e.g. a renamePending settle rewrite)
    /// and non-terminal-to-non-terminal writes are unaffected.
    #[test]
    fn http_task_terminal_row_rejects_downgrade_write() {
        let path = tmp_db("terminal-guard");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000270";
        let stale = row(gid, "downloading", 0);
        assert_eq!(
            ok(upsert_http_task(&mut conn, &stale), "seed active"),
            PersistOutcome::Written
        );
        // Finalize the terminal write: full bitmap + progress + done.
        let mut done = row(gid, "done", 262_144);
        done.validator_digest = Some(vec![0x55; 32]);
        assert_eq!(
            ok(upsert_http_task(&mut conn, &done), "finalize"),
            PersistOutcome::Written
        );
        // A stale mirror row (downloading, zero progress, no digest)
        // landing after the terminal write -> skip; the stored done row
        // is untouched (no fallback to downloading, progress kept).
        assert_eq!(
            ok(upsert_http_task(&mut conn, &stale), "stale mirror write"),
            PersistOutcome::SkippedUnchanged,
            "a non-terminal overwrite of a terminal row must be refused"
        );
        // A stale paused row likewise.
        let paused = row(gid, "paused", 0);
        assert_eq!(
            ok(upsert_http_task(&mut conn, &paused), "stale paused write"),
            PersistOutcome::SkippedUnchanged
        );
        let loaded = ok(load_http_task(&conn, gid), "read back");
        let loaded = match loaded {
            Some(s) => s.row,
            None => panic!("row must exist"),
        };
        assert_eq!(loaded.state, "done", "a done row does not regress");
        assert_eq!(loaded.total_done, 262_144, "progress not lost");
        assert_eq!(loaded.validator_digest, Some(vec![0x55; 32]));
        // The error terminal state is under the same guard.
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "error", 1)),
                "error write"
            ),
            PersistOutcome::Written
        );
        assert_eq!(
            ok(upsert_http_task(&mut conn, &stale), "stale over error"),
            PersistOutcome::SkippedUnchanged
        );
        // Terminal->terminal writes still land (a renamePending settle =
        // rewriting a done row).
        let mut done2 = done.clone();
        done2.config_json = r#"{"rename_pending":false}"#.into();
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &done2),
                "terminal over terminal"
            ),
            PersistOutcome::Written
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Explicit reopen of a terminal row (the only exit, for the
    /// Error->unpause re-probe migration arm): state back to queued,
    /// error fields cleared, bitmap/progress/digest retained;
    /// non-terminal and missing rows = idempotent skip; after the reopen
    /// the guard no longer blocks non-terminal-to-non-terminal writes.
    #[test]
    fn http_task_reopen_terminal_row_clears_errors_keeps_progress() {
        let path = tmp_db("reopen");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000271";
        // Non-terminal row -> idempotent skip.
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "downloading", 0)),
                "seed"
            ),
            PersistOutcome::Written
        );
        assert_eq!(
            ok(reopen_http_task(&mut conn, gid), "reopen active"),
            PersistOutcome::SkippedUnchanged
        );
        // error row -> reopen: queued + error fields cleared + progress
        // retained.
        let mut err = row(gid, "error", 524_288);
        err.error_code = Some("taiji.http.transport".into());
        err.error_msg = Some("boom".into());
        err.validator_digest = Some(vec![0x66; 32]);
        assert_eq!(
            ok(upsert_http_task(&mut conn, &err), "seed error"),
            PersistOutcome::Written
        );
        assert_eq!(
            ok(reopen_http_task(&mut conn, gid), "reopen"),
            PersistOutcome::Written
        );
        let loaded = ok(load_http_task(&conn, gid), "read back");
        let loaded = match loaded {
            Some(s) => s.row,
            None => panic!("row must exist"),
        };
        assert_eq!(loaded.state, "queued");
        assert_eq!(loaded.error_code, None, "error code cleared");
        assert_eq!(loaded.error_msg, None, "error message cleared");
        assert_eq!(loaded.total_done, 524_288, "progress retained");
        assert_eq!(
            loaded.validator_digest,
            Some(vec![0x66; 32]),
            "digest retained"
        );
        // After the reopen the row allows non-terminal writes again (the
        // guard only looks at terminal states).
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "probing", 524_288)),
                "post-reopen"
            ),
            PersistOutcome::Written
        );
        // Missing row = idempotent.
        assert_eq!(
            ok(
                reopen_http_task(&mut conn, "8000000000000999"),
                "reopen missing"
            ),
            PersistOutcome::SkippedUnchanged
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Terminal exit with a replacement payload (the startup adoption of
    /// a pre-publication pending-rename row): a terminal row takes the
    /// given non-terminal state and config payload in one write — error
    /// fields cleared, every other column kept; a non-terminal or missing
    /// row = idempotent skip; a terminal or unknown target state is an
    /// explicit error that touches nothing.
    #[test]
    fn http_task_reopen_with_payload_replaces_state_and_config_once() {
        let path = tmp_db("reopen-with");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000272";
        let mut done = row(gid, "done", 262_144);
        done.config_json = r#"{"rename_pending":true}"#.into();
        // Seeded with the error fields set, so "cleared" below is a real
        // change and not the fixture's default.
        done.error_code = Some("stale".into());
        done.error_msg = Some("stale".into());
        assert_eq!(
            ok(upsert_http_task(&mut conn, &done), "seed done"),
            PersistOutcome::Written
        );
        // The plain upsert cannot leave the terminal state (the
        // terminal-degrade guard) — the adoption needs the explicit exit.
        let mut adopted = done.clone();
        adopted.state = "finalizing".into();
        adopted.config_json = r#"{"rename_pending":true,"publication":{"gid":"x"}}"#.into();
        assert_eq!(
            ok(upsert_http_task(&mut conn, &adopted), "guarded upsert"),
            PersistOutcome::SkippedUnchanged
        );
        let payload = r#"{"rename_pending":true,"publication":{"phase":"publishing"}}"#;
        assert_eq!(
            ok(
                reopen_http_task_with(&mut conn, gid, "finalizing", payload),
                "adopt"
            ),
            PersistOutcome::Written
        );
        let loaded = ok(load_http_task(&conn, gid), "read back");
        let loaded = match loaded {
            Some(s) => s.row,
            None => panic!("row must exist"),
        };
        assert_eq!(loaded.state, "finalizing");
        assert_eq!(loaded.config_json, payload, "the payload landed whole");
        assert_eq!(loaded.error_code, None, "error code cleared");
        assert_eq!(loaded.error_msg, None, "error message cleared");
        assert_eq!(loaded.total_done, 262_144, "progress retained");
        assert_eq!(
            loaded.validator_digest,
            Some(vec![0x77; 32]),
            "digest retained"
        );
        assert_eq!(loaded.created_at, 1_700_000_000, "created_at retained");
        // The row is non-terminal now: a terminal target and an unknown
        // word are refused without touching it, and the exit itself is
        // an idempotent skip.
        assert!(reopen_http_task_with(&mut conn, gid, "done", "{}").is_err());
        assert!(reopen_http_task_with(&mut conn, gid, "Finished", "{}").is_err());
        assert_eq!(
            ok(
                reopen_http_task_with(&mut conn, gid, "queued", "{}"),
                "reopen non-terminal"
            ),
            PersistOutcome::SkippedUnchanged
        );
        let loaded = ok(load_http_task(&conn, gid), "read back").unwrap_or_else(|| panic!("row"));
        assert_eq!(
            loaded.row.config_json, payload,
            "a refused exit writes nothing"
        );
        assert_eq!(
            ok(
                reopen_http_task_with(&mut conn, "8000000000000999", "queued", "{}"),
                "reopen missing"
            ),
            PersistOutcome::SkippedUnchanged
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Pending-rename row read face (the "DB as journal" read face of
    /// the startup adoption): only `done` rows whose payload carries the
    /// literal `"rename_pending":true` pair — an ordinary done row, an
    /// active row and a current-format pending row (`finalizing`) all
    /// stay off the sweep; the single-row read face (any state) returns
    /// the row + the cookie set, missing row = None.
    #[test]
    fn http_task_pending_rename_rows_and_single_row_read_faces() {
        let path = tmp_db("done-read");
        let mut conn = ok(open_and_migrate(&path), "open");
        let pending_gid = "8000000000000260";
        let active_gid = "8000000000000261";
        let mut pending = row(pending_gid, "done", 4096);
        pending.config_json = r#"{"incomplete_suffix":".part","rename_pending":true}"#.into();
        ok(upsert_http_task(&mut conn, &pending), "pending row");
        let mut settled = row("8000000000000262", "done", 4096);
        settled.config_json = r#"{"rename_pending":false}"#.into();
        ok(upsert_http_task(&mut conn, &settled), "settled done row");
        let mut current = row("8000000000000263", "finalizing", 4096);
        current.config_json = r#"{"rename_pending":true}"#.into();
        ok(
            upsert_http_task(&mut conn, &current),
            "current-format pending row",
        );
        ok(
            upsert_http_task(&mut conn, &row(active_gid, "downloading", 0)),
            "active row",
        );
        ok(
            upsert_task_cookies(
                &mut conn,
                active_gid,
                TASK_KIND_HTTP,
                &[cookie(active_gid, "sid", "x.example", "/", "v")],
            ),
            "active cookies",
        );
        let done = ok(load_http_pending_rename_rows(&conn), "pending rows");
        assert_eq!(
            done.iter().map(|r| r.gid.as_str()).collect::<Vec<_>>(),
            vec![pending_gid],
            "only the pre-publication pending-rename rows returned"
        );
        assert_eq!(
            done[0].config_json, pending.config_json,
            "the payload comes back verbatim for the caller to parse"
        );
        // Single-row read face: the cookie set rides along
        // (primary-key order); missing row = None.
        let snap = ok(load_http_task(&conn, active_gid), "single row");
        let snap = match snap {
            Some(s) => s,
            None => panic!("active row must be found"),
        };
        assert_eq!(snap.row.gid, active_gid);
        assert_eq!(snap.cookies.len(), 1);
        assert_eq!(snap.cookies[0].name, "sid");
        assert!(ok(load_http_task(&conn, "8000000000000999"), "missing").is_none());
        let _ = std::fs::remove_file(&path);
    }

    /// Write-point state validation (the upsert entry's parse_v1 +
    /// family filter): an unknown word (case drift) and a cross-family
    /// word (a torrent-only or media-only phase presented as an http
    /// row — the checking/seeding fold words included) are explicit
    /// errors that never touch the row; the error carries the offending
    /// value verbatim.
    #[test]
    fn http_task_upsert_refuses_unknown_and_cross_family_states() {
        let path = tmp_db("state-validation");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000272";
        ok(
            upsert_http_task(&mut conn, &row(gid, "downloading", 0)),
            "seed",
        );
        for bad in [
            "Paused",
            "active",
            "metadata",
            "checking",
            "seeding",
            "resolving",
        ] {
            let err = match upsert_http_task(&mut conn, &row(gid, bad, 0)) {
                Ok(_) => panic!("must refuse state {bad:?}"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains(bad),
                "the error must carry the offending value {bad:?}: {err}"
            );
        }
        // The stored row survived every refusal unchanged, and the
        // in-family words (including both terminals and every active
        // word of the family's derivation) keep landing.
        let loaded = ok(load_http_task(&conn, gid), "read back");
        let loaded = match loaded {
            Some(s) => s.row,
            None => panic!("row must exist"),
        };
        assert_eq!(loaded.state, "downloading");
        for good in ["queued", "probing", "paused", "error", "done"] {
            assert_eq!(
                ok(
                    upsert_http_task(&mut conn, &row(gid, good, 0)),
                    "good state"
                ),
                PersistOutcome::Written,
                "{good} is inside the http family's declared domain"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// The terminal guard's poisoned-row policy under the v4 CHECK
    /// (two defense layers, pinned together): the stored value comes
    /// from a single-row SELECT with no word-set filter, so the guard
    /// must tolerate a poisoned row — an unparseable stored state reads
    /// as non-terminal, the exact semantics the old word-set
    /// contains-check had (contains == false), so a live-phase upsert
    /// overwrites it (the poison is repaired, warn emitted), instead of
    /// wedging the row behind a guard it can never satisfy. Since
    /// ledger v4 the plain SQL poison is itself refused by the
    /// database-side CHECK (the outer layer — asserted first); the
    /// guard's tolerance branch is then exercised through sqlite's
    /// `PRAGMA ignore_check_constraints` (the documented test bypass of
    /// the outer layer), standing in for the non-SQL corruption faces
    /// the CHECK cannot see (page-level corruption, a future migration
    /// mistake). Production code never sets that pragma.
    #[test]
    fn http_task_terminal_guard_reads_poisoned_state_as_non_terminal() {
        let path = tmp_db("poisoned-guard");
        let mut conn = ok(open_and_migrate(&path), "open");
        let gid = "8000000000000273";
        ok(
            upsert_http_task(&mut conn, &row(gid, "done", 4096)),
            "seed done",
        );
        // Layer 1 (the v4 CHECK): the direct-SQL poison is refused by
        // the database itself — the out-of-domain word never lands.
        assert!(
            conn.execute(
                "UPDATE http_task SET state = 'Paused' WHERE gid = ?1",
                params![gid],
            )
            .is_err(),
            "the v4 state CHECK must refuse the out-of-domain poison word"
        );
        // Layer 2 (the guard's tolerance): bypass the CHECK with
        // sqlite's test pragma, poison the row, re-enable enforcement,
        // then verify the guard repairs rather than wedges.
        ok(
            conn.pragma_update(None, "ignore_check_constraints", "ON"),
            "disable checks (test bypass)",
        );
        ok(
            conn.execute(
                "UPDATE http_task SET state = 'Paused' WHERE gid = ?1",
                params![gid],
            ),
            "poison state",
        );
        ok(
            conn.pragma_update(None, "ignore_check_constraints", "OFF"),
            "re-enable checks",
        );
        // A live-phase payload over the poisoned row: the guard reads
        // the stored value as non-terminal (warn + contains=false
        // semantics) and the upsert lands, repairing the row.
        assert_eq!(
            ok(
                upsert_http_task(&mut conn, &row(gid, "downloading", 8192)),
                "overwrite poisoned"
            ),
            PersistOutcome::Written
        );
        let loaded = ok(load_http_task(&conn, gid), "read back");
        let loaded = match loaded {
            Some(s) => s.row,
            None => panic!("row must exist"),
        };
        assert_eq!(loaded.state, "downloading", "the poisoned row is repaired");
        assert_eq!(loaded.total_done, 8192);
        let _ = std::fs::remove_file(&path);
    }
}
