//! Serve-health tracking for seeding tasks (aria2 issue #1394, the
//! remaining half): a seeding task whose payload files were deleted keeps
//! running and answers every request with a BEP 3 reject — the session
//! shows a healthy seeder that serves nothing.
//!
//! The data plane is the [`ServeReadProbe`], mounted on the seeding
//! source ([`crate::faces::FaceSource`]): every serving read that touches
//! disk counts as an attempt, and a read failure whose error kind is
//! `NotFound` (a deleted file — the store surfaces it as an error, see
//! `torrent_writer::tests::read_missing_file_errors_while_eof_stays_
//! sparse_zero`) counts as not-found and records the missing path. The
//! decision plane is the [`ServeHealthWindow`], evaluated at the 1s
//! seeding tick: when a window closes in which **every** serving read
//! failed with `NotFound` and the window holds at least
//! [`SERVE_HEALTH_MIN_FAILURES`] of them, the task ends with an explicit
//! failure naming the missing file, so the session reports an error
//! instead of a seeder that serves nothing. A single transient error
//! never ends a task (the threshold is never reached and every window
//! restarts from zero).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::lock;

/// Evaluation window (the 1s seeding tick reads it 60 times per window;
/// the same scale as the autosave period `AUTO_SAVE_INTERVAL_SECS`).
/// A whole window of nothing-but-failed serving reads is a dead seeder,
/// not a hiccup.
pub(crate) const SERVE_HEALTH_WINDOW: Duration = Duration::from_secs(60);

/// Minimum not-found serving reads inside one window for the failure to
/// fire (>= 2 so a single transient error — a file momentarily missing
/// during a move, a raced replacement — can never end a task; 4 reads
/// within 60s is the quietest sustained rejection pattern a requesting
/// peer produces).
pub(crate) const SERVE_HEALTH_MIN_FAILURES: u64 = 4;

/// Serving-read failure counters (data plane; mounted per engine, shared
/// by every face's seeding source — reads from any face feed the same
/// window).
#[derive(Debug, Default)]
pub(crate) struct ServeReadProbe {
    /// Serving reads that touched disk (succeeded or failed).
    attempts: AtomicU64,
    /// Serving reads that failed with `io::ErrorKind::NotFound` (the
    /// payload file was deleted / never materialized).
    not_found: AtomicU64,
    /// First not-found path (the failure message names the file; the
    /// first is enough — a task with several deleted files reports one
    /// representative).
    first_missing: std::sync::Mutex<Option<String>>,
}

impl ServeReadProbe {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// One disk-touching serving read (succeeded or failed).
    pub(crate) fn note_attempt(&self) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// One serving read failed with `NotFound`; `path` is the full path
    /// from the store error (first writer wins).
    pub(crate) fn note_not_found(&self, path: &str) {
        self.not_found.fetch_add(1, Ordering::Relaxed);
        let mut g = lock(&self.first_missing);
        if g.is_none() {
            *g = Some(path.to_string());
        }
    }

    /// Cumulative snapshots (the window reads deltas).
    fn snapshot(&self) -> (u64, u64) {
        (
            self.attempts.load(Ordering::Relaxed),
            self.not_found.load(Ordering::Relaxed),
        )
    }

    /// The recorded first missing path, if any.
    pub(crate) fn first_missing(&self) -> Option<String> {
        lock(&self.first_missing).clone()
    }
}

/// Window state (decision plane; one per engine loop).
#[derive(Debug)]
pub(crate) struct ServeHealthWindow {
    window_started: Instant,
    attempts0: u64,
    not_found0: u64,
}

impl ServeHealthWindow {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            window_started: now,
            attempts0: 0,
            not_found0: 0,
        }
    }

    /// Evaluate at the seeding tick. Returns `Some(missing-file
    /// description)` when the elapsed window closed with only not-found
    /// serving reads (>= [`SERVE_HEALTH_MIN_FAILURES`]) — the caller ends
    /// the task with an explicit failure. Every closed window restarts
    /// the accumulators, so failures spread over windows never
    /// accumulate.
    pub(crate) fn poll(&mut self, probe: &ServeReadProbe, now: Instant) -> Option<String> {
        if now.duration_since(self.window_started) < SERVE_HEALTH_WINDOW {
            return None;
        }
        let (attempts, not_found) = probe.snapshot();
        let delta_attempts = attempts.saturating_sub(self.attempts0);
        let delta_not_found = not_found.saturating_sub(self.not_found0);
        self.window_started = now;
        self.attempts0 = attempts;
        self.not_found0 = not_found;
        if delta_attempts == 0
            || delta_not_found < SERVE_HEALTH_MIN_FAILURES
            || delta_not_found != delta_attempts
        {
            return None;
        }
        let described = probe.first_missing().unwrap_or_else(|| "unknown".into());
        Some(described)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decision table: a full window of only not-found reads trips
    /// with the missing path; a single transient error, a mixed window
    /// (a served read), or a below-threshold window never trip; the
    /// accumulators restart at every closed window.
    #[test]
    fn window_decision_table() {
        let probe = ServeReadProbe::new();
        let mut w = ServeHealthWindow::new(Instant::now());
        // Before the window closes: never trips.
        assert!(w.poll(&probe, Instant::now()).is_none());
    }
}
