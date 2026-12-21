//! Per-attempt monotonic timings. Records are bounded and contain no peer or URL data.
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::gid::Gid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResolutionMilestone {
    Admitted,
    FirstCandidate,
    FirstHandshake,
    FirstInfoBlock,
    InfoVerified,
    VerificationReady,
    MetadataReady,
    SelectionCommitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheOrigin {
    Memory,
    Persistent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionState {
    Queued,
    Resolving,
    Ready,
    Paused,
    Failed,
}

/// Offsets use the monotonic clock from session command receipt (or re-admission).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionSnapshot {
    pub state: ResolutionState,
    pub tracker_revision: Option<u32>,
    pub no_sources: bool,
    pub active_peers: usize,
    pub dht_candidates: usize,
    pub trackers_ok: usize,
    pub trackers_failed: usize,
    pub trackers_empty: usize,
    pub attempt_id: u64,
    pub revision: u64,
    pub elapsed_ms: u64,
    pub milestones: BTreeMap<ResolutionMilestone, u64>,
    /// Microseconds until the original info identity and file layout pass validation.
    pub info_validated_us: Option<u64>,
    pub cache: Option<CacheOrigin>,
}

#[derive(Default)]
struct State {
    no_sources: bool,
    dht_candidates: usize,
    // One bounded, salted endpoint key per observed URL. No passkeys or IPs.
    tracker_results: BTreeMap<u64, Option<usize>>,
    claimed: bool,
    revision: u64,
    milestones: BTreeMap<ResolutionMilestone, u64>,
    info_validated_us: Option<u64>,
    cache: Option<CacheOrigin>,
}

pub struct MagnetResolution {
    start: Instant,
    attempt_id: u64,
    state: Mutex<State>,
    active: std::sync::atomic::AtomicUsize,
}

impl MagnetResolution {
    fn new(start: Instant) -> Self {
        Self {
            start,
            attempt_id: rand::random(),
            state: Mutex::new(State::default()),
            active: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    pub fn mark(&self, milestone: ResolutionMilestone) {
        self.mark_at(milestone, Instant::now());
    }
    pub fn mark_at(&self, milestone: ResolutionMilestone, at: Instant) {
        let mut state = crate::lock(&self.state);
        if state.milestones.contains_key(&milestone) {
            return;
        }
        state.milestones.insert(
            milestone,
            at.saturating_duration_since(self.start)
                .as_millis()
                .min(u64::MAX as u128) as u64,
        );
        state.revision += 1;
    }
    pub(super) fn connected(&self) -> ActivePeer<'_> {
        self.active
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ActivePeer(self)
    }
    pub(super) fn dht_candidates(&self, count: usize) {
        let mut state = crate::lock(&self.state);
        state.dht_candidates = state.dht_candidates.saturating_add(count);
        state.revision += 1;
    }
    fn key(&self, url: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        (self.attempt_id, url).hash(&mut hash);
        hash.finish()
    }
    pub(super) fn tracker_result(&self, url: &str, returned: Option<usize>) {
        let mut state = crate::lock(&self.state);
        let key = self.key(url);
        if state.tracker_results.len() < 256 || state.tracker_results.contains_key(&key) {
            state.tracker_results.insert(key, returned);
            state.revision += 1;
        }
    }
    pub(crate) fn tracker_ok(&self, url: &str) -> Option<bool> {
        crate::lock(&self.state)
            .tracker_results
            .get(&self.key(url))
            .map(Option::is_some)
    }
    pub(super) fn no_sources(&self) {
        let mut state = crate::lock(&self.state);
        state.no_sources = true;
        state.revision += 1;
    }
    pub fn cache_hit(&self, origin: CacheOrigin) {
        let mut state = crate::lock(&self.state);
        if state.cache != Some(origin) {
            state.cache = Some(origin);
            state.revision += 1;
        }
    }
    pub(super) fn mark_info_validated(&self, at: Instant) {
        let mut state = crate::lock(&self.state);
        if state.info_validated_us.is_none() {
            state.info_validated_us = Some(
                at.saturating_duration_since(self.start)
                    .as_micros()
                    .min(u64::MAX as u128) as u64,
            );
            state.revision += 1;
        }
    }
    pub fn snapshot(&self) -> ResolutionSnapshot {
        let state = crate::lock(&self.state);
        ResolutionSnapshot {
            tracker_revision: None,
            no_sources: state.no_sources,
            active_peers: self.active.load(std::sync::atomic::Ordering::Relaxed),
            dht_candidates: state.dht_candidates,
            trackers_ok: state.tracker_results.values().flatten().count(),
            trackers_failed: state
                .tracker_results
                .values()
                .filter(|r| r.is_none())
                .count(),
            trackers_empty: state
                .tracker_results
                .values()
                .filter(|r| **r == Some(0))
                .count(),
            state: if state
                .milestones
                .contains_key(&ResolutionMilestone::MetadataReady)
            {
                ResolutionState::Ready
            } else if state
                .milestones
                .contains_key(&ResolutionMilestone::Admitted)
            {
                ResolutionState::Resolving
            } else {
                ResolutionState::Queued
            },
            attempt_id: self.attempt_id,
            revision: state.revision,
            elapsed_ms: self.start.elapsed().as_millis().min(u64::MAX as u128) as u64,
            milestones: state.milestones.clone(),
            info_validated_us: state.info_validated_us,
            cache: state.cache,
        }
    }
}

pub(super) struct ActivePeer<'a>(&'a MagnetResolution);

impl Drop for ActivePeer<'_> {
    fn drop(&mut self) {
        self.0
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct ResolutionBook(Mutex<VecDeque<(Gid, Arc<MagnetResolution>)>>);
impl ResolutionBook {
    pub fn queued(&self, gid: Gid) -> Arc<MagnetResolution> {
        self.queued_at(gid, Instant::now())
    }
    pub fn queued_at(&self, gid: Gid, start: Instant) -> Arc<MagnetResolution> {
        let mut records = crate::lock(&self.0);
        records.retain(|(id, _)| *id != gid);
        let resolution = Arc::new(MagnetResolution::new(start));
        records.push_back((gid, resolution.clone()));
        // Covers the 1024 reserved tasks plus recent resolutions. Old records
        // may expire, but running work retains its own attempt handle.
        while records.len() > 2048 {
            records.pop_front();
        }
        resolution
    }
    pub fn get(&self, gid: Gid) -> Option<Arc<MagnetResolution>> {
        crate::lock(&self.0)
            .iter()
            .find(|(id, _)| *id == gid)
            .map(|(_, r)| r.clone())
    }
    pub fn admit(&self, gid: Gid) -> Arc<MagnetResolution> {
        let resolution = self
            .get(gid)
            .filter(|r| {
                !r.snapshot()
                    .milestones
                    .contains_key(&ResolutionMilestone::Admitted)
            })
            .unwrap_or_else(|| self.queued(gid));
        resolution.mark(ResolutionMilestone::Admitted);
        resolution
    }
    pub fn claim(&self, gid: Gid) -> Arc<MagnetResolution> {
        if let Some(resolution) = self.get(gid) {
            let claimed = {
                let mut state = crate::lock(&resolution.state);
                if !state.claimed
                    && state
                        .milestones
                        .contains_key(&ResolutionMilestone::Admitted)
                {
                    state.claimed = true;
                    true
                } else {
                    false
                }
            };
            if claimed {
                return resolution;
            }
        }
        let resolution = self.admit(gid);
        crate::lock(&resolution.state).claimed = true;
        resolution
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_marks_and_retired_attempts_cannot_rewrite_current_timings() {
        let book = ResolutionBook::default();
        let gid = Gid::from_u64(1);
        let queued = book.queued(gid);
        let first = book.admit(gid);
        assert!(Arc::ptr_eq(&queued, &first));
        assert!(Arc::ptr_eq(&first, &book.claim(gid)));
        let at = Instant::now();
        first.mark_at(ResolutionMilestone::FirstInfoBlock, at);
        let once = first.snapshot();
        first.mark_at(
            ResolutionMilestone::FirstInfoBlock,
            at + std::time::Duration::from_secs(1),
        );
        assert_eq!(first.snapshot().milestones, once.milestones);
        assert_eq!(first.snapshot().revision, once.revision);
        let second = book.admit(gid);
        first.mark(ResolutionMilestone::MetadataReady);
        assert_ne!(first.snapshot().attempt_id, second.snapshot().attempt_id);
        assert!(
            !book
                .get(gid)
                .unwrap_or_else(|| panic!("current"))
                .snapshot()
                .milestones
                .contains_key(&ResolutionMilestone::MetadataReady)
        );
    }

    #[test]
    fn validated_info_uses_command_receipt_clock_before_ready() {
        let book = ResolutionBook::default();
        let gid = Gid::from_u64(1);
        let received = Instant::now();
        let delay = std::time::Duration::from_micros(81_234);
        let resolution = book.queued_at(gid, received);
        assert_eq!(resolution.snapshot().info_validated_us, None);
        resolution.mark_info_validated(received + delay);
        resolution.mark_info_validated(received + delay * 2);
        let snapshot = resolution.snapshot();
        assert_eq!(snapshot.info_validated_us, Some(81_234));
        assert!(
            !snapshot
                .milestones
                .contains_key(&ResolutionMilestone::MetadataReady)
        );
    }
}
