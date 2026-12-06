//! Delivery of the download-to-seeding transition from the synchronous engine
//! hook. At most one transfer is produced during an activation: reopening a
//! selection stops that engine and the queue starts a new activation.

use super::{
    CancellationToken, EngineEnd, Gid, Job, MagnetEnd, ReservedEntry, SessionActor, TaskNotice,
    TaskOutcome, TaskPhase,
};
use std::sync::Arc;
use tokio::sync::mpsc;

pub(super) fn relay(
    gid: Gid,
    activation: CancellationToken,
    events: mpsc::Sender<TaskNotice>,
) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        let notice = TaskNotice::SeedingStarted {
            gid,
            activation: activation.clone(),
        };
        if let Err(mpsc::error::TrySendError::Full(notice)) = events.try_send(notice) {
            // The session can be awaiting an engine command. Let its callback
            // return so the actor can drain the bounded queue.
            let tx = events.clone();
            let activation = activation.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = activation.cancelled() => {}
                    _ = tx.send(notice) => {}
                }
            });
        }
    })
}

impl SessionActor {
    pub(super) fn prepare_reopened_selection(&mut self, gid: Gid, outcome: &mut TaskOutcome) {
        if let TaskOutcome::Engine(EngineEnd::SelectionReopened(resume))
        | TaskOutcome::Magnet(MagnetEnd::Upgraded {
            end: EngineEnd::SelectionReopened(resume),
            ..
        }) = outcome
        {
            if let Some(Job::Torrent(job)) = self.jobs.get_mut(&gid) {
                job.reopened_progress = resume.take();
            }
            self.seed_wait_deferred.remove(&gid);
            self.seed_parked.remove(&gid);
            // A deferred recheck still owns its landing.
            if !self.checking_deferred.contains(&gid) {
                self.queue.prepare_download_restart(gid);
            }
        }
    }

    pub(super) async fn reconsider_parked_seed(&mut self, gid: Gid) {
        // Paused seeds stay paused, but their next admission needs a download
        // slot. A seed queued behind the seed budget can move immediately.
        self.seed_parked.remove(&gid);
        if self.queue.remove_seed_wait(gid) {
            self.queue
                .insert_reserved(ReservedEntry { gid, paused: false }, None);
            self.persist_transition(gid, TaskPhase::Queued).await;
            self.persist_queue_renumber().await;
            self.pump_all().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn full_notice_channel_delivers_the_original_activation_after_drain() {
        let (tx, mut rx) = mpsc::channel(1);
        let gid = Gid::from_u64(7);
        let first = CancellationToken::new();
        let second = CancellationToken::new();
        relay(gid, first.clone(), tx.clone())();
        relay(gid, second.clone(), tx)();
        for expected in [first, second] {
            let notice = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await;
            assert!(
                matches!(notice, Ok(Some(TaskNotice::SeedingStarted { gid: g, activation })) if g == gid && activation == expected)
            );
        }
    }
}
