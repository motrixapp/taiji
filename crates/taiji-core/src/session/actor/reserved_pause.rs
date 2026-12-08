//! A waiting task's queue flag and restore mirrors change only after its
//! writer has accepted the user's command.
use super::{
    Gid, HttpJob, Job, PersistHandle, SessionActor, SessionError, TaskPhase, media_task::MediaJob,
    now_epoch,
};
use taiji_store::persist::PersistOutcome;

impl SessionActor {
    /// A cancelled driver may have committed its earlier pause after
    /// unpauseAll. Reconcile before it can reclaim a slot or be restored.
    pub(super) async fn resume_after_driver_pause(&mut self, gid: Gid) {
        if let Err(error) = self.set_reserved_paused(gid, false).await {
            if let Some(entry) = self.queue.reserved_entry_mut(gid) {
                entry.paused = true;
            }
            tracing::warn!(%gid, %error, "could not resume stopped driver; task remains paused for retry");
        }
    }

    pub(super) async fn set_reserved_paused(
        &mut self,
        gid: Gid,
        paused: bool,
    ) -> Result<(), SessionError> {
        let phase = if paused {
            TaskPhase::Paused
        } else {
            self.reserved_state(gid)
        };
        match self.jobs.get_mut(&gid) {
            Some(Job::Media(job)) => {
                if let Some(writer) = &self.persist {
                    job.commit_reserved_pause(writer, gid, paused).await?;
                }
            }
            Some(Job::Http(job)) => {
                job.commit_reserved_phase(self.persist.as_ref(), gid, phase)
                    .await?
            }
            _ => self.commit_torrent_phase(gid, phase).await?,
        }
        if let Some(entry) = self.queue.reserved_entry_mut(gid) {
            entry.paused = paused;
        }
        if paused && let Some(resume) = self.queue.startup_held.get_mut(&gid) {
            *resume = false;
        }
        Ok(())
    }
}

impl MediaJob {
    pub(super) async fn commit_reserved_pause(
        &mut self,
        writer: &PersistHandle,
        gid: Gid,
        paused: bool,
    ) -> Result<(), SessionError> {
        let row = writer
            .set_reserved_media_pause(&gid.to_string(), paused)
            .await
            .map_err(|e| {
                SessionError::failed(format!("cannot persist media intent for GID#{gid}: {e}"))
            })?;
        let Some(row) = row else {
            // The writer committed the pause on the unresolved admission.
            return if self.cfg.restore.is_none() {
                Ok(())
            } else {
                Err(SessionError::failed(format!(
                    "missing media row for GID#{gid}"
                )))
            };
        };
        let stored =
            TaskPhase::parse_v1(&row.state).map_err(|e| SessionError::failed(e.to_string()))?;
        if stored.is_terminal() || (stored == TaskPhase::Paused) != paused {
            return Err(SessionError::failed(format!(
                "media task {gid} is {}",
                row.state
            )));
        }
        self.cfg.restore = Some(row);
        Ok(())
    }
}

impl HttpJob {
    async fn commit_reserved_phase(
        &mut self,
        writer: Option<&PersistHandle>,
        gid: Gid,
        phase: TaskPhase,
    ) -> Result<(), SessionError> {
        let Some(mut row) = self
            .mirror
            .as_ref()
            .map(|m| crate::lock(m).clone())
            .or_else(|| self.restore.clone())
        else {
            return Ok(());
        };
        row.state = phase.as_v1_str().into();
        row.updated_at = now_epoch();
        if let Some(writer) = writer {
            let outcome = writer.upsert_http_task(row.clone()).await.map_err(|e| {
                SessionError::failed(format!("cannot persist HTTP intent for GID#{gid}: {e}"))
            })?;
            // Skipped also covers a terminal row refusing a stale mirror.
            if outcome == PersistOutcome::SkippedUnchanged {
                let stored = writer
                    .load_http_task(&row.gid)
                    .await
                    .map_err(|e| SessionError::failed(e.to_string()))?;
                if !stored.is_some_and(|s| s.row.state == row.state) {
                    return Err(SessionError::failed(format!(
                        "HTTP task {gid} changed state"
                    )));
                }
            }
        }
        if let Some(mirror) = &self.mirror {
            *crate::lock(mirror) = row.clone();
        }
        self.restore = Some(row);
        Ok(())
    }
}
