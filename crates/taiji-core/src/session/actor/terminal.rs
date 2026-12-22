//! A BT result becomes visible after its SQLite commit. If storage is unavailable,
//! retain the finished result for retry without occupying a download or seed slot.
use super::{
    DownloadResultEntry, Gid, HookRunner, SessionActor, StatusKind, StopIntent, TaskPhase,
    TorrentFileRow, TorrentRow, fire_stop_family, stop_family_kind,
};
use crate::session::queue::RetireOutcome;
use std::sync::Arc;

pub(super) struct PendingResult {
    entry: DownloadResultEntry,
    row: TorrentRow,
    upgraded_files: Option<Vec<TorrentFileRow>>,
    notify: bool,
    hook: Option<Arc<HookRunner>>,
}

impl PendingResult {
    pub(super) fn gid(&self) -> Gid {
        self.entry.gid
    }
}

impl SessionActor {
    pub(super) async fn torrent_result(
        &self,
        raw: &str,
    ) -> Result<super::CommandReply, super::SessionError> {
        let gid = Gid::from_full_hex(raw)
            .ok_or_else(|| super::SessionError::failed("expected a full nonzero torrent GID"))?;
        let writer = self
            .persist
            .as_ref()
            .ok_or_else(|| super::SessionError::failed("session storage is not enabled"))?;
        let outcome = writer
            .load_torrent_outcome(&gid.to_string())
            .await
            .map_err(|e| super::SessionError::failed(e.to_string()))?;
        let (status, error_message, info_hash) = match outcome {
            Some(result) => {
                let status = match result.phase {
                    TaskPhase::Done => StatusKind::Complete,
                    TaskPhase::Error => StatusKind::Error,
                    phase => {
                        return Err(super::SessionError::failed(format!(
                            "unexpected terminal phase {phase:?}"
                        )));
                    }
                };
                (Some(status), result.error_message, result.info_hash)
            }
            None => (None, None, None),
        };
        Ok(super::CommandReply::TorrentResult {
            gid,
            info_hash,
            status,
            error_message,
        })
    }

    pub(super) fn retire_entry(
        &mut self,
        entry: DownloadResultEntry,
        notify: bool,
        upgraded: bool,
    ) -> std::pin::Pin<Box<impl Future<Output = RetireOutcome> + '_>> {
        // Keep the writer request and owned result off the activation future's stack.
        Box::pin(async move {
            let gid = entry.gid;
            let seed = self.queue.seeding_intent(gid);
            let intent = seed.or_else(|| self.queue.active_intent(gid));
            let hook = self.running.get(&gid).and_then(|t| t.hook.clone());
            let status = entry.status;
            if intent == Some(StopIntent::Running)
                && matches!(status, StatusKind::Complete | StatusKind::Error)
                && let Some((mut row, files)) = self.rows.remove(&gid.to_string())
            {
                row.state = if status == StatusKind::Complete {
                    TaskPhase::Done
                } else {
                    TaskPhase::Error
                }
                .as_v1_str()
                .into();
                row.error_msg.clone_from(&entry.error_message);
                if seed.is_some() {
                    self.queue.remove_seeding(gid);
                } else {
                    self.queue.drop_active(gid);
                }
                self.commit_bt_result(PendingResult {
                    entry,
                    row,
                    upgraded_files: upgraded.then_some(files),
                    notify,
                    hook,
                })
                .await;
                return RetireOutcome::Result;
            }
            let result = if seed.is_some() {
                self.queue.retire_seeding(gid, entry)
            } else {
                self.queue.retire_active(gid, entry)
            };
            if notify && intent.is_some() && result == RetireOutcome::Result {
                self.deliver_terminal(gid, status, hook.as_ref());
            }
            result
        })
    }

    fn deliver_terminal(&self, gid: Gid, status: StatusKind, hook: Option<&Arc<HookRunner>>) {
        if status == StatusKind::Complete {
            self.metrics.note_task_completed();
        }
        fire_stop_family(hook, status);
        if let Some(kind) = stop_family_kind(status) {
            self.publish(gid, kind);
        }
    }

    async fn commit_bt_result(&mut self, result: PendingResult) {
        let gid = result.gid();
        if let Some(writer) = &self.persist {
            let commit = match &result.upgraded_files {
                Some(files) => {
                    writer
                        .upsert_torrent(result.row.clone(), files.clone())
                        .await
                }
                None => writer.insert_download_result(result.row.clone()).await,
            };
            if let Err(error) = commit {
                tracing::warn!(%gid, %error, "BT terminal commit pending; retaining result for retry");
                self.pending_results.push_back(result);
                return;
            }
        }
        let status = result.entry.status;
        self.queue.record_result(result.entry);
        if result.notify {
            self.deliver_terminal(gid, status, result.hook.as_ref());
        }
    }

    pub(super) async fn retry_bt_result(&mut self) {
        if let Some(result) = self.pending_results.pop_front() {
            Box::pin(self.commit_bt_result(result)).await;
        }
    }
}
