//! `taiji.getMediaPreview` — the play-while-downloading face. Read-only
//! over the session: the reply is read off the task's live registry,
//! its waiting job's registry or its ledger, and the only disk effect
//! is the derived preview playlists inside the task's own staging tree,
//! written off the actor's thread.
use super::*;
use crate::session::command::{MediaPreviewReply, MediaPreviewTrack};
use crate::session::media::media_track_records;
use taiji_media::preview::{self, PreviewMaterial, PreviewPlan, PreviewStatus};

impl SessionActor {
    /// Resolve the task, pick the freshest plan source and materialize
    /// the snapshot. The persisted row decides the task family and the
    /// terminal state; a `done` task has no staging tree left, so its
    /// reply names the product.
    pub(super) async fn get_media_preview(&self, gid: Gid) -> Result<CommandReply, SessionError> {
        let text = gid.to_string();
        let row = match self.persist.as_ref() {
            Some(p) => p.load_media_task(&text).await.map_err(|e| {
                SessionError::failed(format!("GID#{gid} preview row read failed: {e}"))
            })?,
            None => None,
        };
        let live = self
            .running
            .get(&gid)
            .and_then(|t| t.backend.media_live())
            .cloned();
        let queued = match self.jobs.get(&gid) {
            Some(Job::Media(mj)) => Some((mj.cfg.staging_gid_dir(), mj.cfg.preview.clone())),
            _ => None,
        };
        if row.is_none() && live.is_none() && queued.is_none() {
            return Err(SessionError::failed(format!(
                "GID#{gid} is not a media task"
            )));
        }
        // A finished task has no staging tree left: the product plays.
        if let Some(row) = &row
            && row.state == taiji_media::MediaPhase::Done.as_str()
        {
            let output_path = row
                .output_name
                .as_ref()
                .map(|name| PathBuf::from(&row.output_path).join(name))
                .map(|p| p.display().to_string());
            return Ok(preview_reply(MediaPreviewReply {
                output_path,
                ..bare_reply(MediaPreviewReply::FINISHED, true)
            }));
        }

        // The freshest plan wins: the running driver's registry, then
        // the waiting job's (a paused task keeps its last run's
        // cursors), then the persisted plan file with the ledger rows
        // of a task no run has covered in this session.
        let registry = live
            .as_ref()
            .and_then(|l| crate::lock(l).preview.clone())
            .or_else(|| queued.as_ref().and_then(|(_, feed)| feed.clone()));
        let plan = registry.map_or_else(PreviewPlan::default, |feed| feed.plan());
        // The staging tree: the waiting job's config derives it
        // whatever phase the task is in; a task known only by its row
        // (a finished one) takes the row's.
        let staging_dir = queued
            .as_ref()
            .map(|(dir, _)| dir.clone())
            .or_else(|| {
                live.as_ref()
                    .map(|l| PathBuf::from(crate::lock(l).staging_dir.clone()))
            })
            .or_else(|| row.as_ref().map(|r| PathBuf::from(&r.staging_dir)))
            .unwrap_or_default();
        let kind = row
            .as_ref()
            .map_or_else(
                || {
                    live.as_ref().map_or("hls", |l| {
                        let kind = crate::lock(l).kind;
                        if kind.is_empty() { "hls" } else { kind }
                    })
                },
                |r| r.kind.as_str(),
            )
            .to_string();
        let rows = if !plan.tracks.iter().any(|t| t.started())
            && let Some(p) = self.persist.as_ref()
        {
            Some(media_track_records(p, &text).await.map_err(|e| {
                SessionError::failed(format!("GID#{gid} preview ledger read failed: {e}"))
            })?)
        } else {
            None
        };
        let material = tokio::task::spawn_blocking(move || {
            let plan = match rows {
                Some(rows) => {
                    let file = preview::PlanFile::read(&staging_dir)?;
                    preview::plan_from_ledger(&kind, &rows, file.as_ref())
                }
                None => plan,
            };
            if plan.tracks.is_empty() {
                return Ok(None);
            }
            preview::materialize_preview(&staging_dir, &plan).map(Some)
        })
        .await
        .map_err(|e| SessionError::failed(format!("GID#{gid} preview task failed: {e}")))?
        .map_err(|e| SessionError::failed(format!("GID#{gid} preview failed: {e}")))?;
        Ok(match material {
            Some(material) => preview_reply(reply_of(material)),
            None => preview_reply(MediaPreviewReply {
                reason: Some("the task's tracks are not planned yet".to_string()),
                ..bare_reply(MediaPreviewReply::PENDING, false)
            }),
        })
    }
}

/// The reply fields every status shares.
fn bare_reply(status: &'static str, complete: bool) -> MediaPreviewReply {
    MediaPreviewReply {
        status,
        reason: None,
        playlist: None,
        complete,
        duration_ms: 0,
        total_duration_ms: 0,
        output_path: None,
        tracks: Vec::new(),
    }
}

/// The materialized snapshot as the command reply.
fn reply_of(material: PreviewMaterial) -> MediaPreviewReply {
    MediaPreviewReply {
        status: match material.status {
            PreviewStatus::Ready => MediaPreviewReply::READY,
            PreviewStatus::Pending => MediaPreviewReply::PENDING,
            PreviewStatus::Unsupported => MediaPreviewReply::UNSUPPORTED,
        },
        reason: material.reason,
        playlist: material.playlist.map(|p| p.display().to_string()),
        complete: material.complete,
        duration_ms: material.duration_ms,
        total_duration_ms: material.total_duration_ms,
        output_path: None,
        tracks: material
            .tracks
            .iter()
            .map(|t| MediaPreviewTrack {
                label: t.label.clone(),
                kind: t.kind.as_str(),
                segments_listed: t.segments_listed,
                segments_delivered: t.segments_delivered,
                segments_total: t.segments_total,
                bytes: t.bytes,
            })
            .collect(),
    }
}

fn preview_reply(reply: MediaPreviewReply) -> CommandReply {
    CommandReply::MediaPreview(Box::new(reply))
}
