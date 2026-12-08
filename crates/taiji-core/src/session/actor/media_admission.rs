//! Persist the accepted input before the resolver chooses HLS, DASH or HTTP.
use super::{
    CommandReply, Gid, Job, SessionActor, SessionError, TaskCookieSpec, cookies_from_specs,
    media_task, now_epoch,
};
use crate::session::media::{ProbeSnapshot, media_config_from_admission, media_config_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Instant;
use taiji_media::FormatTree;
use taiji_store::persist::{MediaAdmission, TASK_KIND_MEDIA, TaskCookieRow};

#[derive(Serialize, Deserialize)]
struct PendingInput<Tree = FormatTree> {
    url: String,
    directory: String,
    config: String,
    // Only a tree already validated in the server's probe cache reaches disk.
    probe: Option<(bool, Tree)>,
}

impl SessionActor {
    pub(super) async fn add_media(
        &mut self,
        url: String,
        options: BTreeMap<String, String>,
        cookies: Vec<TaskCookieSpec>,
        position: Option<usize>,
    ) -> Result<CommandReply, SessionError> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(SessionError::failed(
                "taiji.option.invalid: media entries are http(s) URLs",
            ));
        }
        let hash = if self.persist.is_some() {
            let identity_options: BTreeMap<_, _> = options
                .iter()
                .filter(|(key, _)| key.as_str() != "gid")
                .collect();
            let serialized = serde_json::to_vec(&(&url, identity_options, &cookies, position))
                .map_err(|e| SessionError::failed(e.to_string()))?;
            Sha256::digest(serialized).to_vec()
        } else {
            Vec::new()
        };
        if let (Some(writer), Some(key)) = (&self.persist, options.get("gid"))
            && key.len() == 16
            && key.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(prior) = writer
                .media_request_hash(&key.to_ascii_lowercase())
                .await
                .map_err(|e| SessionError::failed(e.to_string()))?
        {
            if prior != hash {
                return Err(SessionError::failed(
                    "GID already admitted with different media input",
                ));
            }
            let raw =
                u64::from_str_radix(key, 16).map_err(|e| SessionError::failed(e.to_string()))?;
            return Ok(CommandReply::Gid(Gid::from_u64(raw)));
        }
        let paused = options
            .get("pause")
            .is_some_and(|v| v == "true" || v == "1");
        let mut cfg = media_task::media_cfg_from_options(&url, &options, &cookies, &self.global)?;
        if let Some(token) = options
            .get("probe-token")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            cfg.probe_snapshot = Some(
                self.probe_face
                    .consume(token, &url)
                    .map_err(|e| SessionError::failed(e.to_string()))?,
            );
        }
        self.check_queue_admission(0)?;
        if self.persist.is_none() && !cookies.is_empty() {
            return Err(SessionError::failed(
                "taiji.option.invalid: media task cookies require session storage",
            ));
        }
        let gid = self.allocate_task_gid(&options)?;
        cfg.gid = gid.to_string();
        if let Some(writer) = self.persist.clone() {
            let input = PendingInput {
                url,
                directory: cfg.output_dir.display().to_string(),
                config: media_config_json(&cfg),
                probe: cfg.probe_snapshot.as_ref().map(|s| (s.direct, &s.tree)),
            };
            let pending_json = serde_json::to_string(&input).map_err(|e| {
                self.gid.cancel_admission(gid);
                SessionError::failed(e.to_string())
            })?;
            let rows = cookies_from_specs(&cookies)
                .into_iter()
                .map(|c| TaskCookieRow {
                    gid: cfg.gid.clone(),
                    task_kind: TASK_KIND_MEDIA.into(),
                    name: c.name,
                    domain: c.domain,
                    path: c.path,
                    value: c.value,
                    expires_utc: c.expires,
                    secure: c.secure,
                    host_only: c.host_only,
                    creation_utc: now_epoch(),
                })
                .collect();
            let queue_pos = self.row_seq();
            let order = self.admission_suffix(position);
            let admission = MediaAdmission {
                gid: cfg.gid.clone(),
                request_hash: hash,
                queue_pos,
                paused,
                pending_json,
            };
            if let Err(error) = writer.admit_media(admission, rows, order.clone()).await {
                self.gid.cancel_admission(gid);
                return Err(SessionError::failed(format!(
                    "media admission failed: {error}"
                )));
            }
            self.accept_admission_order(&order);
        }
        self.jobs.insert(
            gid,
            Job::Media(Box::new(media_task::MediaJob {
                cfg,
                cookie_specs: cookies,
            })),
        );
        self.enqueue(gid, paused, position);
        Ok(CommandReply::Gid(gid))
    }

    pub(super) async fn restore_media_admissions(&mut self) -> Vec<(i64, Gid, bool)> {
        let Some(writer) = &self.persist else {
            return vec![];
        };
        let rows = match writer.load_pending_media().await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error,"cannot load pending media admissions");
                return vec![];
            }
        };
        let mut reserved = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(raw) = u64::from_str_radix(&row.gid, 16) else {
                tracing::warn!(gid=%row.gid,"invalid pending media GID");
                continue;
            };
            let gid = Gid::from_u64(raw);
            let input: PendingInput = match serde_json::from_str(&row.pending_json) {
                Ok(input) => input,
                Err(error) => {
                    tracing::warn!(%gid,%error,"invalid pending media input");
                    continue;
                }
            };
            self.gid.reserve(raw);
            let mut cfg =
                media_config_from_admission(&row.gid, &input.url, &input.directory, &input.config);
            cfg.probe_snapshot = input.probe.map(|(direct, tree)| ProbeSnapshot {
                url: input.url,
                tree,
                direct,
                born: Instant::now(),
            });
            if self.global.motrix_startup_hold {
                self.queue.startup_held.insert(gid, !row.paused);
            }
            self.jobs.insert(
                gid,
                Job::Media(Box::new(media_task::MediaJob {
                    cfg,
                    cookie_specs: vec![],
                })),
            );
            reserved.push((row.queue_pos, gid, row.paused));
        }
        reserved
    }
}
