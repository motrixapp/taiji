//! The object form of taiji.moveStorage is for hosts which own the
//! filesystem transaction. It never moves, replaces, or deletes a file.
//! Preflight and commit use the same paused job and output mapping. A
//! replay after a lost reply can only confirm that exact destination.
use std::path::{Component, Path};

use super::*;

fn payload_path(value: &str) -> Result<PathBuf, SessionError> {
    let path = Path::new(value);
    if !path.is_absolute()
        || path.file_name().is_none()
        || value.contains('\0')
        || path.components().any(|p| matches!(p, Component::ParentDir))
    {
        return Err(SessionError::failed("invalid payload root"));
    }
    Ok(path.to_path_buf())
}

impl SessionActor {
    pub(super) async fn bind_storage(
        &mut self,
        raw_gid: String,
        source: String,
        target: String,
        multi_file: bool,
        preflight: bool,
    ) -> Result<CommandReply, SessionError> {
        let gid = self.resolve_gid(&raw_gid)?;
        let source = payload_path(&source)?;
        let target = payload_path(&target)?;
        if (source != target && (source.starts_with(&target) || target.starts_with(&source)))
            || (!preflight && source == target)
            || self.persist.is_none()
            || !matches!(self.queue.find(gid), Some(Location::ReservedPaused))
            || self.running.contains_key(&gid)
            || self.moving.contains_key(&gid)
            || self.renaming.contains_key(&gid)
            || self.checking_deferred.contains(&gid)
            || self.queue.startup_held.get(&gid) == Some(&true)
        {
            return Err(SessionError::failed(
                "storage binding requires a paused torrent",
            ));
        }
        let (Some(Job::Torrent(tj)), Some((row, files))) =
            (self.jobs.get(&gid), self.rows.get(&gid.to_string()))
        else {
            return Err(SessionError::failed("no persistent torrent to bind"));
        };
        let mut cfg = PersistedTaskConfig::from_json(&row.config_json);
        if cfg.selection_pending
            || cfg.move_pending.is_some()
            || cfg.rename_pending.is_some()
            || cfg.output_paths.is_empty()
            || tj.metainfo.multi_file
            || tj
                .metainfo
                .meta
                .files
                .iter()
                .enumerate()
                .any(|(index, file)| {
                    !file.padding
                        && (!cfg.output_paths.contains_key(&index)
                            || !output_paths::is_safe_rel(&file.path))
                })
        {
            return Err(SessionError::failed(
                "storage binding requires a settled output mapping",
            ));
        }

        // Mapped multi-file torrents are flattened relative to the
        // authorized root, including torrents with only one real file.
        let (current, next_dir, new_name) = if multi_file {
            (tj.dir.clone(), target.clone(), None)
        } else {
            let [file] = tj.metainfo.meta.files.as_slice() else {
                return Err(SessionError::failed("expected a single mapped file"));
            };
            let Some((dir, name)) = target.parent().zip(target.file_name()) else {
                return Err(SessionError::failed("invalid single file target"));
            };
            if file.padding
                || file.path.components().count() != 1
                || !output_paths::is_safe_rel(Path::new(name))
            {
                return Err(SessionError::failed("invalid mapped file name"));
            }
            (
                tj.dir.join(&file.path),
                dir.to_path_buf(),
                Some(PathBuf::from(name)),
            )
        };
        if current != source && (preflight || current != target) {
            return Err(SessionError::failed("storage binding source mismatch"));
        }
        // Locating a payload after an external move must also work if
        // the original directory no longer exists. Preflight checks the
        // durable mapping, while commit checks the new payload.
        if preflight {
            return Ok(CommandReply::Accepted);
        }
        tokio::task::spawn_blocking(move || {
            std::fs::symlink_metadata(&target)
                .is_ok_and(|m| if multi_file { m.is_dir() } else { m.is_file() })
        })
        .await
        .ok()
        .filter(|exists| *exists)
        .ok_or_else(|| SessionError::failed("missing or unsafe storage payload"))?;
        let mut next_files = None;
        if let Some(name) = &new_name {
            let mut rows = files.clone();
            let file = rows
                .iter_mut()
                .find(|file| file.file_index == 0)
                .ok_or_else(|| SessionError::failed("missing mapped torrent file"))?;
            file.path = name.display().to_string();
            next_files = Some(rows);
            cfg.file_renames.insert(0, name.clone());
        }
        cfg.dir = next_dir.display().to_string();
        let committed = self
            .persist_torrent_candidate(gid, &cfg, Some(&cfg.dir), next_files)
            .await?;
        if let Some(Job::Torrent(job)) = self.jobs.get_mut(&gid) {
            job.dir = next_dir;
            if let Some(name) = new_name {
                Arc::make_mut(&mut job.metainfo).meta.files[0].path = name.clone();
                job.file_renames.insert(0, name);
            }
        }
        self.commit_torrent_row_mirror(gid, committed);
        Ok(CommandReply::Accepted)
    }
}
