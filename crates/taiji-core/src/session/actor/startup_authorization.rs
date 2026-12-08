//! Host reconciliation is scoped to one daemon session. Listing or retrying
//! authorization never changes the persisted pause/run intent.
use super::{CommandReply, Gid, SessionActor, SessionError};
use std::ops::Bound::{Excluded, Unbounded};

fn exact_gid(raw: &str) -> Result<Gid, SessionError> {
    if raw.len() == 16
        && raw.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(n) = u64::from_str_radix(raw, 16)
        && n != 0
    {
        return Ok(Gid::from_u64(n));
    }
    Err(SessionError::failed("expected a full nonzero startup GID"))
}

impl SessionActor {
    pub(super) fn list_startup_tasks(
        &self,
        after: Option<&str>,
    ) -> Result<CommandReply, SessionError> {
        let start = after
            .map(exact_gid)
            .transpose()?
            .map_or(Unbounded, Excluded);
        let mut remaining = self.queue.startup_held.range((start, Unbounded));
        let tasks: Vec<_> = remaining
            .by_ref()
            .take(256)
            .map(|(&gid, &resume)| (gid, resume))
            .collect();
        let next_after = remaining
            .next()
            .and_then(|_| tasks.last().map(|(gid, _)| *gid));
        Ok(CommandReply::StartupTasks {
            session_id: self.session_id.clone(),
            hold_enabled: self.global.motrix_startup_hold,
            tasks,
            next_after,
        })
    }

    fn check_startup_session(&self, session_id: &str) -> Result<(), SessionError> {
        if session_id != self.session_id || !self.global.motrix_startup_hold {
            return Err(SessionError::failed(
                "startup authorization belongs to a different or unguarded session",
            ));
        }
        Ok(())
    }

    pub(super) async fn discard_startup_task(
        &mut self,
        session_id: &str,
        raw: &str,
    ) -> Result<CommandReply, SessionError> {
        self.check_startup_session(session_id)?;
        let gid = exact_gid(raw)?;
        if self.queue.startup_held.contains_key(&gid) {
            self.force_remove(gid).await?;
        }
        Ok(CommandReply::Accepted)
    }

    pub(super) fn release_startup_tasks(
        &mut self,
        session_id: &str,
        gids: &[String],
    ) -> Result<CommandReply, SessionError> {
        self.check_startup_session(session_id)?;
        if gids.len() > 1000 {
            return Err(SessionError::failed("too many startup tasks"));
        }
        let validated = gids
            .iter()
            .map(|g| exact_gid(g))
            .collect::<Result<Vec<_>, _>>()?;
        for gid in validated {
            if self.queue.startup_held.get(&gid) == Some(&true)
                && !self.awaiting_torrent_selection(gid)
            {
                self.queue.startup_held.remove(&gid);
            }
        }
        Ok(CommandReply::Accepted)
    }
}
