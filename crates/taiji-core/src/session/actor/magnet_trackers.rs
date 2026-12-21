//! Compare-and-swap for an unresolved magnet. Stage validation and the
//! durable change run on the session actor, never across two RPC requests.
use super::{BTreeMap, CommandReply, Job, SessionActor, SessionError};
use crate::magnet::{ResolutionMilestone, ResolutionState};
use std::collections::HashSet;
use taiji_bt::tracker::http::parse_announce_url;

pub(super) fn validate(urls: &[String]) -> Result<(), SessionError> {
    let mut seen = HashSet::new();
    if urls.len() > 256 || urls.iter().map(String::len).sum::<usize>() > 65536
        || urls.iter().any(|url| {
            url.len() > 8192 || !seen.insert(url)
                || url.contains([',', '#']) || url.chars().any(|c| c.is_control() || c.is_whitespace())
                || !matches!(parse_announce_url(url), Ok(parsed) if parsed.port != 0 && !parsed.host.contains('@'))
        }) {
        return Err(SessionError::failed("Invalid discovery tracker list"));
    }
    Ok(())
}

impl SessionActor {
    pub(super) async fn replace_magnet_trackers(
        &mut self,
        raw: &str,
        attempt: u64,
        revision: u32,
        urls: Vec<String>,
    ) -> Result<CommandReply, SessionError> {
        let gid = self.resolve_gid(raw)?;
        let stale = || SessionError::failed("Magnet discovery changed; refresh before editing");
        let Some(Job::Magnet(job)) = self.jobs.get(&gid) else {
            return Err(stale());
        };
        let snapshot = self
            .magnet_services
            .resolution(gid)
            .ok_or_else(stale)?
            .snapshot();
        if raw != gid.to_string()
            || job.upgraded
            || snapshot.attempt_id != attempt
            || snapshot.state == ResolutionState::Ready
            || snapshot
                .milestones
                .contains_key(&ResolutionMilestone::InfoVerified)
            || snapshot.no_sources
        {
            return Err(stale());
        }
        validate(&urls)?;
        let current = job.options.tracker_revision.unwrap_or(0);
        // The old version and identical ordered replacement identify a lost reply.
        if job.options.tracker_revision.is_some()
            && job.tiers.iter().map(|(_, url)| url).eq(urls.iter())
            && (revision == current || revision.checked_add(1) == Some(current))
        {
            return Ok(CommandReply::Accepted);
        }
        if current != revision {
            return Err(stale());
        }
        self.change_option(
            gid,
            BTreeMap::from([("bt-tracker".to_owned(), urls.join(","))]),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::validate;
    #[test]
    fn rejects_ambiguous_lists_before_dispatch() {
        assert!(validate(&[]).is_ok());
        for value in [
            "http://a,b",
            "udp://a",
            "https://a/x\ny",
            "ws://host",
            "http://user@host:80",
        ] {
            assert!(validate(&[value.into()]).is_err());
        }
        assert!(validate(&["https://a".into(), "https://a".into()]).is_err());
        assert!(validate(&["http://127.0.0.1:9000/announce".into()]).is_ok());
    }
}
