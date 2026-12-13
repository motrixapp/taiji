//! The open-files limit, raised once at startup.
//!
//! Every connection is one descriptor: a BT peer, an HTTP fetch, a probe
//! of a url-list entry. A process started from a terminal or the Finder
//! on macOS gets 256 of them (`launchctl limit maxfiles`), and a popular
//! torrent spends them in seconds. Measured on a torrent with 458
//! mirrors and a full peer list, under that limit: 43 descriptors one
//! second after start, 220 after six, 262 after eight — about 120 peer
//! dials in flight next to the established ones — and the next socket
//! operation fails. The JSON-RPC listener logged `Too many open files`
//! and lost its client; the download took 42.9 s instead of 16-18 s.
//! Linux starts at 1024 or higher; here the limit is simply too low for
//! what the engine does.
//!
//! The soft limit is raised to [`NOFILE_CEILING`], or to the hard limit
//! when that is lower. An "unlimited" hard limit does not mean every
//! value is accepted: macOS refuses a soft limit above
//! `kern.maxfilesperproc`, so the request walks down a ladder until one
//! is taken. Nothing happens when the soft limit is already high enough;
//! `BH_NOFILE_RAISE=0` turns the raise off.

use rustix::process::{Resource, Rlimit};

/// The soft limit asked for: room for a few thousand connections.
pub(crate) const NOFILE_CEILING: u64 = 10_240;

/// The values tried from the target down (each one is a power of two
/// times 512; a platform with a lower ceiling takes a later rung).
const NOFILE_LADDER: [u64; 5] = [10_240, 4_096, 2_048, 1_024, 512];

/// The soft limit to ask for: `None` when the current one is already
/// high enough or cannot be raised (`soft`/`hard` = `None` for
/// "unlimited").
pub(crate) fn nofile_target(soft: Option<u64>, hard: Option<u64>) -> Option<u64> {
    let soft = soft?;
    let cap = hard.unwrap_or(u64::MAX).min(NOFILE_CEILING);
    (cap > soft).then_some(cap)
}

/// The values to try, from the target down.
pub(crate) fn nofile_ladder(target: u64) -> impl Iterator<Item = u64> {
    NOFILE_LADDER.into_iter().filter(move |v| *v <= target)
}

/// What [`raise_nofile`] did (for the startup log line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NofileRaised {
    pub(crate) from: u64,
    pub(crate) to: u64,
}

/// Raise this process's open-files soft limit ([`nofile_target`]), trying
/// the ladder until the platform takes a value. The hard limit is left
/// as it is. `None` = nothing to do, or no rung accepted (the limit stays
/// what it was; the engine runs as before).
pub(crate) fn raise_nofile() -> Option<NofileRaised> {
    let limit = rustix::process::getrlimit(Resource::Nofile);
    let target = nofile_target(limit.current, limit.maximum)?;
    for to in nofile_ladder(target) {
        let asked = Rlimit {
            current: Some(to),
            maximum: limit.maximum,
        };
        if rustix::process::setrlimit(Resource::Nofile, asked).is_ok() {
            return Some(NofileRaised {
                from: limit.current.unwrap_or(u64::MAX),
                to,
            });
        }
    }
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn nofile() -> Rlimit {
        rustix::process::getrlimit(Resource::Nofile)
    }

    /// Target decision table: already high enough / unlimited soft /
    /// hard limit below the ceiling / unlimited hard limit / hard limit
    /// not above the soft one.
    #[test]
    fn nofile_target_decision_table() {
        assert_eq!(
            nofile_target(Some(256), Some(u64::MAX)),
            Some(NOFILE_CEILING)
        );
        assert_eq!(nofile_target(Some(256), None), Some(NOFILE_CEILING));
        assert_eq!(
            nofile_target(Some(256), Some(1024)),
            Some(1024),
            "the hard limit caps the ask"
        );
        assert_eq!(
            nofile_target(Some(1024), Some(1024)),
            None,
            "at the hard limit already"
        );
        assert_eq!(
            nofile_target(Some(256), Some(256)),
            None,
            "a hard limit of 256: nothing to raise"
        );
        assert_eq!(
            nofile_target(Some(NOFILE_CEILING), None),
            None,
            "already there"
        );
        assert_eq!(
            nofile_target(Some(NOFILE_CEILING + 1), None),
            None,
            "above the ceiling: left alone"
        );
        assert_eq!(
            nofile_target(None, Some(1024)),
            None,
            "unlimited soft limit"
        );
    }

    /// The ladder runs from the target down and never above it.
    #[test]
    fn nofile_ladder_decision_table() {
        let ladder = |target: u64| nofile_ladder(target).collect::<Vec<_>>();
        assert_eq!(
            ladder(NOFILE_CEILING),
            vec![10_240, 4_096, 2_048, 1_024, 512]
        );
        assert_eq!(ladder(4096), vec![4_096, 2_048, 1_024, 512]);
        assert_eq!(ladder(1000), vec![512]);
        assert!(ladder(511).is_empty());
    }

    /// A soft limit of 256 is raised (to a rung of the ladder, never past
    /// the ceiling or the hard limit); the hard limit is not touched; the
    /// reported pair is the old and the new soft limit.
    #[test]
    fn a_low_soft_limit_is_raised_and_the_hard_limit_is_left_alone() {
        let before = nofile();
        // A hard limit too low to test under (a sandboxed runner): the
        // table above covers the decision; nothing to show here.
        let Some(hard) = before.maximum.filter(|h| *h >= 1024) else {
            return;
        };
        let low = Rlimit {
            current: Some(256),
            maximum: before.maximum,
        };
        rustix::process::setrlimit(Resource::Nofile, low).unwrap_or_else(|e| panic!("lower: {e}"));
        let raised = raise_nofile();
        let after = nofile();
        let restored = rustix::process::setrlimit(Resource::Nofile, before).is_ok();
        let raised = raised.unwrap_or_else(|| panic!("a soft limit of 256 is raised"));
        assert_eq!(raised.from, 256);
        assert!(
            raised.to > 256 && raised.to <= NOFILE_CEILING && raised.to <= hard,
            "the new soft limit is a rung under the ceiling and the hard limit: {}",
            raised.to
        );
        assert_eq!(after.current, Some(raised.to));
        assert_eq!(
            after.maximum, before.maximum,
            "the hard limit is not touched"
        );
        assert!(restored, "the test puts the limit back");
    }

    /// With the soft limit already at or past the target nothing is
    /// asked of the platform and the limits are unchanged.
    #[test]
    fn nothing_is_asked_when_the_soft_limit_is_high_enough() {
        let before = nofile();
        if nofile_target(before.current, before.maximum).is_some() {
            return; // covered by the test above
        }
        assert_eq!(raise_nofile(), None);
        assert_eq!(nofile(), before);
    }
}
