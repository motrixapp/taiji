//! Model the BT queue at scheduling boundaries with two GIDs and one slot in
//! each pool. A seed-budget park here is the already-drained transfer: the
//! actor tests exercise the intervening asynchronous stop, stale activation
//! notifications, and SQLite acknowledgement. No clocks or engines run here.

use super::super::view::StatusKind;
use super::tests::done;
use super::{Gid, Location, QueueMan, ReservedEntry};
use proptest::{prelude::*, sample::Index};

#[derive(Clone, Copy, Debug)]
enum Event {
    Pause(usize),
    UnpauseAll,
    Complete(usize),
    RestartForOptions(usize),
    ReopenSelection(usize),
    Remove(usize),
    Ended(usize),
    LateSeedNotice(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pool {
    Download,
    Seed,
}

/// What a stop should do. Revocation changes the desired landing directly;
/// the reference has no pause epoch or overlapping request flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Intent {
    Running,
    Pause,
    Revoked,
    Restart,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Waiting { rank: i32, paused: bool },
    Live(Pool, Intent),
    SeedWait,
    Result,
    Gone,
}

#[derive(Clone, Copy, Debug)]
struct Model([State; 2]);

impl Model {
    const INITIAL: Self = Self([
        State::Live(Pool::Download, Intent::Running),
        State::Waiting {
            rank: 1,
            paused: false,
        },
    ]);

    /// Apply a possible delivery. Inapplicable inputs (e.g. an option restart
    /// on a waiting task) never reach QueueMan from the session.
    fn apply(&mut self, event: Event, step: i32) -> bool {
        use Event::*;
        use Intent::{Restart, Revoked, Running};
        use Pool::*;
        use State::*;

        match event {
            UnpauseAll => {
                if !self
                    .0
                    .iter()
                    .any(|s| matches!(s, Live(_, Intent::Pause) | Waiting { paused: true, .. }))
                {
                    return false;
                }
                for state in &mut self.0 {
                    match state {
                        Live(_, intent @ Intent::Pause) => *intent = Revoked,
                        Waiting { paused, .. } => *paused = false,
                        _ => {}
                    }
                }
            }
            Pause(id)
            | Complete(id)
            | RestartForOptions(id)
            | ReopenSelection(id)
            | Remove(id)
            | Ended(id)
            | LateSeedNotice(id) => {
                let front = |paused| Waiting {
                    rank: -step,
                    paused,
                };
                self.0[id] = match (event, self.0[id]) {
                    (Complete(_), Live(Download, Running)) if self.has_live(Seed) => SeedWait,
                    (Complete(_), Live(Download, Running)) => Live(Seed, Running),
                    (RestartForOptions(_), Live(Download, Running)) => Live(Download, Restart),
                    (Pause(_), Live(pool, Running | Revoked)) => Live(pool, Intent::Pause),
                    (
                        Pause(_),
                        Waiting {
                            rank,
                            paused: false,
                        },
                    ) => Waiting { rank, paused: true },
                    (Pause(_), SeedWait) => front(true),
                    (Remove(_), Live(pool, intent)) if intent != Intent::Remove => {
                        Live(pool, Intent::Remove)
                    }
                    (Remove(_), Waiting { .. } | SeedWait) => Gone,
                    (Ended(_), Live(_, Intent::Remove | Running)) => Result,
                    (Ended(_), Live(_, Intent::Pause)) => front(true),
                    (Ended(_), Live(_, Revoked | Restart)) => front(false),
                    (ReopenSelection(_), Live(Seed, Intent::Remove)) => Result,
                    (ReopenSelection(_), Live(Seed, intent)) => front(intent == Intent::Pause),
                    (ReopenSelection(_), SeedWait) => Waiting {
                        rank: step + 2,
                        paused: false,
                    },
                    // A former download activation can no longer release its slot.
                    // The same-GID *new active engine* case needs the actor's token check.
                    (LateSeedNotice(_), state) if !matches!(state, Live(Download, _)) => state,
                    _ => return false,
                };
            }
        }
        self.admit();
        true
    }

    fn has_live(&self, pool: Pool) -> bool {
        self.0
            .iter()
            .any(|s| matches!(s, State::Live(p, _) if *p == pool))
    }

    fn admit(&mut self) {
        if !self.has_live(Pool::Seed)
            && let Some(id) = self.0.iter().position(|s| *s == State::SeedWait)
        {
            self.0[id] = State::Live(Pool::Seed, Intent::Running);
        }
        if !self.has_live(Pool::Download)
            && let Some((_, id)) = self
                .0
                .iter()
                .enumerate()
                .filter_map(|(id, s)| match *s {
                    State::Waiting {
                        rank,
                        paused: false,
                    } => Some((rank, id)),
                    _ => None,
                })
                .min()
        {
            self.0[id] = State::Live(Pool::Download, Intent::Running);
        }
    }
}

fn gid(id: usize) -> Gid {
    Gid::from_u64(1 + id as u64)
}

/// Drive the same bookkeeping operations as the session. Dispatch on the
/// queue's actual residence, independently of the reference model.
fn apply(queue: &mut QueueMan, event: Event) {
    use Event::*;
    match event {
        LateSeedNotice(id) => assert!(!queue.begin_seeding(gid(id))),
        UnpauseAll => {
            queue.bump_pause_epoch();
            for e in queue.reserved_snapshot() {
                if let Some(entry) = queue.reserved_entry_mut(e.gid) {
                    entry.paused = false;
                }
            }
        }
        Pause(id) => {
            let g = gid(id);
            if let Some(e) = queue.reserved_entry_mut(g) {
                e.paused = true;
            } else if queue.remove_seed_wait(g) {
                queue.insert_reserved(
                    ReservedEntry {
                        gid: g,
                        paused: true,
                    },
                    Some(0),
                );
            } else {
                assert!(queue.request_user_pause(g));
            }
        }
        Complete(id) => {
            let g = gid(id);
            if queue.seeding_len() == 1 {
                assert!(queue.drop_active(g));
                queue.push_seed_wait(g);
            } else {
                assert!(queue.begin_seeding(g));
            }
        }
        RestartForOptions(id) => {
            assert!(queue.request_restart(gid(id)));
        }
        Remove(id) => {
            let g = gid(id);
            assert!(
                queue.request_remove(g)
                    || queue.request_seed_remove(g)
                    || queue.remove_reserved(g)
                    || queue.remove_seed_wait(g)
            );
        }
        ReopenSelection(id) | Ended(id) => {
            let g = gid(id);
            if matches!(event, ReopenSelection(_)) && queue.remove_seed_wait(g) {
                queue.insert_reserved(
                    ReservedEntry {
                        gid: g,
                        paused: false,
                    },
                    None,
                );
            } else {
                if matches!(event, ReopenSelection(_)) {
                    queue.prepare_download_restart(g);
                }
                if queue.contains_seeding(g) {
                    queue.retire_seeding(g, done(g));
                } else {
                    queue.retire_active(g, done(g));
                }
            }
        }
    }
    queue.admit_next_seed(1);
    queue.fillup(1);
}

fn initial() -> (QueueMan, Model) {
    let mut queue = QueueMan::new();
    for id in 0..2 {
        queue.insert_reserved(
            ReservedEntry {
                gid: gid(id),
                paused: false,
            },
            None,
        );
    }
    queue.fillup(1);
    (queue, Model::INITIAL)
}

fn check(queue: &QueueMan, model: &Model, trace: &[Event]) {
    let mut waiting = Vec::new();
    let mut active = Vec::new();
    let mut seeding = Vec::new();
    let mut results = Vec::new();
    for (id, state) in model.0.iter().copied().enumerate() {
        let g = gid(id);
        let location = match state {
            State::Waiting { rank, paused } => {
                waiting.push((
                    rank,
                    g,
                    if paused {
                        StatusKind::Paused
                    } else {
                        StatusKind::Waiting
                    },
                ));
                Some(if paused {
                    Location::ReservedPaused
                } else {
                    Location::Reserved
                })
            }
            State::Live(Pool::Download, _) => {
                active.push(g);
                Some(Location::Active)
            }
            State::Live(Pool::Seed, _) => {
                seeding.push(g);
                Some(Location::Seeding)
            }
            State::SeedWait => {
                waiting.push((i32::MAX, g, StatusKind::Seeding));
                Some(Location::SeedWaiting)
            }
            State::Result => {
                results.push(g);
                Some(Location::Result)
            }
            State::Gone => None,
        };
        assert_eq!(queue.find(g), location, "GID {g} after {trace:?}");
    }
    waiting.sort_by_key(|e| e.0);
    let expected: Vec<_> = waiting.into_iter().map(|(_, g, s)| (g, s)).collect();
    let observed: Vec<_> = queue
        .waiting_snapshot()
        .iter()
        .map(|e| (e.gid, e.status))
        .collect();
    assert_eq!(observed, expected, "waiting order after {trace:?}");
    assert_eq!(
        queue.active_gids(),
        active,
        "download owners after {trace:?}"
    );
    assert_eq!(
        queue.active_payload_len(),
        active.len(),
        "download slots after {trace:?}"
    );
    assert_eq!(queue.seeding_gids(), seeding, "seed owners after {trace:?}");
    assert_eq!(
        queue.seeding_len(),
        seeding.len(),
        "seed slots after {trace:?}"
    );
    let mut stopped: Vec<_> = queue.results().map(|r| r.gid).collect();
    stopped.sort();
    assert_eq!(stopped, results, "result owners after {trace:?}");
    assert_eq!(
        queue.num_stopped_total(),
        results.len() as u64,
        "terminal count after {trace:?}"
    );
}

fn run(events: &[Event]) {
    let (mut queue, mut model) = initial();
    check(&queue, &model, &[]);
    for (i, &event) in events.iter().enumerate() {
        let trace = &events[..=i];
        assert!(model.apply(event, i as i32 + 1), "invalid trace: {trace:?}");
        apply(&mut queue, event);
        check(&queue, &model, trace);
    }
}

/// Generate from legal transitions of the reference alone. The mapped value
/// printed by proptest is the concrete event trace, including after shrinking.
fn traces() -> impl Strategy<Value = Vec<Event>> {
    use Event::*;
    let mut alphabet = vec![UnpauseAll];
    for id in 0..2 {
        alphabet.extend([
            Complete(id),
            Pause(id),
            Ended(id),
            ReopenSelection(id),
            RestartForOptions(id),
            Remove(id),
            LateSeedNotice(id),
        ]);
    }
    prop::collection::vec(any::<Index>(), 1..65).prop_map(move |indices| {
        let mut model = Model::INITIAL;
        let mut trace = Vec::new();
        for index in indices {
            if model
                .0
                .iter()
                .all(|s| matches!(s, State::Result | State::Gone))
            {
                break;
            }
            let enabled: Vec<_> = alphabet
                .iter()
                .filter_map(|&event| {
                    let mut next = model;
                    next.apply(event, trace.len() as i32 + 1)
                        .then_some((event, next))
                })
                .collect();
            let &(event, next) = index.get(&enabled);
            trace.push(event);
            model = next;
        }
        trace
    })
}

proptest! {
    #[test]
    fn bt_queue_agrees_with_reference(events in traces()) {
        run(&events);
    }
}

#[test]
fn removal_wins_over_an_inflight_restart() {
    use Event::*;
    run(&[RestartForOptions(0), Remove(0), Ended(0)]);
}

#[test]
fn two_jobs_compete_for_both_slots() {
    use Event::*;
    run(&[
        Complete(0),
        Complete(1),
        LateSeedNotice(1),
        ReopenSelection(0),
        Pause(1),
        UnpauseAll,
        Pause(1),
        Ended(1),
        LateSeedNotice(1),
        UnpauseAll,
    ]);
}

#[test]
fn renewed_pause_survives_the_old_engines_teardown() {
    use Event::*;
    run(&[Pause(0), UnpauseAll, Pause(0), Ended(0)]);
}

#[test]
fn pool_commands_revoked_pause_survives_synthesis_gate_and_teardown() {
    for processing in [false, true] {
        let gid = Gid::from_u64(42);
        let mut queue = QueueMan::new();
        queue.insert_reserved(ReservedEntry { gid, paused: false }, None);
        assert_eq!(queue.fillup(1), [gid]);
        if processing {
            assert!(queue.begin_synthesis_park(gid));
            assert_eq!(queue.promote_synthesis_head(), Some(gid));
            assert!(queue.request_synthesis_pause(gid));
        } else {
            assert!(queue.request_user_pause(gid));
            assert!(queue.begin_synthesis_park(gid));
        }
        queue.bump_pause_epoch();
        queue.retire_synthesis(gid, done(gid));
        assert_eq!(queue.find(gid), Some(Location::Reserved));
    }
}
