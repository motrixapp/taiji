//! Requests that get no answer.
//!
//! A failed request is one of two different things. Either something
//! answered — a status, a protocol contradiction, a TLS alert, or a
//! response that began and then failed ([`HttpError::Cut`]) — and the
//! answer is a fact about the source. Or nothing answered
//! ([`HttpError::Unreachable`]): the connection was refused or never
//! established, timed out, or the name would not resolve for the
//! moment. That is a fact about the path, and while the local network
//! is down it is true of every source at once. The failure budgets
//! (`--max-tries`, the source ledger, the worker failure cap) exist to
//! end a task whose sources are failing; spending them on an outage
//! ends the task within seconds of its beginning and leaves the
//! breakpoint behind.
//!
//! [`NetworkWait`] is the per-task state for the second kind. An
//! unanswered request is not booked anywhere; the task waits and asks
//! again. The wait doubles with each unanswered request in a row and is
//! capped, so the task's request rate falls as the outage goes on, and
//! any answer ends the stretch. The task gives up only when no answer
//! has come for longer than `--http-offline-wait`: a source that is
//! really down still ends the task, just on a clock instead of a count.
//!
//! A response that began and then failed is an answer too, but a weak
//! one: at the start of an outage every request in flight ends that
//! way. Those failures are booked the way the others are, only held for
//! a while first ([`crate::coordinator::CUT_WINDOW`]).
//!
//! Upstream anchor mapping: docs/design/http.md

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::HttpError;
use crate::traits::{SegId, SegmentSink};

/// Default `--http-offline-wait`.
pub const DEFAULT_OFFLINE_WAIT: Duration = Duration::from_secs(600);
/// Wait after the first unanswered request; doubles with each further
/// one in a row.
const BACKOFF_BASE: Duration = Duration::from_millis(200);
/// Ceiling of the wait: the longest a task takes to notice that the
/// network is back when the host does not report the change. A request
/// every two seconds per connection is little to ask of a network that
/// is down, and short enough to see one come back.
pub const BACKOFF_CAP: Duration = Duration::from_secs(2);
/// How often a fetch that goes on writing tells the wait so
/// ([`ByteTally`]).
const PROGRESS_NOTE_EVERY: Duration = Duration::from_millis(500);

/// How long a name that has not resolved for the task before is asked
/// for again. Some systems (macOS) answer a lookup the same way whether
/// the name does not exist or the machine is offline, so the two cannot
/// be told apart on the first request; a name that resolved before is
/// known to exist and waits like any other unanswered request. With no
/// patience at all (`--http-offline-wait=0`) this wait has no end
/// either.
pub const FIRST_NAME_WAIT: Duration = Duration::from_secs(10);

/// Why a task stopped waiting for the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GaveUp {
    /// The last unanswered request's error.
    pub error: HttpError,
    /// How long the task had had no answer.
    pub waited: Duration,
    /// How long it was prepared to wait.
    pub limit: Duration,
    /// The limit was [`FIRST_NAME_WAIT`]: the name had not resolved for
    /// the task before.
    pub first_name: bool,
    /// What ran out was not the network's silence but the file's: no
    /// byte had landed for the patience ([`NetworkWait::note_cut`]).
    pub starved: bool,
}

impl GaveUp {
    /// The task's failure: the reason, with the last error behind it.
    pub fn into_error(self) -> HttpError {
        HttpError::Unreachable(self.to_string())
    }
}

impl fmt::Display for GaveUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.starved {
            return write!(
                f,
                "no byte of the file has arrived for {}s (gave up: --http-offline-wait {}s): {}",
                self.waited.as_secs(),
                self.limit.as_secs(),
                self.error
            );
        }
        write!(
            f,
            "no answer from the network for {}s (gave up: ",
            self.waited.as_secs()
        )?;
        if self.first_name {
            write!(
                f,
                "the name has not resolved for this task before, {}s",
                self.limit.as_secs()
            )?;
        } else {
            write!(f, "--http-offline-wait {}s", self.limit.as_secs())?;
        }
        write!(f, "): {}", self.error)
    }
}

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// The wait ran its full length.
    Elapsed,
    /// The network changed ([`taiji_io::dns::SharedDns::network_changed`]):
    /// worth asking again now.
    NetworkChanged,
}

#[derive(Debug)]
struct State {
    /// When the current stretch without an answer began; `None` = the
    /// last request was answered.
    since: Option<Instant>,
    /// Unanswered requests in a row.
    streak: u32,
    /// The task has heard from the network: a response arrived, or its
    /// row remembers an earlier probe.
    name_resolved: bool,
    /// The stretch outlasted its limit; the task gives up on the next
    /// unanswered request.
    expired: bool,
    /// `expired` came from the file's silence ([`NetworkWait::starved`]),
    /// not the network's; the give-ups that follow say so too.
    starved: bool,
    /// When the wait was made: no byte of the file had landed before.
    started: Instant,
    /// When the last byte of the file landed; `None` = none has.
    last_byte: Option<Instant>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            since: None,
            streak: 0,
            name_resolved: false,
            expired: false,
            starved: false,
            started: Instant::now(),
            last_byte: None,
        }
    }
}

/// Per-task state for requests that get no answer. Shared by every
/// connection of one task activation: a stretch of silence belongs to
/// the task, not to one worker.
#[derive(Debug)]
pub struct NetworkWait {
    patience: Mutex<Duration>,
    state: Mutex<State>,
}

impl Default for NetworkWait {
    fn default() -> Self {
        Self::new(DEFAULT_OFFLINE_WAIT, false)
    }
}

impl NetworkWait {
    /// `patience` = `--http-offline-wait` (zero: never give up, on a
    /// name that does not resolve either);
    /// `name_resolved_before` = the task's row remembers an earlier
    /// successful probe.
    pub fn new(patience: Duration, name_resolved_before: bool) -> Self {
        Self {
            patience: Mutex::new(patience),
            state: Mutex::new(State {
                name_resolved: name_resolved_before,
                ..State::default()
            }),
        }
    }

    /// Re-reads `--http-offline-wait` once the task's options are final.
    pub fn set_patience(&self, patience: Duration) {
        *crate::lock(&self.patience) = patience;
    }

    /// How long the task has had no answer; `None` when the last request
    /// was answered.
    pub fn outage(&self) -> Option<Duration> {
        crate::lock(&self.state).since.map(|since| since.elapsed())
    }

    /// Unanswered requests in a row.
    pub fn streak(&self) -> u32 {
        crate::lock(&self.state).streak
    }

    /// Whether `e` says nothing about the source. A permanent name
    /// resolution failure is included: for a task that has heard from
    /// the network before it is what an offline machine's lookup looks
    /// like on some systems, and the task only gives up on it earlier
    /// ([`FIRST_NAME_WAIT`]) when the name has never resolved.
    pub fn is_loss(&self, e: &HttpError) -> bool {
        matches!(e, HttpError::Unreachable(_) | HttpError::DnsPermanent(_))
    }

    /// Books an unanswered request and returns how long to wait before
    /// the next one. `Err` once the stretch without an answer has
    /// outlasted the task's patience, and from then on until
    /// [`Self::note_answer`].
    pub fn note_unanswered(&self, error: HttpError) -> Result<Duration, GaveUp> {
        let patience = *crate::lock(&self.patience);
        let mut state = crate::lock(&self.state);
        let now = Instant::now();
        let since = *state.since.get_or_insert(now);
        state.streak = state.streak.saturating_add(1);
        let waited = now.saturating_duration_since(since);
        let first_name = matches!(error, HttpError::DnsPermanent(_)) && !state.name_resolved;
        // A patience of zero makes this zero as well: `0` never
        // gives up, on a name that does not resolve either.
        let limit = if first_name {
            FIRST_NAME_WAIT.min(patience)
        } else {
            patience
        };
        if state.expired {
            // The limit ran out before this request. The task still gives
            // up, for the reason it gave up then: when what ran out was
            // the file's silence, a request that gets no answer now must
            // not turn it into a network silence that lasted no time.
            if state.starved {
                return Err(Self::starved_give_up(&state, patience, error));
            }
            return Err(GaveUp {
                error,
                waited,
                limit,
                first_name,
                starved: false,
            });
        }
        if !limit.is_zero() && waited >= limit {
            state.expired = true;
            return Err(GaveUp {
                error,
                waited,
                limit,
                first_name,
                starved: false,
            });
        }
        Ok(Self::backoff_for(state.streak))
    }

    /// The network carried something: a response, a byte, bytes into
    /// a failed request. The next unanswered request starts a new
    /// stretch.
    pub fn note_answer(&self) {
        let mut state = crate::lock(&self.state);
        state.since = None;
        state.streak = 0;
        state.name_resolved = true;
        state.expired = false;
        state.starved = false;
    }

    /// A byte of the file landed: an answer, and the start of a new
    /// stretch without one. Told for the first byte of a fetch and then
    /// now and then while it goes on writing ([`ByteTally`]) - a
    /// transfer that outlasts the patience must not leave open the
    /// silence that began before it.
    pub fn note_progress(&self) {
        let mut state = crate::lock(&self.state);
        *state = State {
            name_resolved: true,
            started: state.started,
            last_byte: Some(Instant::now()),
            ..State::default()
        };
    }

    /// A response began and then failed: an answer, and `Err` when no
    /// byte of the file has landed for as long as the patience.
    pub fn note_cut(&self, error: &HttpError) -> Result<(), GaveUp> {
        self.note_answer();
        self.starved(error).map_or(Ok(()), Err)
    }

    /// A cut is an answer, but a weak one. A source that is only ever
    /// cut, or cut and left unanswered by turns, never goes silent for
    /// long and is never booked (nothing stays cut for a whole window),
    /// and delivers nothing: nothing bounded that, and the task stayed
    /// active at no progress for good. The patience bounds it as it
    /// bounds silence - no byte of the file for as long as the patience.
    /// A patience of zero never gives up, here as everywhere.
    fn starved(&self, error: &HttpError) -> Option<GaveUp> {
        let patience = *crate::lock(&self.patience);
        let mut state = crate::lock(&self.state);
        if patience.is_zero() || Self::since_last_byte(&state).elapsed() < patience {
            return None;
        }
        state.expired = true;
        state.starved = true;
        Some(Self::starved_give_up(&state, patience, error.clone()))
    }

    /// When the file's silence began: at the last byte that landed, or
    /// at the start when none has.
    fn since_last_byte(state: &State) -> Instant {
        state.last_byte.unwrap_or(state.started)
    }

    /// The give-up of a task that has had no byte of the file for its
    /// whole patience.
    fn starved_give_up(state: &State, patience: Duration, error: HttpError) -> GaveUp {
        GaveUp {
            error,
            waited: Self::since_last_byte(state).elapsed(),
            limit: patience,
            first_name: false,
            starved: true,
        }
    }

    /// A failed request, as the wait sees it. `received` = the request
    /// got bytes before it failed ([`ByteTally`]). `None` = something
    /// answered - it carried bytes, or the source reported the failure
    /// itself - and the stretch without an answer starts over: the
    /// failure is the source's, and the caller books it as it always
    /// did. `Some(Ok(wait))` = the request got no answer: it is booked
    /// nowhere, and the caller asks again after the wait.
    /// `Some(Err(..))` = the silence has outlasted the task's patience,
    /// and the task ends with it.
    pub fn unanswered(
        &self,
        error: &HttpError,
        received: bool,
    ) -> Option<Result<Duration, GaveUp>> {
        if received || !self.is_loss(error) {
            if received {
                self.note_progress();
            } else if matches!(error, HttpError::Cut(_)) {
                return self.note_cut(error).err().map(Err);
            } else {
                self.note_answer();
            }
            return None;
        }
        Some(self.note_unanswered(error.clone()))
    }

    /// Wait after `streak` unanswered requests in a row: 200ms, doubling,
    /// capped at [`BACKOFF_CAP`], with the retry fuzz.
    pub fn backoff_for(streak: u32) -> Duration {
        let scaled =
            BACKOFF_BASE.saturating_mul(2u32.saturating_pow(streak.saturating_sub(1).min(16)));
        crate::retry::fuzz_delay(scaled.min(BACKOFF_CAP))
    }

    /// Waits for `backoff`, less when the network changes and for as
    /// long as `token` allows. `None` = cancelled.
    pub async fn wait(
        &self,
        backoff: Duration,
        token: Option<&CancellationToken>,
    ) -> Option<Waited> {
        let mut changed = taiji_io::dns::SharedDns::shared_default().network_change_watch();
        tokio::select! {
            _ = tokio::time::sleep(backoff) => Some(Waited::Elapsed),
            _ = changed.changed() => Some(Waited::NetworkChanged),
            _ = async {
                match token {
                    Some(t) => t.cancelled().await,
                    None => std::future::pending().await,
                }
            } => None,
        }
    }
}

/// The bytes one fetch wrote. Whether a failed request received
/// bytes is a fact about that request alone
/// ([`NetworkWait::unanswered`]); what the task wrote as a whole says
/// nothing about it (other requests write at the same time, a retry
/// writes the same bytes again, and the task's own reading of its
/// progress stops at the file's length).
///
/// The first byte it lands is told to `net`, and then, at most twice a
/// second, the fact that bytes keep landing. Without the first a
/// stretch without an answer stayed open for as long as a transfer
/// that began at the end of it; without the others it stayed open for
/// as long as one fetch went on: in both cases the outage had been over
/// for minutes while data flowed, and the next unanswered request - a
/// blip on another connection, a mirror that is gone - was still judged
/// against a patience counted from before the outage ended.
pub struct ByteTally<'a> {
    inner: &'a dyn SegmentSink,
    net: Arc<NetworkWait>,
    bytes: AtomicU64,
    /// When `net` was last told that bytes keep landing.
    told: Mutex<Instant>,
}

impl<'a> ByteTally<'a> {
    /// Counts what is written through it to `inner`, and tells `net`
    /// about the first byte.
    pub fn new(inner: &'a dyn SegmentSink, net: Arc<NetworkWait>) -> Self {
        Self {
            inner,
            net,
            bytes: AtomicU64::new(0),
            told: Mutex::new(Instant::now()),
        }
    }

    /// The bytes that landed.
    pub fn written(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Whether `net` is told again that bytes keep landing: at most
    /// twice a second, so that a fast transfer does not take the wait's
    /// lock for every chunk.
    fn due(told: &Mutex<Instant>) -> bool {
        let mut last = crate::lock(told);
        if last.elapsed() < PROGRESS_NOTE_EVERY {
            return false;
        }
        *last = Instant::now();
        true
    }
}

impl SegmentSink for ByteTally<'_> {
    fn write_at(
        &self,
        seg: SegId,
        off: u64,
        bytes: Bytes,
    ) -> Pin<Box<dyn Future<Output = crate::error::Result<()>> + Send + '_>> {
        let inner = self.inner;
        let written = &self.bytes;
        let told = &self.told;
        let net = Arc::clone(&self.net);
        let n = bytes.len() as u64;
        Box::pin(async move {
            inner.write_at(seg, off, bytes).await?;
            let first = written.fetch_add(n, Ordering::Relaxed) == 0;
            if first || ByteTally::due(told) {
                net.note_progress();
            }
            Ok(())
        })
    }

    fn complete_block(
        &self,
        block: u64,
    ) -> Pin<Box<dyn Future<Output = crate::error::Result<()>> + Send + '_>> {
        self.inner.complete_block(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unanswered() -> HttpError {
        HttpError::Unreachable("connection refused".into())
    }

    /// Books an unanswered request that must not end the task, and
    /// returns the wait it asks for.
    fn booked(wait: &NetworkWait, error: HttpError) -> Duration {
        wait.note_unanswered(error)
            .unwrap_or_else(|gave_up| panic!("must not give up: {gave_up}"))
    }

    /// Books an unanswered request that must end the task.
    fn gives_up(wait: &NetworkWait, error: HttpError) -> GaveUp {
        match wait.note_unanswered(error) {
            Ok(backoff) => panic!("must give up, but asked to wait {backoff:?}"),
            Err(gave_up) => gave_up,
        }
    }

    /// The wait doubles with each unanswered request in a row and stops
    /// at the cap; fuzz is additive only.
    #[test]
    fn backoff_doubles_to_the_cap() {
        let expected = [200, 400, 800, 1_600, 2_000, 2_000, 2_000, 2_000];
        for (streak, base_ms) in expected.iter().enumerate() {
            let base = Duration::from_millis(*base_ms);
            for _ in 0..16 {
                let got = NetworkWait::backoff_for(streak as u32 + 1);
                assert!(
                    got >= base && got <= base + base / 4,
                    "streak {}: {got:?} outside [{base:?}, {:?}]",
                    streak + 1,
                    base + base / 4
                );
            }
        }
    }

    /// An unanswered request is waited out and nothing is booked; an
    /// answer starts a new stretch.
    #[tokio::test(start_paused = true)]
    async fn an_answer_starts_a_new_stretch() {
        let wait = NetworkWait::new(Duration::from_secs(600), false);
        assert!(wait.outage().is_none());
        assert!(wait.note_unanswered(unanswered()).is_ok());
        assert_eq!(wait.outage(), Some(Duration::ZERO));
        tokio::time::advance(Duration::from_secs(500)).await;
        wait.note_answer();
        assert!(wait.outage().is_none());

        // Without the answer the same request 500s later is still the
        // first stretch, and the streak (hence the wait) has not reset.
        assert!(wait.note_unanswered(unanswered()).is_ok());
        tokio::time::advance(Duration::from_secs(500)).await;
        let late = NetworkWait::backoff_for(1);
        assert!(booked(&wait, unanswered()) > late);
        assert_eq!(wait.outage(), Some(Duration::from_secs(500)));
    }

    /// The task gives up once the stretch without an answer is as long
    /// as its patience, and keeps giving up until an answer comes.
    #[tokio::test(start_paused = true)]
    async fn gives_up_when_the_patience_runs_out() {
        let patience = Duration::from_secs(600);
        let wait = NetworkWait::new(patience, false);
        let _ = booked(&wait, unanswered());
        tokio::time::advance(patience - Duration::from_millis(1)).await;
        assert!(wait.note_unanswered(unanswered()).is_ok());
        tokio::time::advance(Duration::from_millis(1)).await;
        let gave_up = gives_up(&wait, unanswered());
        assert_eq!(gave_up.error, unanswered());
        assert_eq!(gave_up.waited, patience);
        assert_eq!(gave_up.limit, patience);
        assert!(!gave_up.first_name);
        assert_eq!(
            gave_up.to_string(),
            "no answer from the network for 600s (gave up: --http-offline-wait 600s): \
             taiji.http.transport: unreachable: connection refused"
        );
        // Sticky: a later unanswered request does not start a new stretch.
        assert!(wait.note_unanswered(unanswered()).is_err());
        wait.note_answer();
        assert!(wait.note_unanswered(unanswered()).is_ok());
    }

    /// `--http-offline-wait=0`: the task never gives up on an outage.
    #[tokio::test(start_paused = true)]
    async fn zero_patience_never_gives_up() {
        let wait = NetworkWait::new(Duration::ZERO, false);
        for _ in 0..1_000 {
            let _ = booked(&wait, unanswered());
            tokio::time::advance(Duration::from_secs(3_600)).await;
        }
    }

    /// Only a permanent name failure of a task that never heard from the
    /// network is cut short; one of a task that did waits like the rest.
    #[tokio::test(start_paused = true)]
    async fn an_unknown_name_is_not_asked_for_long() {
        let unknown =
            HttpError::DnsPermanent("nodename nor servname provided, or not known".into());
        let fresh = NetworkWait::new(Duration::from_secs(600), false);
        let _ = booked(&fresh, unknown.clone());
        tokio::time::advance(FIRST_NAME_WAIT).await;
        let gave_up = gives_up(&fresh, unknown.clone());
        assert!(gave_up.first_name);
        assert_eq!(gave_up.limit, FIRST_NAME_WAIT);
        assert_eq!(
            gave_up.to_string(),
            "no answer from the network for 10s (gave up: the name has not resolved for this \
             task before, 10s): taiji.http.transport: dns permanent failure: nodename nor \
             servname provided, or not known"
        );

        let heard = NetworkWait::new(Duration::from_secs(600), true);
        let _ = booked(&heard, unknown.clone());
        tokio::time::advance(FIRST_NAME_WAIT).await;
        assert!(heard.note_unanswered(unknown).is_ok());
    }

    /// The first-name wait is shortened by a smaller patience, and
    /// with no patience at all there is none of it: `0` never gives up,
    /// on a name that does not resolve either.
    #[tokio::test(start_paused = true)]
    async fn first_name_wait_follows_a_smaller_patience() {
        let unknown = HttpError::DnsPermanent("nx".into());
        let short = NetworkWait::new(Duration::from_secs(3), false);
        let _ = booked(&short, unknown.clone());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(short.note_unanswered(unknown.clone()).is_err());

        let none = NetworkWait::new(Duration::ZERO, false);
        let _ = booked(&none, unknown.clone());
        tokio::time::advance(FIRST_NAME_WAIT).await;
        let _ = booked(&none, unknown.clone());
        tokio::time::advance(Duration::from_secs(3_600)).await;
        let _ = booked(&none, unknown);
    }

    /// `set_patience` is read by the next unanswered request.
    #[tokio::test(start_paused = true)]
    async fn patience_can_be_set_later() {
        let wait = NetworkWait::new(Duration::ZERO, false);
        let _ = booked(&wait, unanswered());
        wait.set_patience(Duration::from_secs(30));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(wait.note_unanswered(unanswered()).is_err());
    }

    /// What counts: the unanswered classes and a permanent name failure
    /// do; a status, a protocol fact and a TLS failure are answers.
    #[test]
    fn only_an_unanswered_request_is_a_loss() {
        let wait = NetworkWait::default();
        assert!(wait.is_loss(&HttpError::Unreachable("reset".into())));
        assert!(wait.is_loss(&HttpError::DnsPermanent("nx".into())));
        for answered in [
            // The response began and was cut: an answer, however few
            // bytes came with it.
            HttpError::Cut("connection reset".into()),
            HttpError::Cut("end of file before message length reached".into()),
            HttpError::Transport("tls handshake eof".into()),
            HttpError::UnexpectedResponse { status: 503 },
            HttpError::RetryAfter {
                status: 429,
                after_secs: 1,
            },
            HttpError::BadRange,
            HttpError::CoordinatorStopped,
        ] {
            assert!(!wait.is_loss(&answered), "{answered}");
        }
        assert!(HttpError::Unreachable("connection reset".into()).is_unreachable());
        assert!(HttpError::Unreachable("connection reset".into()).is_connection_reset());
        assert!(HttpError::Cut("connection reset".into()).is_connection_reset());
        assert_eq!(HttpError::Cut("x".into()).code(), "taiji.http.transport");
        assert_eq!(HttpError::Cut("x".into()).error_class(), None);
        assert_eq!(
            HttpError::Unreachable("x".into()).code(),
            "taiji.http.transport"
        );
        assert_eq!(HttpError::Unreachable("x".into()).error_class(), None);
    }

    /// A failed request waits only when nothing answered it. One that
    /// received bytes, or one the source failed with an answer, is the
    /// source's failure: it is not booked with the wait and it is left
    /// to the caller - and it ends the stretch without an answer, so the
    /// patience starts over.
    #[tokio::test(start_paused = true)]
    async fn only_a_request_without_any_answer_waits() {
        let wait = NetworkWait::new(Duration::from_secs(10), false);
        let silent = || {
            wait.unanswered(&unanswered(), false)
                .is_some_and(|silence| silence.is_ok())
        };
        let reported = HttpError::UnexpectedResponse { status: 503 };
        assert!(silent());
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(wait.unanswered(&reported, false).is_none());
        // Eight seconds of silence used to count against the patience;
        // the answer started the count again.
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(silent(), "the answer started the patience over");
        // The same for a request that was cut after its bytes arrived.
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(wait.unanswered(&unanswered(), true).is_none());
        assert!(wait.outage().is_none(), "an answer ends the stretch");
        assert!(silent());
        // A source that answers, and answers, never meets the patience.
        for _ in 0..50 {
            tokio::time::advance(Duration::from_secs(8)).await;
            assert!(wait.unanswered(&reported, false).is_none());
        }
    }

    /// The tally counts the bytes that landed through it, and only
    /// those.
    #[tokio::test]
    async fn tally_counts_the_bytes_that_landed() {
        use taiji_segment::traits::NoopSink;

        struct Refusing;
        impl SegmentSink for Refusing {
            fn write_at(
                &self,
                _seg: SegId,
                _off: u64,
                _bytes: Bytes,
            ) -> Pin<Box<dyn Future<Output = crate::error::Result<()>> + Send + '_>> {
                Box::pin(async { Err(HttpError::Transport("refused".into())) })
            }
            fn complete_block(
                &self,
                _block: u64,
            ) -> Pin<Box<dyn Future<Output = crate::error::Result<()>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }
        }

        let net = Arc::new(NetworkWait::default());
        let sink = NoopSink::default();
        let tally = ByteTally::new(&sink, Arc::clone(&net));
        assert_eq!(tally.written(), 0, "nothing written yet");
        for (off, piece) in [(0, &[1, 2, 3][..]), (3, &[4][..]), (4, &[5, 6][..])] {
            tally
                .write_at(
                    SegId {
                        source: 0,
                        extent: 0,
                    },
                    off,
                    Bytes::copy_from_slice(piece),
                )
                .await
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        assert_eq!(tally.written(), 6);

        let refusing = Refusing;
        let tally = ByteTally::new(&refusing, net);
        assert!(
            tally
                .write_at(
                    SegId {
                        source: 0,
                        extent: 0
                    },
                    0,
                    Bytes::from_static(&[7])
                )
                .await
                .is_err()
        );
        assert_eq!(
            tally.written(),
            0,
            "bytes that did not land are not received"
        );
    }

    /// A source that is only ever cut is an answer every time, and
    /// delivers nothing. When no byte of the file has landed for as long
    /// as the patience the task gives up; a byte starts the patience
    /// over; a patience of zero never gives up.
    #[tokio::test(start_paused = true)]
    async fn a_cut_after_a_patience_without_a_byte_gives_up() {
        let cut = HttpError::Cut("connection reset".into());
        let wait = NetworkWait::new(Duration::from_secs(2), false);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            wait.note_cut(&cut).is_ok(),
            "a second without a byte is inside the patience"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let gave_up = wait
            .note_cut(&cut)
            .err()
            .unwrap_or_else(|| panic!("two seconds without a byte"));
        assert!(gave_up.starved);
        assert_eq!(
            gave_up.to_string(),
            "no byte of the file has arrived for 2s (gave up: --http-offline-wait 2s): \
             taiji.http.transport: cut: connection reset"
        );
        // Once given up, it stays given up until an answer.
        assert!(wait.note_cut(&cut).is_err());
        wait.note_progress();
        assert!(wait.note_cut(&cut).is_ok(), "a byte starts it over");

        let never = NetworkWait::new(Duration::ZERO, false);
        tokio::time::advance(Duration::from_secs(3_600)).await;
        assert!(
            never.note_cut(&cut).is_ok(),
            "a patience of zero never gives up, on a source that only cuts either"
        );
    }

    /// The task gave up because nothing arrived. A request on another
    /// connection that gets no answer before the task has ended is told
    /// the same - not that the network fell silent for no time at all.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_after_a_starved_give_up_keeps_the_reason() {
        let cut = HttpError::Cut("connection reset".into());
        let wait = NetworkWait::new(Duration::from_secs(2), false);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            wait.note_cut(&cut).is_err(),
            "two seconds without a byte of the file"
        );
        let gave_up = gives_up(&wait, unanswered());
        assert!(gave_up.starved, "{gave_up}");
        assert_eq!(gave_up.waited, Duration::from_secs(2));
        assert_eq!(
            gave_up.to_string(),
            "no byte of the file has arrived for 2s (gave up: --http-offline-wait 2s): \
             taiji.http.transport: unreachable: connection refused"
        );
        // A byte starts the patience over.
        wait.note_progress();
        assert!(wait.note_unanswered(unanswered()).is_ok());
    }

    /// The first byte a fetch lands is an answer: it ends a stretch
    /// that began before the transfer did, so a blip on another
    /// connection later is not judged against a patience that ran while
    /// data was coming in.
    #[tokio::test(start_paused = true)]
    async fn the_first_landed_byte_is_an_answer() {
        use taiji_segment::traits::NoopSink;

        let wait = Arc::new(NetworkWait::new(Duration::from_secs(10), false));
        let _ = booked(&wait, unanswered());
        tokio::time::advance(Duration::from_secs(9)).await;
        let sink = NoopSink::default();
        let tally = ByteTally::new(&sink, Arc::clone(&wait));
        assert_eq!(wait.outage(), Some(Duration::from_secs(9)));
        async fn write(tally: &ByteTally<'_>, off: u64) {
            tally
                .write_at(
                    SegId {
                        source: 0,
                        extent: 0,
                    },
                    off,
                    Bytes::from_static(&[1]),
                )
                .await
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        write(&tally, 0).await;
        assert!(wait.outage().is_none(), "the first byte is an answer");
        assert_eq!(tally.written(), 1);
        // A transfer that outlasts the patience.
        for off in 1..12 {
            write(&tally, off).await;
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert_eq!(tally.written(), 12);
        assert_eq!(wait.streak(), 0, "no unanswered request since");
        let _ = booked(&wait, unanswered());
        assert_eq!(wait.streak(), 1, "a new stretch, counted from zero");
        assert_eq!(
            wait.outage(),
            Some(Duration::ZERO),
            "the stretch began at this request, not before the transfer"
        );
    }

    /// Nor does one fetch that goes on for longer than the patience: on
    /// another connection a mirror that is gone keeps asking and getting
    /// no answer, and that silence must not run its full length while
    /// this one is still writing.
    #[tokio::test(start_paused = true)]
    async fn bytes_that_keep_landing_end_the_silence() {
        use taiji_segment::traits::NoopSink;

        let wait = Arc::new(NetworkWait::new(Duration::from_secs(10), false));
        let sink = NoopSink::default();
        let tally = ByteTally::new(&sink, Arc::clone(&wait));
        async fn write(tally: &ByteTally<'_>, off: u64) {
            tally
                .write_at(
                    SegId {
                        source: 0,
                        extent: 0,
                    },
                    off,
                    Bytes::from_static(&[1]),
                )
                .await
                .unwrap_or_else(|e| panic!("write: {e}"));
        }
        write(&tally, 0).await;
        // A byte every three seconds for half a minute, and on another
        // connection a request that gets no answer in between. (`booked`
        // panics once the task gives up.)
        for off in 1..10 {
            tokio::time::advance(Duration::from_secs(3)).await;
            let _ = booked(&wait, unanswered());
            write(&tally, off).await;
        }
        assert_eq!(tally.written(), 10);
        // Twenty-seven seconds of requests that got no answer, and the
        // task has not given up: each stretch began at its own request,
        // a byte having landed between them.
        let _ = booked(&wait, unanswered());
        assert_eq!(wait.streak(), 1);
        assert!(
            wait.outage()
                .is_some_and(|since| since < Duration::from_secs(1))
        );
    }

    /// The wait ends early when the network changes, and stops on
    /// cancellation.
    #[tokio::test(start_paused = true)]
    async fn wait_ends_on_a_network_change_or_cancellation() {
        let wait = NetworkWait::default();
        let parked = wait.wait(Duration::from_secs(5), None);
        tokio::pin!(parked);
        tokio::select! {
            biased;
            w = &mut parked => panic!("returned before the network changed: {w:?}"),
            _ = tokio::task::yield_now() => {}
        }
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            taiji_io::dns::SharedDns::shared_default().network_changed();
        });
        let started = Instant::now();
        assert_eq!(parked.await, Some(Waited::NetworkChanged));
        assert_eq!(started.elapsed(), Duration::from_secs(1));

        let token = CancellationToken::new();
        let parked = wait.wait(Duration::from_secs(5), Some(&token));
        tokio::pin!(parked);
        tokio::select! {
            biased;
            w = &mut parked => panic!("returned before cancellation: {w:?}"),
            _ = tokio::task::yield_now() => {}
        }
        token.cancel();
        assert_eq!(parked.await, None);

        assert_eq!(
            wait.wait(Duration::from_secs(5), None).await,
            Some(Waited::Elapsed)
        );
    }
}
