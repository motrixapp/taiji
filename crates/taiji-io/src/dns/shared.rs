//! Shared logical DNS queries, bounded positive/negative caching and waiter isolation.
use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Resolver policy. Failed answers live briefly; a caller cancellation or
/// admission failure is never evidence about a hostname and is not cached.
#[derive(Debug, Clone)]
pub struct DnsPolicy {
    pub positive_ttl: Duration,
    pub failure_ttl: Duration,
    pub timeout_ttl: Duration,
    pub cache_capacity: usize,
    pub max_in_flight: usize,
    pub lookup_timeout: Duration,
}
impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            positive_ttl: HOST_CACHE_TTL,
            failure_ttl: Duration::from_secs(2),
            timeout_ttl: Duration::from_secs(1),
            cache_capacity: HOST_CACHE_CAPACITY,
            max_in_flight: 256,
            lookup_timeout: DNS_TIMEOUT,
        }
    }
}

type Answer = Result<Vec<IpAddr>, ResolveError>;
struct Flight {
    result: watch::Sender<Option<Answer>>,
    cancel: CancellationToken,
}
struct State {
    cache: HostCache,
    flights: HashMap<String, Arc<Flight>>,
    active_queries: usize,
}
struct Inner {
    resolver: Arc<dyn HostResolver>,
    policy: DnsPolicy,
    state: Mutex<State>,
    metrics: Arc<MetricsRegistry>,
    generation: AtomicU64,
    network_changes: watch::Sender<u64>,
    family_turn: AtomicU64,
}

/// One process-wide production instance is shared by HTTP, FTP, trackers and
/// DHT. Owned query tasks isolate each waiter's cancellation from the others.
#[derive(Clone)]
pub struct SharedDns {
    inner: Arc<Inner>,
}
impl std::fmt::Debug for SharedDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedDns")
            .field("policy", &self.inner.policy)
            .finish_non_exhaustive()
    }
}

impl SharedDns {
    pub fn with_resolver(resolver: Arc<dyn HostResolver>) -> Self {
        Self::with_registry(resolver, Arc::new(MetricsRegistry::new()))
    }
    pub fn with_registry(resolver: Arc<dyn HostResolver>, metrics: Arc<MetricsRegistry>) -> Self {
        Self::with_policy(resolver, metrics, DnsPolicy::default())
    }
    pub fn with_policy(
        resolver: Arc<dyn HostResolver>,
        metrics: Arc<MetricsRegistry>,
        policy: DnsPolicy,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                resolver,
                state: Mutex::new(State {
                    cache: HostCache::with_metrics(
                        policy.positive_ttl,
                        policy.cache_capacity,
                        metrics.clone(),
                    ),
                    flights: HashMap::new(),
                    active_queries: 0,
                }),
                policy,
                metrics,
                generation: AtomicU64::new(0),
                network_changes: watch::Sender::new(0),
                family_turn: AtomicU64::new(0),
            }),
        }
    }
    pub fn with_timeout_resolver(
        timed: Arc<TimeoutResolver>,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        Self::with_registry(timed, metrics)
    }
    pub fn production() -> Self {
        Self::with_registry(
            Arc::new(TokioHostResolver),
            crate::metrics::registry_default(),
        )
    }
    pub fn shared_default() -> Arc<Self> {
        static DEFAULT: OnceLock<Arc<SharedDns>> = OnceLock::new();
        DEFAULT.get_or_init(|| Arc::new(Self::production())).clone()
    }

    /// Invalidation advances the logical generation. Existing callers can
    /// finish, but their late answer cannot overwrite the new cache generation.
    /// It does not forcibly cancel a system getaddrinfo call already running.
    pub fn invalidate(&self, host: &str) {
        let key = host.to_ascii_lowercase();
        let mut state = crate::lock(&self.inner.state);
        state.cache.remove(&key);
        state.flights.remove(&key);
        self.inner.resolver.invalidate_host(&key);
    }

    /// Invalidate positive/negative answers and retire pending queries together.
    /// Existing callers retry within their original deadline. Physical system
    /// calls keep their real permits until completion, even after retirement.
    pub fn network_changed(&self) {
        let mut state = crate::lock(&self.inner.state);
        state.cache.clear();
        for (_, flight) in state.flights.drain() {
            flight.cancel.cancel();
        }
        self.inner.resolver.invalidate_all();
        let generation = self.inner.generation.fetch_add(1, Ordering::Release) + 1;
        self.inner.metrics.dns().note_network_change();
        // The same change, published to the watchers.
        self.inner
            .network_changes
            .send_modify(|seen| *seen = generation);
    }

    /// Changes whenever [`Self::network_changed`] runs. A task parked in
    /// an offline backoff watches it, so a host that reports the network
    /// change gets its tasks retrying at once instead of at the next
    /// backoff expiry.
    pub fn network_change_watch(&self) -> watch::Receiver<u64> {
        self.inner.network_changes.subscribe()
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    pub fn cached_family_list(
        &self,
        host: &str,
        family: ResolveFamily,
        now: Instant,
    ) -> Option<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(filter_family(vec![ip], family));
        }
        crate::lock(&self.inner.state)
            .cache
            .get_list(&host.to_ascii_lowercase(), now)
            .map(|list| filter_family(list, family))
    }
    pub fn cached_family(&self, host: &str, family: ResolveFamily, now: Instant) -> Option<IpAddr> {
        self.cached_family_list(host, family, now)?
            .into_iter()
            .next()
    }

    async fn list_cached_or_resolve(&self, host: &str) -> Answer {
        let started = Instant::now();
        let metrics = self.inner.metrics.dns();
        let result = self.query(host).await;
        if let Err(error) = &result {
            metrics.note_lookup(if matches!(error, ResolveError::Timeout(_)) {
                DnsLookupResult::Timeout
            } else {
                DnsLookupResult::Error
            });
        }
        metrics.observe_resolve(started.elapsed());
        result
    }

    async fn query(&self, host: &str) -> Answer {
        // Keep the trailing dot: it controls OS search-domain semantics.
        let key = host.to_ascii_lowercase();
        let deadline = Instant::now() + self.inner.policy.lookup_timeout;
        loop {
            let mut pending_guard = None;
            let (mut receiver, generation) = {
                let mut state = crate::lock(&self.inner.state);
                if Instant::now() >= deadline {
                    return Err(ResolveError::Timeout(self.inner.policy.lookup_timeout));
                }
                if let Some(answer) = state.cache.get_result(&key, Instant::now()) {
                    if answer.is_ok() {
                        self.inner.metrics.dns().note_lookup(DnsLookupResult::Hit);
                    } else {
                        self.inner.metrics.dns().note_negative_hit();
                    }
                    return answer;
                }
                self.inner.metrics.dns().note_lookup(DnsLookupResult::Miss);
                let receiver = if let Some(flight) = state.flights.get(&key) {
                    self.inner.metrics.dns().note_coalesced();
                    flight.result.subscribe()
                } else {
                    if state.active_queries >= self.inner.policy.max_in_flight {
                        self.inner.metrics.dns().note_capacity_rejected();
                        return Err(ResolveError::Capacity);
                    }
                    let (result, receiver) = watch::channel(None);
                    let flight = Arc::new(Flight {
                        result,
                        cancel: CancellationToken::new(),
                    });
                    state.flights.insert(key.clone(), flight.clone());
                    state.active_queries += 1;
                    let guard = FlightGuard {
                        inner: self.inner.clone(),
                        key: key.clone(),
                        flight,
                    };
                    pending_guard = Some(guard);
                    receiver
                };
                (receiver, self.generation())
            };
            // A closed runtime may drop the future synchronously. Its guard
            // must be able to acquire state during cleanup.
            if let Some(guard) = pending_guard {
                tokio::spawn(run_query(guard));
            }
            let answer =
                tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), async {
                    loop {
                        let answer = receiver.borrow_and_update().clone();
                        if let Some(answer) = answer {
                            return answer;
                        }
                        if receiver.changed().await.is_err() {
                            return Err(ResolveError::Cancelled);
                        }
                    }
                })
                .await
                .unwrap_or(Err(ResolveError::Timeout(self.inner.policy.lookup_timeout)));
            // Serialize the final observation with invalidation, including an
            // answer published just before a delayed caller is scheduled.
            let state = crate::lock(&self.inner.state);
            if Instant::now() >= deadline {
                return Err(ResolveError::Timeout(self.inner.policy.lookup_timeout));
            }
            if generation == self.generation() {
                return answer;
            }
            drop(state);
        }
    }

    pub async fn resolve_family_list(
        &self,
        host: String,
        family: ResolveFamily,
    ) -> Result<Vec<IpAddr>, String> {
        let list = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            self.list_cached_or_resolve(&host)
                .await
                .map_err(ResolveError::into_trait_err)?
        };
        let filtered = filter_family(list, family);
        if filtered.is_empty() {
            return pick_ip_family(&filtered, family).map(|ip| vec![ip]);
        }
        Ok(filtered)
    }
    pub async fn resolve_family(
        &self,
        host: String,
        family: ResolveFamily,
    ) -> Result<IpAddr, String> {
        let list = self.resolve_family_list(host, family).await?;
        pick_ip_family(&list, family)
    }
    pub async fn resolve_for_transport(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ResolveError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        Ok(self
            .list_cached_or_resolve(host)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Resolves `host` for HTTP transport connections, alternating the leading
    /// address family across successive dual-stack lookups while keeping the
    /// opposite family immediately after it for Happy Eyeballs fallback.
    ///
    /// Literal IP addresses and single-family answers are returned untouched
    /// without advancing the alternation counter.
    pub async fn resolve_for_transport_balanced(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ResolveError> {
        let addrs = self.resolve_for_transport(host, port).await?;
        if !is_dual_stack(&addrs) {
            return Ok(addrs);
        }
        let turn = self.inner.family_turn.fetch_add(1, Ordering::Relaxed);
        Ok(order_for_transport(addrs, turn % 2 == 0))
    }
}

fn is_dual_stack(addrs: &[SocketAddr]) -> bool {
    let mut has_v4 = false;
    let mut has_v6 = false;
    for addr in addrs {
        if addr.is_ipv4() {
            has_v4 = true;
        } else {
            has_v6 = true;
        }
        if has_v4 && has_v6 {
            return true;
        }
    }
    false
}

/// Stable-partitions a dual-stack transport address list so all addresses of
/// the chosen leading family (`V6` when `lead_ipv6` is true, else `V4`) appear
/// first, followed immediately by all addresses of the opposite family for
/// Happy Eyeballs fallback. Intra-family ordering is preserved.
///
/// Empty, single-address, IPv4-only, and IPv6-only lists are returned
/// untouched.
pub fn order_for_transport(addrs: Vec<SocketAddr>, lead_ipv6: bool) -> Vec<SocketAddr> {
    if !is_dual_stack(&addrs) {
        return addrs;
    }
    let mut leading = Vec::with_capacity(addrs.len());
    let mut trailing = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() == lead_ipv6 {
            leading.push(addr);
        } else {
            trailing.push(addr);
        }
    }
    leading.extend(trailing);
    leading
}

fn filter_family(list: Vec<IpAddr>, family: ResolveFamily) -> Vec<IpAddr> {
    list.into_iter()
        .filter(|ip| ResolveFamily::of_ip(*ip) == family)
        .collect()
}

struct FlightGuard {
    inner: Arc<Inner>,
    key: String,
    flight: Arc<Flight>,
}
impl FlightGuard {
    fn is_current(&self, state: &State) -> bool {
        state
            .flights
            .get(&self.key)
            .is_some_and(|flight| Arc::ptr_eq(flight, &self.flight))
    }
    fn finish(&self, answer: Answer) {
        let mut state = crate::lock(&self.inner.state);
        // Cancelled generations publish through Drop, after releasing their
        // logical admission slot, so their waiters can join fresh work.
        if self.flight.cancel.is_cancelled() || self.flight.result.borrow().is_some() {
            return;
        }
        if self.is_current(&state) {
            let ttl = match &answer {
                Ok(_) => self.inner.policy.positive_ttl,
                Err(ResolveError::Failed(_)) => self.inner.policy.failure_ttl,
                Err(ResolveError::Timeout(_)) => self.inner.policy.timeout_ttl,
                Err(ResolveError::Capacity | ResolveError::Cancelled) => Duration::ZERO,
            };
            match &answer {
                Ok(list) => state
                    .cache
                    .insert_list(self.key.clone(), list.clone(), Instant::now()),
                Err(_) => {
                    state
                        .cache
                        .insert_result(self.key.clone(), answer.clone(), Instant::now(), ttl)
                }
            }
            state.flights.remove(&self.key);
        }
        self.flight.result.send_replace(Some(answer));
    }
    fn abandon_if_unobserved(&self) -> bool {
        let mut state = crate::lock(&self.inner.state);
        if self.flight.result.receiver_count() != 0 {
            return false;
        }
        if self.is_current(&state) {
            state.flights.remove(&self.key);
        }
        true
    }
}
impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut state = crate::lock(&self.inner.state);
        if self.is_current(&state) {
            state.flights.remove(&self.key);
        }
        state.active_queries -= 1;
        let empty = self.flight.result.borrow().is_none();
        if empty {
            self.flight
                .result
                .send_replace(Some(Err(ResolveError::Cancelled)));
        }
    }
}

async fn run_query(guard: FlightGuard) {
    if guard.flight.cancel.is_cancelled() || guard.abandon_if_unobserved() {
        return;
    }
    guard.inner.metrics.dns().note_backend_started();
    let timeout = guard.inner.policy.lookup_timeout;
    let future = guard
        .inner
        .resolver
        .resolve_list_classified(guard.key.clone());
    let mut future = Box::pin(tokio::time::timeout(timeout, future));
    loop {
        tokio::select! {
            biased;
            _ = guard.flight.cancel.cancelled() => return,
            result = &mut future => {
                let answer = result.unwrap_or(Err(ResolveError::Timeout(timeout))).and_then(|list| {
                    let mut seen = HashSet::new();
                    let list: Vec<_> = list.into_iter().filter(|ip| seen.insert(*ip)).collect();
                    if list.is_empty() { Err(ResolveError::Failed("no address resolved".into())) } else { Ok(list) }
                });
                if let Ok(list) = &answer { guard.inner.metrics.dns().note_family_mix(family_mix_of(list)); }
                guard.finish(answer);
                return;
            }
            _ = guard.flight.result.closed() => {
                if guard.abandon_if_unobserved() { return; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;

    struct HeldResolver {
        started: Arc<AtomicUsize>,
        gate: Arc<Semaphore>,
        hold_first_only: bool,
    }
    impl HostResolver for HeldResolver {
        fn resolve(&self, _: String) -> ResolverFuture {
            Box::pin(std::future::pending())
        }
        fn resolve_list_classified(&self, _: String) -> ClassifiedListFuture {
            let started = self.started.clone();
            let gate = self.gate.clone();
            let hold_first_only = self.hold_first_only;
            Box::pin(async move {
                let call = started.fetch_add(1, Ordering::SeqCst) + 1;
                if !hold_first_only || call == 1 {
                    let _permit = gate.acquire().await.map_err(|_| ResolveError::Cancelled)?;
                }
                Ok(vec![IpAddr::V4(std::net::Ipv4Addr::new(
                    192, 0, 2, call as u8,
                ))])
            })
        }
    }
    async fn until(mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !condition() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("condition did not become true"));
    }
    fn query(shared: &SharedDns) -> tokio::task::JoinHandle<Result<Vec<SocketAddr>, ResolveError>> {
        let shared = shared.clone();
        tokio::spawn(async move { shared.resolve_for_transport("generation.test", 80).await })
    }
    #[tokio::test]
    async fn retired_logical_generations_keep_admission_until_they_finish() {
        let started = Arc::new(AtomicUsize::new(0));
        let shared = SharedDns::with_policy(
            Arc::new(HeldResolver {
                started: started.clone(),
                gate: Arc::new(Semaphore::new(0)),
                hold_first_only: false,
            }),
            Arc::new(MetricsRegistry::new()),
            DnsPolicy {
                max_in_flight: 2,
                ..DnsPolicy::default()
            },
        );
        let first = query(&shared);
        until(|| started.load(Ordering::SeqCst) == 1).await;
        shared.invalidate("generation.test");
        let second = query(&shared);
        until(|| started.load(Ordering::SeqCst) == 2).await;
        shared.invalidate("generation.test");
        for _ in 0..20 {
            assert_eq!(
                shared.resolve_for_transport("generation.test", 80).await,
                Err(ResolveError::Capacity)
            );
            shared.invalidate("generation.test");
        }
        assert_eq!(started.load(Ordering::SeqCst), 2);
        first.abort();
        second.abort();
        let _ = (first.await, second.await);
        until(|| crate::lock(&shared.inner.state).active_queries == 0).await;
        assert!(crate::lock(&shared.inner.state).flights.is_empty());
    }

    #[tokio::test]
    async fn retired_logical_answer_cannot_overwrite_new_cache_generation() {
        let old_gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let shared = SharedDns::with_resolver(Arc::new(HeldResolver {
            started: started.clone(),
            gate: old_gate.clone(),
            hold_first_only: true,
        }));
        let first = query(&shared);
        until(|| started.load(Ordering::SeqCst) == 1).await;
        shared.invalidate("generation.test");
        let second = query(&shared);
        until(|| started.load(Ordering::SeqCst) == 2).await;
        assert!(second.await.unwrap_or_else(|e| panic!("{e}")).is_ok());
        // The new answer is already cached before the old generation returns.
        old_gate.add_permits(1);
        assert!(first.await.unwrap_or_else(|e| panic!("{e}")).is_ok());
        assert_eq!(
            shared.cached_family_list("generation.test", ResolveFamily::V4, Instant::now()),
            Some(vec![IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2))])
        );
    }

    #[test]
    fn order_for_transport_decision_table() {
        let v4a = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), 443);
        let v4b = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)), 443);
        let v6a = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let v6b = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            443,
        );

        let cases: &[(&str, Vec<SocketAddr>, bool, Vec<SocketAddr>)] = &[
            (
                "dual v4-first, lead_ipv6=true",
                vec![v4a, v4b, v6a, v6b],
                true,
                vec![v6a, v6b, v4a, v4b],
            ),
            (
                "dual v4-first, lead_ipv6=false",
                vec![v4a, v4b, v6a, v6b],
                false,
                vec![v4a, v4b, v6a, v6b],
            ),
            (
                "dual v6-first, lead_ipv6=true",
                vec![v6a, v6b, v4a, v4b],
                true,
                vec![v6a, v6b, v4a, v4b],
            ),
            (
                "dual v6-first, lead_ipv6=false",
                vec![v6a, v6b, v4a, v4b],
                false,
                vec![v4a, v4b, v6a, v6b],
            ),
            (
                "dual interleaved, lead_ipv6=true preserves intra-family order",
                vec![v4a, v6a, v4b, v6b],
                true,
                vec![v6a, v6b, v4a, v4b],
            ),
            (
                "dual interleaved, lead_ipv6=false preserves intra-family order",
                vec![v4a, v6a, v4b, v6b],
                false,
                vec![v4a, v4b, v6a, v6b],
            ),
            (
                "ipv4-only unchanged with lead_ipv6=true",
                vec![v4a, v4b],
                true,
                vec![v4a, v4b],
            ),
            (
                "ipv4-only unchanged with lead_ipv6=false",
                vec![v4a, v4b],
                false,
                vec![v4a, v4b],
            ),
            (
                "ipv6-only unchanged with lead_ipv6=true",
                vec![v6a, v6b],
                true,
                vec![v6a, v6b],
            ),
            (
                "ipv6-only unchanged with lead_ipv6=false",
                vec![v6a, v6b],
                false,
                vec![v6a, v6b],
            ),
            ("empty unchanged with lead_ipv6=true", vec![], true, vec![]),
            (
                "empty unchanged with lead_ipv6=false",
                vec![],
                false,
                vec![],
            ),
        ];

        for (label, input, lead_ipv6, want) in cases {
            assert_eq!(
                order_for_transport(input.clone(), *lead_ipv6),
                *want,
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn resolve_for_transport_balanced_alternates_dual_stack_only() {
        struct TableResolver {
            records: HashMap<String, Vec<IpAddr>>,
        }
        impl HostResolver for TableResolver {
            fn resolve(&self, host: String) -> ResolverFuture {
                let first = self
                    .records
                    .get(&host)
                    .and_then(|list| list.first().copied())
                    .ok_or_else(|| format!("unknown host {host}"));
                Box::pin(std::future::ready(first))
            }
            fn resolve_list_classified(&self, host: String) -> ClassifiedListFuture {
                let answer = self
                    .records
                    .get(&host)
                    .cloned()
                    .ok_or_else(|| ResolveError::Failed(format!("unknown host {host}")));
                Box::pin(std::future::ready(answer))
            }
        }

        let v4a = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let v4b = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));
        let v6a = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6b = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));

        let shared = SharedDns::with_resolver(Arc::new(TableResolver {
            records: HashMap::from([
                ("dual.test".to_string(), vec![v4a, v4b, v6a, v6b]),
                ("v4only.test".to_string(), vec![v4a, v4b]),
                ("v6only.test".to_string(), vec![v6a, v6b]),
            ]),
        }));

        let sa = |ip| SocketAddr::new(ip, 443);
        let v6_first = vec![sa(v6a), sa(v6b), sa(v4a), sa(v4b)];
        let v4_first = vec![sa(v4a), sa(v4b), sa(v6a), sa(v6b)];

        // Turn 0: IPv6 leads, IPv4 follows for Happy Eyeballs fallback.
        let got0 = shared
            .resolve_for_transport_balanced("dual.test", 443)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got0, v6_first);

        // Literals and single-family hosts pass through untouched and do not
        // advance the dual-stack turn counter.
        assert_eq!(
            shared
                .resolve_for_transport_balanced("192.0.2.1", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            vec![sa(v4a)]
        );
        assert_eq!(
            shared
                .resolve_for_transport_balanced("2001:db8::1", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            vec![sa(v6a)]
        );
        assert_eq!(
            shared
                .resolve_for_transport_balanced("v4only.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            vec![sa(v4a), sa(v4b)]
        );
        assert_eq!(
            shared
                .resolve_for_transport_balanced("v6only.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            vec![sa(v6a), sa(v6b)]
        );

        // Turns 1, 2, 3 alternate cleanly: V4 -> V6 -> V4, always preserving both families.
        assert_eq!(
            shared
                .resolve_for_transport_balanced("dual.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            v4_first
        );
        assert_eq!(
            shared
                .resolve_for_transport_balanced("dual.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            v6_first
        );
        assert_eq!(
            shared
                .resolve_for_transport_balanced("dual.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            v4_first
        );

        // Plain resolve_for_transport preserves exact resolver order and does
        // not disturb the alternation counter.
        for _ in 0..3 {
            assert_eq!(
                shared
                    .resolve_for_transport("dual.test", 443)
                    .await
                    .unwrap_or_else(|e| panic!("{e}")),
                v4_first
            );
        }
        // Turn 4 still leads with IPv6.
        assert_eq!(
            shared
                .resolve_for_transport_balanced("dual.test", 443)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            v6_first
        );
    }
}
