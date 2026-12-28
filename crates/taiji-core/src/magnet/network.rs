//! Metadata peer transport. TCP, uTP and DHT use the same bound port;
//! the embedding host may map that listener through the NAT binding watch.
use crate::nat::NatEngine;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use taiji_bt::peer_wire::{Handshake, Reserved};
use taiji_bt::utp::{PeerConnectionType, Transport};
use taiji_io::udp_demux::{self, DemuxChannels, DemuxConfig, UdpDemuxHandle};
use taiji_io::utp::{UtpConfig, UtpConnectHalf};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

pub(super) trait PeerIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PeerIo for T {}
pub(super) type Stream = Box<dyn PeerIo>;

pub(super) struct Incoming {
    pub stream: Stream,
    pub address: SocketAddr,
    pub face: usize,
    pub transport: Transport,
    pub handshake: Handshake,
}

pub(super) struct Dialer {
    pub port: u16,
    pub nat: Option<NatEngine>,
    v4: UtpConnectHalf,
    v6: Option<UtpConnectHalf>,
    scheduler: Arc<super::scheduler::DialScheduler>,
    urgent: Arc<Semaphore>,
    pub self_v4: Option<IpAddr>,
    pub self_v6: Option<IpAddr>,
    pub announces: Arc<taiji_bt::tracker::budget::AnnounceBudget>,
}

impl Dialer {
    pub fn retire_stalled(&self, owner: u64) {
        self.scheduler.retire_stalled(owner);
    }
    pub fn advertised(&self, transport: Transport, address: SocketAddr) -> u16 {
        if address.is_ipv6() {
            return self.port;
        }
        self.nat
            .as_ref()
            .and_then(|nat| match transport {
                Transport::Tcp => nat.external_ports().tcp,
                Transport::Utp => nat.external_ports().udp,
            })
            .unwrap_or(self.port)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "metadata connection assembly keeps identity, transport and lifecycle ownership explicit"
    )]
    async fn attempt(
        &self,
        address: SocketAddr,
        hash: &[u8; 20],
        peer_id: &[u8; 20],
        reserved: Reserved,
        transport: Transport,
        budget: Duration,
        crypto: taiji_bt::mse::CryptoPolicy,
    ) -> Option<(Stream, Handshake, Transport)> {
        tokio::time::timeout(budget, async {
            let stream = self.open(address, transport).await?;
            let (stream, handshake) =
                handshake_with_policy(stream, hash, peer_id, reserved, crypto, budget, || {
                    self.open(address, transport)
                })
                .await?;
            if handshake.peer_id == *peer_id {
                return None;
            }
            Some((stream, handshake, transport))
        })
        .await
        .ok()
        .flatten()
    }

    /// One raw transport connection (no handshake). uTP application writes
    /// buffer during SynSent and flush on Connected, so the handshake
    /// writes are naturally equivalent to waiting for the connection.
    async fn open(&self, address: SocketAddr, transport: Transport) -> Option<Stream> {
        Some(match transport {
            Transport::Tcp => {
                let stream = tokio::net::TcpStream::connect(address).await.ok()?;
                let _ = stream.set_nodelay(true);
                Box::new(stream)
            }
            Transport::Utp => Box::new(
                if address.is_ipv4() {
                    &self.v4
                } else {
                    self.v6.as_ref()?
                }
                .connect(address),
            ),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "metadata connection assembly keeps identity, transport and lifecycle ownership explicit"
    )]
    pub async fn connect(
        &self,
        owner: u64,
        foreground: bool,
        address: SocketAddr,
        hash: &[u8; 20],
        peer_id: &[u8; 20],
        reserved: Reserved,
        policy: PeerConnectionType,
        crypto: taiji_bt::mse::CryptoPolicy,
        punch: bool,
        urgent: bool,
        token: &CancellationToken,
        admitted: impl FnOnce(),
    ) -> Option<(Stream, Handshake, Transport)> {
        let (ordinary_permit, _urgent_permit) = if urgent {
            let permit = tokio::select! { _ = token.cancelled() => return None, permit = self.urgent.clone().acquire_owned() => permit.ok()? };
            (None, Some(permit))
        } else {
            (
                Some(self.scheduler.acquire(owner, foreground, token).await?),
                None,
            )
        };
        admitted();
        let admission = ordinary_permit
            .as_ref()
            .map_or_else(|| token.clone(), |permit| permit.cancel.clone());
        let run = async {
            if punch {
                for _ in 0..3 {
                    if let Some(result) = self
                        .attempt(
                            address,
                            hash,
                            peer_id,
                            reserved,
                            Transport::Utp,
                            Duration::from_secs(3),
                            crypto,
                        )
                        .await
                    {
                        return Some(result);
                    }
                }
                return None;
            }
            let plan = taiji_bt::utp::dial_plan(policy);
            let budget = Duration::from_secs(8);
            let preferred =
                self.attempt(address, hash, peer_id, reserved, plan[0]?, budget, crypto);
            if let Some(fallback) = plan[1] {
                race_transports(
                    preferred,
                    self.attempt(address, hash, peer_id, reserved, fallback, budget, crypto),
                    Duration::from_millis(250),
                )
                .await
            } else {
                preferred.await
            }
        };
        tokio::select! { _ = admission.cancelled() => None, result = run => result }
    }
}

/// Launch the fallback after a short head start, or immediately on failure.
/// Dropping the losing future closes its TCP/uTP stream and handshake.
async fn race_transports<T>(
    first: impl std::future::Future<Output = Option<T>>,
    second: impl std::future::Future<Output = Option<T>>,
    delay: Duration,
) -> Option<T> {
    tokio::pin!(first);
    tokio::pin!(second);
    tokio::select! {
        result = &mut first => { return match result { Some(value) => Some(value), None => second.await }; }
        _ = tokio::time::sleep(delay) => {}
    }
    tokio::select! {
        result = &mut first => match result { Some(value) => Some(value), None => second.await },
        result = &mut second => match result { Some(value) => Some(value), None => first.await },
    }
}

/// The outbound crypto shape of one metadata dial (the engine's rule,
/// taiji-engine transit.rs `outbound_crypto_shape`/`handshake_over`).
/// require -> MSE only (a failed negotiation drops the connection — no
/// silent plaintext fallback, `InitiatorMSEHandshakeCommand.cc`);
/// min-crypto-level=arc4 without require -> MSE-first with a legacy
/// fallback on a fresh connection (a legacy-only peer's refusal / no
/// answer / any negotiation rejection); the default plain policy keeps
/// dialing legacy directly — zero behavior change for default users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CryptoShape {
    MseOnly,
    MseFirstThenLegacy,
    LegacyOnly,
}

fn outbound_crypto_shape(crypto: taiji_bt::mse::CryptoPolicy) -> CryptoShape {
    if crypto.require_crypto {
        CryptoShape::MseOnly
    } else if crypto.min_level == taiji_bt::mse::CryptoLevel::Arc4 {
        CryptoShape::MseFirstThenLegacy
    } else {
        CryptoShape::LegacyOnly
    }
}

/// The BT handshake tail of one metadata dial, under the session crypto
/// policy (generalized over TCP/µTP: both are opened before this runs and
/// buffer the handshake writes). The MSE-first fallback dials a fresh
/// connection through `redial` — the failed negotiation's bytes are not
/// reusable (`InitiatorMSEHandshakeCommand.cc`); the fallback is consumed
/// at most once.
pub(super) async fn handshake_with_policy<R, RF>(
    stream: Stream,
    hash: &[u8; 20],
    peer_id: &[u8; 20],
    reserved: Reserved,
    crypto: taiji_bt::mse::CryptoPolicy,
    timeout: Duration,
    redial: R,
) -> Option<(Stream, Handshake)>
where
    R: FnOnce() -> RF,
    RF: std::future::Future<Output = Option<Stream>>,
{
    match outbound_crypto_shape(crypto) {
        CryptoShape::LegacyOnly => shook_legacy(stream, hash, peer_id, reserved, timeout).await,
        CryptoShape::MseOnly => {
            let (enc, _) = match taiji_bt::mse::connect(stream, *hash, crypto, timeout).await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::debug!(target: "taiji::core::magnet", %e,
                        "MSE failed and bt-require-crypto forbids legacy fallback");
                    return None;
                }
            };
            shook_mse(enc, hash, peer_id, reserved, timeout).await
        }
        CryptoShape::MseFirstThenLegacy => {
            match taiji_bt::mse::connect(stream, *hash, crypto, timeout).await {
                Ok((enc, _)) => shook_mse(enc, hash, peer_id, reserved, timeout).await,
                Err(e) => {
                    tracing::debug!(target: "taiji::core::magnet", %e,
                        "MSE-preferred handshake failed; retrying legacy on a fresh connection");
                    let fresh = redial().await?;
                    shook_legacy(fresh, hash, peer_id, reserved, timeout).await
                }
            }
        }
    }
}

/// The BT handshake over a negotiated MSE stream (the require and
/// MSE-first success arms; the stream is transparent afterwards).
async fn shook_mse(
    enc: taiji_bt::mse::Encrypted<Stream>,
    hash: &[u8; 20],
    peer_id: &[u8; 20],
    reserved: Reserved,
    timeout: Duration,
) -> Option<(Stream, Handshake)> {
    let (stream, handshake) =
        taiji_bt::peer::handshake_exchange(enc, hash, peer_id, reserved, timeout)
            .await
            .ok()?;
    Some((Box::new(stream), handshake))
}

/// The direct legacy handshake (the default arm and the MSE-first
/// fallback arm).
async fn shook_legacy(
    stream: Stream,
    hash: &[u8; 20],
    peer_id: &[u8; 20],
    reserved: Reserved,
    timeout: Duration,
) -> Option<(Stream, Handshake)> {
    let (stream, handshake) =
        taiji_bt::peer::handshake_exchange(stream, hash, peer_id, reserved, timeout)
            .await
            .ok()?;
    Some((Box::new(stream), handshake))
}

/// One metadata face row of the shared listener's candidate table:
/// infohash -> (reserved, own peer id, face crypto policy). The peer id
/// and policy are the owning task's (`update_candidates` rebuilds rows
/// from the live subscribers).
pub(super) type Candidates =
    Arc<std::sync::Mutex<Vec<([u8; 20], Reserved, [u8; 20], taiji_bt::mse::CryptoPolicy)>>>;

pub(super) struct Network {
    pub dialer: Arc<Dialer>,
    pub incoming: mpsc::Receiver<Incoming>,
    pub dht: Option<(mpsc::Receiver<udp_demux::InboundPacket>, UdpDemuxHandle)>,
    pub dht6: Option<(mpsc::Receiver<udp_demux::InboundPacket>, UdpDemuxHandle)>,
    pub candidates: Candidates,
    pub _registration: Option<super::services::Subscription>,
    token: CancellationToken,
}

impl Drop for Network {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl Network {
    pub fn cancellation(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn release_registration(&mut self) {
        self._registration.take();
    }

    pub fn lease(
        dialer: Arc<Dialer>,
        incoming: mpsc::Receiver<Incoming>,
        registration: super::services::Subscription,
        parent: &CancellationToken,
    ) -> Self {
        Self {
            dialer,
            incoming,
            dht: None,
            dht6: None,
            candidates: Arc::new(std::sync::Mutex::new(Vec::new())),
            _registration: Some(registration),
            token: parent.child_token(),
        }
    }
    pub async fn bind(
        requested: u16,
        peer_id: [u8; 20],
        candidates: Vec<([u8; 20], Reserved)>,
        nat: Option<NatEngine>,
        parent: &CancellationToken,
        crypto: taiji_bt::mse::CryptoPolicy,
    ) -> Result<Self, String> {
        let token = parent.child_token();
        let mut bound = None;
        let count = if requested == 0 { 1 } else { 119 };
        for offset in 0..count {
            let port = requested.saturating_add(offset);
            let Ok(tcp) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await else {
                continue;
            };
            let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
            match udp_demux::spawn(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                DemuxConfig {
                    port,
                    ..Default::default()
                },
                token.clone(),
            )
            .await
            {
                Ok((channels, demux)) => {
                    bound = Some((tcp, port, channels, demux));
                    break;
                }
                Err(_) => continue,
            }
        }
        let Some((tcp, port, channels, demux)) = bound else {
            return Err("metadata peer listener could not bind TCP and UDP".into());
        };
        if let Some(nat) = &nat {
            // External mapping ownership is asynchronous. A slow router cannot
            // block peer discovery; its watch still publishes a later result.
            let _ = tokio::time::timeout(Duration::from_secs(2), nat.map_listen_port(port)).await;
        }
        let (tx, incoming) = mpsc::channel(64);
        let permits = Arc::new(Semaphore::new(64));
        let candidates: Candidates = Arc::new(std::sync::Mutex::new(
            candidates
                .into_iter()
                .map(|(hash, flags)| (hash, flags, peer_id, crypto))
                .collect(),
        ));
        tcp_accept(
            tcp,
            tx.clone(),
            permits.clone(),
            candidates.clone(),
            crypto,
            token.clone(),
        );
        let DemuxChannels { dht, tracker, utp } = channels;
        drop(tracker);
        let (listener, _) = taiji_io::utp::listener::spawn_utp(
            utp,
            demux.clone(),
            UtpConfig::default(),
            token.clone(),
        );
        let v4 = listener.connect_half();
        utp_accept(
            listener,
            tx.clone(),
            permits.clone(),
            candidates.clone(),
            crypto,
            token.clone(),
        );
        let mut v6 = None;
        let mut dht6 = None;
        if let Ok((channels6, demux6)) = udp_demux::spawn(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            DemuxConfig {
                port,
                ..Default::default()
            },
            token.clone(),
        )
        .await
        {
            dht6 = Some((channels6.dht, demux6.clone()));
            drop(channels6.tracker);
            let (listener, _) = taiji_io::utp::listener::spawn_utp(
                channels6.utp,
                demux6,
                UtpConfig::default(),
                token.clone(),
            );
            v6 = Some(listener.connect_half());
            utp_accept(
                listener,
                tx.clone(),
                permits.clone(),
                candidates.clone(),
                crypto,
                token.clone(),
            );
            if let Ok(tcp6) = TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).await {
                tcp_accept(tcp6, tx, permits, candidates.clone(), crypto, token.clone());
            }
        }
        let self_v4 = taiji_bt::dht::security::probe_source_ip(false).await;
        let self_v6 = None;
        Ok(Self {
            dialer: Arc::new(Dialer {
                port,
                nat,
                v4,
                v6,
                scheduler: super::scheduler::DialScheduler::new(),
                urgent: Arc::new(Semaphore::new(8)),
                self_v4,
                self_v6,
                announces: Arc::new(taiji_bt::tracker::budget::AnnounceBudget::default()),
            }),
            incoming,
            dht: Some((dht, demux)),
            dht6,
            candidates,
            _registration: None,
            token,
        })
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "metadata connection assembly keeps identity, transport and lifecycle ownership explicit"
)]
fn accept_one(
    stream: Stream,
    address: SocketAddr,
    transport: Transport,
    tx: mpsc::Sender<Incoming>,
    permits: Arc<Semaphore>,
    candidates: Candidates,
    listener_crypto: taiji_bt::mse::CryptoPolicy,
    token: CancellationToken,
) {
    let Some(address) = crate::engine::addr_hygiene::sanitize_discovered_addr(address) else {
        return;
    };
    let Ok(permit) = permits.try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let accept = async {
            // Shared-listener sniff rule: require_crypto is held off so a
            // mixed listener can still serve the non-requiring faces; the
            // matched face's policy rejects a plaintext handshake inside
            // the seam BEFORE the reply is written — a plaintext probe
            // gets zero bytes whether or not the infohash matches, the
            // same as the engine's inbound face
            // (`ReceiverMSEHandshakeCommand.cc:100`). min_level still
            // drives the MSE level selection, so an arc4 minimum cannot
            // negotiate down to plain.
            let sniff = taiji_bt::mse::CryptoPolicy {
                require_crypto: false,
                min_level: listener_crypto.min_level,
            };
            // The snapshot is owned because a mutex guard must not be held
            // across the accept's await points; one small per-connection
            // copy bounded by the face count.
            let rows = crate::lock(&candidates).clone();
            let accepted =
                taiji_bt::mse::accept_any_per_peer(stream, &rows, sniff, Duration::from_secs(10))
                    .await
                    .ok()?;
            let (_, _, own_id, face_crypto) = rows[accepted.matched];
            // A plaintext connection is never usable for a face that
            // requires crypto. The legacy face was already rejected inside
            // the seam before anything was written; this check now catches
            // only an MSE-plain negotiation, which is safe to inspect
            // after the fact — an MSE caller has proven infohash knowledge
            // (it hashed the infohash into SKEY to complete the exchange),
            // so this drop reveals nothing.
            if accepted.crypto == taiji_bt::mse::CryptoLevel::Plain && face_crypto.require_crypto {
                tracing::debug!(target: "taiji::core::magnet", %address,
                    "plaintext inbound rejected (bt-require-crypto)");
                return None;
            }
            // The MSE arm's self-connect drop (the plaintext entry rejects
            // it before the reply).
            if accepted.handshake.peer_id == own_id {
                return None;
            }
            Some((
                Box::new(accepted.stream),
                accepted.matched,
                accepted.handshake,
            ))
        };
        let result = tokio::select! {
            _ = token.cancelled() => return,
            result = tokio::time::timeout(Duration::from_secs(10),accept) => result.ok().flatten(),
        };
        if let Some((stream, face, handshake)) = result {
            tokio::select! {
                _ = token.cancelled() => {},
                _ = tx.send(Incoming { stream, address, face, transport, handshake }) => {},
            }
        }
    });
}

fn tcp_accept(
    listener: TcpListener,
    tx: mpsc::Sender<Incoming>,
    permits: Arc<Semaphore>,
    candidates: Candidates,
    crypto: taiji_bt::mse::CryptoPolicy,
    token: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, address)) => {
                        let _=stream.set_nodelay(true);
                        accept_one(Box::new(stream), address, Transport::Tcp, tx.clone(), permits.clone(), candidates.clone(), crypto, token.clone());
                    },
                    Err(_) => break,
                }
            }
        }
    });
}

fn utp_accept(
    mut listener: taiji_io::utp::UtpListenerHandle,
    tx: mpsc::Sender<Incoming>,
    permits: Arc<Semaphore>,
    candidates: Candidates,
    crypto: taiji_bt::mse::CryptoPolicy,
    token: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                accepted = listener.accept_from() => match accepted {
                    Some((address, stream)) => accept_one(Box::new(stream), address, Transport::Utp, tx.clone(), permits.clone(), candidates.clone(), crypto, token.clone()),
                    None => break,
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn transport_race_does_not_wait_for_a_stalled_preference() {
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            race_transports(
                std::future::pending::<Option<u8>>(),
                async { Some(2) },
                Duration::from_millis(10),
            ),
        )
        .await;
        assert_eq!(result.unwrap_or_else(|e| panic!("{e}")), Some(2));
        assert_eq!(
            race_transports(async { None }, async { Some(3) }, Duration::from_secs(10)).await,
            Some(3)
        );
        assert_eq!(
            race_transports(
                async { Some(1) },
                std::future::pending::<Option<u8>>(),
                Duration::from_secs(1)
            )
            .await,
            Some(1)
        );
    }

    /// The metadata-phase crypto-face suite, modeled on the engine's
    /// outbound duplex tests (taiji-engine transit.rs
    /// `outbound_crypto_tests`) and the bt::mse duplex tests.
    mod crypto {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use taiji_bt::mse::{CryptoLevel, CryptoPolicy, PeerStream};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const IH: [u8; 20] = [0x4d; 20];
        const MY_ID: [u8; 20] = *b"-TJ0001-MAGNETDIALER";
        const PEER_ID: [u8; 20] = *b"-TJ0001-MAGNETPEER01";
        const TIMEOUT: Duration = Duration::from_secs(5);

        fn ok<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> T {
            match r {
                Ok(v) => v,
                Err(e) => panic!("{what}: {e}"),
            }
        }

        fn some<T>(v: Option<T>, what: &str) -> T {
            match v {
                Some(v) => v,
                None => panic!("{what}"),
            }
        }

        fn require() -> CryptoPolicy {
            CryptoPolicy {
                require_crypto: true,
                min_level: CryptoLevel::Plain,
            }
        }

        fn arc4_prefer() -> CryptoPolicy {
            CryptoPolicy {
                require_crypto: false,
                min_level: CryptoLevel::Arc4,
            }
        }

        /// Fallback-redial counter probe (the no-fallback assertion:
        /// count = 0).
        fn probe() -> (
            Arc<AtomicUsize>,
            impl FnOnce() -> std::future::Ready<Option<Stream>>,
        ) {
            let counter = Arc::new(AtomicUsize::new(0));
            let counter2 = counter.clone();
            let redial = move || {
                counter2.fetch_add(1, Ordering::SeqCst);
                std::future::ready(None)
            };
            (counter, redial)
        }

        /// Mapping decision table (the pure-function face, no IO; the
        /// engine's twin lives in taiji-engine transit.rs
        /// `outbound_shape_mapping_table`).
        #[test]
        fn outbound_shape_mapping_table() {
            assert_eq!(
                outbound_crypto_shape(CryptoPolicy::optional()),
                CryptoShape::LegacyOnly,
                "the default plain shape keeps dialing legacy directly"
            );
            assert_eq!(outbound_crypto_shape(require()), CryptoShape::MseOnly);
            assert_eq!(
                outbound_crypto_shape(arc4_prefer()),
                CryptoShape::MseFirstThenLegacy
            );
        }

        /// The default policy keeps dialing legacy directly: the mock
        /// peer reads a 68-byte legacy handshake as the connection's
        /// FIRST bytes (an MSE-first dial sends a fixed 96-byte DH
        /// public key instead), zero fallback redials.
        #[tokio::test]
        async fn default_policy_dials_legacy_and_never_sends_mse() {
            let (a, b) = tokio::io::duplex(1024);
            let peer = tokio::spawn(async move {
                let mut s = b;
                let mut hs = [0u8; taiji_bt::peer_wire::HANDSHAKE_LEN];
                ok(
                    ok(
                        tokio::time::timeout(TIMEOUT, s.read_exact(&mut hs)).await,
                        "peer must receive a 68-byte legacy handshake first: timeout",
                    ),
                    "peer must receive a 68-byte legacy handshake first",
                );
                let theirs = Handshake::decode(&hs).unwrap_or_else(|e| panic!("decode: {e:?}"));
                assert_eq!(IH, theirs.info_hash);
                assert_eq!(MY_ID, theirs.peer_id);
                let reply = Handshake {
                    reserved: Reserved::aria2_default(),
                    info_hash: IH,
                    peer_id: PEER_ID,
                };
                ok(s.write_all(&reply.encode()).await, "peer reply");
            });
            let (redials, redial) = probe();
            let (_stream, handshake) = some(
                handshake_with_policy(
                    Box::new(a),
                    &IH,
                    &MY_ID,
                    Reserved::aria2_default(),
                    CryptoPolicy::optional(),
                    TIMEOUT,
                    redial,
                )
                .await,
                "legacy dial under the default policy",
            );
            assert_eq!(PEER_ID, handshake.peer_id);
            assert_eq!(0, redials.load(Ordering::SeqCst));
            let _ = peer.await;
        }

        /// A peer that only speaks MSE (the acceptor refuses legacy
        /// under require) supplies the handshake once the policy
        /// requires crypto: the dial sends the MSE step-1 public key,
        /// the negotiation lands ARC4 (the require-side provide excludes
        /// plain), and the BT handshake completes over the encrypted
        /// stream; zero redials.
        #[tokio::test]
        async fn require_crypto_negotiates_with_an_mse_only_peer() {
            let (a, b) = tokio::io::duplex(8192);
            let peer = tokio::spawn(async move {
                let accepted = ok(
                    taiji_bt::mse::accept_any_per_peer(
                        b,
                        &[(
                            IH,
                            Reserved::aria2_default(),
                            PEER_ID,
                            CryptoPolicy {
                                require_crypto: true,
                                min_level: CryptoLevel::Plain,
                            },
                        )],
                        require(),
                        TIMEOUT,
                    )
                    .await,
                    "mse accept",
                );
                assert!(
                    matches!(accepted.stream, PeerStream::Encrypted(_)),
                    "the MSE-only face must complete the encrypted arm"
                );
                assert_eq!(CryptoLevel::Arc4, accepted.crypto);
                assert_eq!(MY_ID, accepted.handshake.peer_id);
            });
            let (redials, redial) = probe();
            let (_stream, handshake) = some(
                handshake_with_policy(
                    Box::new(a),
                    &IH,
                    &MY_ID,
                    Reserved::aria2_default(),
                    require(),
                    TIMEOUT,
                    redial,
                )
                .await,
                "require-crypto dial against an MSE-only peer",
            );
            assert_eq!(PEER_ID, handshake.peer_id);
            assert_eq!(0, redials.load(Ordering::SeqCst));
            let _ = peer.await;
        }

        /// Under require-crypto a legacy-only peer (it cannot parse the
        /// MSE byte face and disconnects) leaves no fallback: the dial
        /// fails and the redial closure is never consumed — no silent
        /// plaintext retry (`InitiatorMSEHandshakeCommand.cc`).
        #[tokio::test]
        async fn require_crypto_never_falls_back_to_legacy() {
            let (a, b) = tokio::io::duplex(1024);
            let peer = tokio::spawn(async move {
                let mut s = b;
                let mut step1 = [0u8; taiji_io::mse::KEY_LENGTH];
                ok(
                    ok(
                        tokio::time::timeout(TIMEOUT, s.read_exact(&mut step1)).await,
                        "peer must receive the 96-byte MSE public key: timeout",
                    ),
                    "peer must receive the 96-byte MSE public key (proves MSE-only)",
                );
            });
            let (redials, redial) = probe();
            let result = handshake_with_policy(
                Box::new(a),
                &IH,
                &MY_ID,
                Reserved::aria2_default(),
                require(),
                TIMEOUT,
                redial,
            )
            .await;
            assert!(
                result.is_none(),
                "require-crypto must not fall back to legacy on a refused MSE dial"
            );
            assert_eq!(0, redials.load(Ordering::SeqCst));
            let _ = peer.await;
        }

        /// min-crypto-level=arc4 without require dials MSE first;
        /// against a legacy-only peer the fallback dials legacy on a
        /// fresh connection (exactly one redial) and completes.
        #[tokio::test]
        async fn arc4_prefer_falls_back_to_legacy_on_a_fresh_connection() {
            let (first, peer1) = tokio::io::duplex(1024);
            let refused = tokio::spawn(async move {
                let mut s = peer1;
                let mut step1 = [0u8; taiji_io::mse::KEY_LENGTH];
                ok(
                    ok(
                        tokio::time::timeout(TIMEOUT, s.read_exact(&mut step1)).await,
                        "first connection must carry the MSE public key: timeout",
                    ),
                    "first connection must carry the MSE public key (MSE-first)",
                );
            });
            let (second, peer2) = tokio::io::duplex(1024);
            let legacy = tokio::spawn(async move {
                let mut s = peer2;
                let mut hs = [0u8; taiji_bt::peer_wire::HANDSHAKE_LEN];
                ok(s.read_exact(&mut hs).await, "legacy peer read");
                let reply = Handshake {
                    reserved: Reserved::aria2_default(),
                    info_hash: IH,
                    peer_id: PEER_ID,
                };
                ok(s.write_all(&reply.encode()).await, "legacy peer reply");
            });
            let redials = Arc::new(AtomicUsize::new(0));
            let probe = redials.clone();
            let (stream, handshake) = some(
                handshake_with_policy(
                    Box::new(first),
                    &IH,
                    &MY_ID,
                    Reserved::aria2_default(),
                    arc4_prefer(),
                    TIMEOUT,
                    move || {
                        probe.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Some(Box::new(second) as Stream))
                    },
                )
                .await,
                "MSE-first fallback dial",
            );
            assert_eq!(PEER_ID, handshake.peer_id);
            assert_eq!(1, redials.load(Ordering::SeqCst), "exactly one redial");
            let _ = stream;
            let _ = refused.await;
            let _ = legacy.await;
        }

        /// Inbound, loopback listener: the optional face still serves a
        /// legacy caller; under require-crypto the same legacy dial
        /// completes the sniff (the infohash reveal) and the reply, but
        /// the connection never reaches the phase (the shared-listener
        /// rule, `ReceiverMSEHandshakeCommand.cc` legacy arm).
        #[tokio::test]
        async fn legacy_inbound_is_served_when_optional_and_rejected_under_require() {
            // Optional face: served.
            let token = CancellationToken::new();
            let mut network = ok(
                Network::bind(
                    0,
                    MY_ID,
                    vec![(IH, Reserved::aria2_default())],
                    None,
                    &token,
                    CryptoPolicy::optional(),
                )
                .await,
                "bind optional listener",
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], network.dialer.port));
            let (_stream, reply) = ok(
                dial_legacy(address).await,
                "legacy dial against the optional face",
            );
            assert_eq!(MY_ID, reply.peer_id);
            let incoming = ok(
                tokio::time::timeout(Duration::from_secs(2), network.incoming.recv()).await,
                "optional face must serve the legacy inbound",
            );
            let incoming = some(incoming, "incoming");
            assert_eq!(IH, incoming.handshake.info_hash);
            drop(network);
            token.cancel();

            // Require face: rejected before the reply — the legacy dial
            // fails at the handshake exchange (EOF, zero bytes), the same
            // wire behavior as the engine's inbound face under require.
            let token = CancellationToken::new();
            let mut network = ok(
                Network::bind(
                    0,
                    MY_ID,
                    vec![(IH, Reserved::aria2_default())],
                    None,
                    &token,
                    require(),
                )
                .await,
                "bind require listener",
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], network.dialer.port));
            assert!(
                dial_legacy(address).await.is_err(),
                "a plaintext dial naming a requiring face must get no reply"
            );
            let served = tokio::time::timeout(Duration::from_millis(500), network.incoming.recv())
                .await
                .is_ok();
            assert!(
                !served,
                "a plaintext inbound must never reach a require-crypto face"
            );
            drop(network);
            token.cancel();
        }

        /// A raw plaintext probe: write the 68-byte legacy handshake
        /// naming `info_hash`, then read until EOF or a full reply
        /// (68 bytes); returns the number of bytes the listener answered
        /// with. A face that rejects without answering closes the
        /// connection, so a read of 0 is the no-reply signal; a served
        /// face's 68-byte reply is read without waiting for its
        /// connection close.
        async fn probe_reply_bytes(
            address: std::net::SocketAddr,
            info_hash: [u8; 20],
            peer_id: [u8; 20],
        ) -> usize {
            let mut probe = tokio::net::TcpStream::connect(address)
                .await
                .unwrap_or_else(|e| panic!("probe connect: {e}"));
            let handshake = Handshake {
                reserved: Reserved::aria2_default(),
                info_hash,
                peer_id,
            };
            probe
                .write_all(&handshake.encode())
                .await
                .unwrap_or_else(|e| panic!("probe write: {e}"));
            let mut answered = [0u8; taiji_bt::peer_wire::HANDSHAKE_LEN];
            let mut total = 0;
            let read = async {
                while total < answered.len() {
                    let n = probe.read(&mut answered[total..]).await?;
                    if n == 0 {
                        break; // EOF
                    }
                    total += n;
                }
                Ok::<(), std::io::Error>(())
            };
            ok(
                ok(
                    tokio::time::timeout(Duration::from_secs(2), read).await,
                    "probe read: timeout",
                ),
                "probe read",
            );
            total
        }

        /// Socket-level regression for the require-crypto enumeration
        /// oracle: a raw plaintext probe that names a requiring face gets
        /// ZERO bytes — byte-identical to a wrong-infohash probe, so the
        /// close confirms nothing about which infohashes this client
        /// holds. The same caller against an optional face is served the
        /// 68-byte reply.
        #[tokio::test]
        async fn require_face_answers_nothing_to_a_plaintext_probe() {
            let token = CancellationToken::new();
            let network = ok(
                Network::bind(
                    0,
                    MY_ID,
                    vec![(IH, Reserved::aria2_default())],
                    None,
                    &token,
                    require(),
                )
                .await,
                "bind require listener",
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], network.dialer.port));
            assert_eq!(
                0,
                probe_reply_bytes(address, IH, PEER_ID).await,
                "a right infohash guess must not be confirmed with a reply"
            );
            assert_eq!(
                0,
                probe_reply_bytes(address, [0x99; 20], PEER_ID).await,
                "a wrong infohash must get the same zero bytes"
            );
            drop(network);
            token.cancel();

            let token = CancellationToken::new();
            let network = ok(
                Network::bind(
                    0,
                    MY_ID,
                    vec![(IH, Reserved::aria2_default())],
                    None,
                    &token,
                    CryptoPolicy::optional(),
                )
                .await,
                "bind optional listener",
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], network.dialer.port));
            assert_eq!(
                68,
                probe_reply_bytes(address, IH, PEER_ID).await,
                "an optional face serves the plaintext caller"
            );
            drop(network);
            token.cancel();
        }

        /// The default path's self-connect drop answers nothing: a caller
        /// presenting the listener's own peer id gets zero bytes
        /// (byte-identical to the pre-seam accept, where the self-connect
        /// check ran before the reply) and never reaches the phase.
        #[tokio::test]
        async fn self_connect_receives_no_reply_under_the_default_policy() {
            let token = CancellationToken::new();
            let mut network = ok(
                Network::bind(
                    0,
                    MY_ID,
                    vec![(IH, Reserved::aria2_default())],
                    None,
                    &token,
                    CryptoPolicy::optional(),
                )
                .await,
                "bind listener",
            );
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], network.dialer.port));
            assert_eq!(
                0,
                probe_reply_bytes(address, IH, MY_ID).await,
                "a caller presenting our own peer id must get zero bytes"
            );
            let served = tokio::time::timeout(Duration::from_millis(500), network.incoming.recv())
                .await
                .is_ok();
            assert!(!served, "a self-connect must never reach the phase");
            drop(network);
            token.cancel();
        }

        async fn dial_legacy(
            address: std::net::SocketAddr,
        ) -> std::io::Result<(tokio::net::TcpStream, Handshake)> {
            let stream = tokio::net::TcpStream::connect(address).await?;
            let (stream, theirs) = taiji_bt::peer::handshake_exchange(
                stream,
                &IH,
                &PEER_ID,
                Reserved::aria2_default(),
                TIMEOUT,
            )
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ok((stream, theirs))
        }

        /// Each candidate face replies with its own peer id (the shared
        /// listener's Candidates table maps infohash -> (reserved,
        /// own_id, policy)).
        #[tokio::test]
        async fn accept_replies_with_the_matched_faces_own_peer_id() {
            let ih1 = [1u8; 20];
            let ih2 = [2u8; 20];
            let own1 = *b"-TJ0001-FACEONEFACE1";
            let own2 = *b"-TJ0001-FACETWOFACE2";
            let candidates: Candidates = Arc::new(std::sync::Mutex::new(vec![
                (
                    ih1,
                    Reserved::aria2_default(),
                    own1,
                    CryptoPolicy::optional(),
                ),
                (ih2, Reserved::empty(), own2, CryptoPolicy::optional()),
            ]));
            let (a, b) = tokio::io::duplex(1024);
            let dial = tokio::spawn(async move {
                taiji_bt::peer::handshake_exchange(
                    b,
                    &ih2,
                    &PEER_ID,
                    Reserved::aria2_default(),
                    TIMEOUT,
                )
                .await
            });
            let (tx, mut rx) = mpsc::channel(1);
            accept_one(
                Box::new(a),
                std::net::SocketAddr::from(([127, 0, 0, 1], 6881)),
                Transport::Tcp,
                tx,
                Arc::new(Semaphore::new(1)),
                candidates,
                CryptoPolicy::optional(),
                CancellationToken::new(),
            );
            let incoming = ok(
                tokio::time::timeout(Duration::from_secs(2), rx.recv()).await,
                "the matched face must surface the inbound",
            );
            let incoming = some(incoming, "incoming");
            assert_eq!(1, incoming.face, "matched = the second candidate");
            assert_eq!(ih2, incoming.handshake.info_hash);
            let (_stream, reply) = ok(dial.await.unwrap_or_else(|e| panic!("{e}")), "dial");
            assert_eq!(
                own2, reply.peer_id,
                "the reply id is the matched face's own id"
            );
        }

        /// µTP path: a require-crypto dial negotiates MSE over a
        /// loopback uTP connection (`Dialer::connect`, the same shape as
        /// TCP); the encrypted inbound carries the BT handshake.
        #[tokio::test]
        async fn utp_dial_negotiates_mse_over_loopback() {
            let token = CancellationToken::new();
            // Server face: demux + uTP listener on loopback.
            let (channels, demux) = ok(
                udp_demux::spawn(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    DemuxConfig {
                        port: 0,
                        ..Default::default()
                    },
                    token.clone(),
                )
                .await,
                "server demux",
            );
            drop(channels.dht);
            drop(channels.tracker);
            let (mut listener, _) = taiji_io::utp::listener::spawn_utp(
                channels.utp,
                demux.clone(),
                UtpConfig::default(),
                token.clone(),
            );
            let server_address = demux.bound_addr();
            let accept = tokio::spawn(async move {
                let (_address, stream) = listener
                    .accept_from()
                    .await
                    .unwrap_or_else(|| panic!("uTP accept"));
                ok(
                    taiji_bt::mse::accept_any_per_peer(
                        stream,
                        &[(
                            IH,
                            Reserved::aria2_default(),
                            PEER_ID,
                            CryptoPolicy::optional(),
                        )],
                        CryptoPolicy::optional(),
                        Duration::from_secs(10),
                    )
                    .await,
                    "uTP mse accept",
                );
            });
            // Client dialer with its own uTP face.
            let (channels, demux) = ok(
                udp_demux::spawn(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    DemuxConfig {
                        port: 0,
                        ..Default::default()
                    },
                    token.clone(),
                )
                .await,
                "client demux",
            );
            drop(channels.dht);
            drop(channels.tracker);
            let (listener, _) = taiji_io::utp::listener::spawn_utp(
                channels.utp,
                demux.clone(),
                UtpConfig::default(),
                token.clone(),
            );
            let dialer = Dialer {
                port: 0,
                nat: None,
                v4: listener.connect_half(),
                v6: None,
                scheduler: crate::magnet::scheduler::DialScheduler::new(),
                urgent: Arc::new(Semaphore::new(8)),
                self_v4: None,
                self_v6: None,
                announces: Arc::new(taiji_bt::tracker::budget::AnnounceBudget::default()),
            };
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                dialer.connect(
                    1,
                    false,
                    server_address,
                    &IH,
                    &MY_ID,
                    Reserved::aria2_default(),
                    PeerConnectionType::Utp,
                    require(),
                    false,
                    false,
                    &token,
                    || {},
                ),
            )
            .await;
            let (_, handshake, transport) = some(ok(result, "uTP mse dial"), "dial result");
            assert_eq!(Transport::Utp, transport);
            assert_eq!(PEER_ID, handshake.peer_id);
            let _ = accept.await;
            token.cancel();
        }
    }
}
