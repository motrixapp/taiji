//! Webseeding engine-surface acceptance: a local HTTP Range server + a
//! torrent with a url-list -> the engine completes with **no BT peers**,
//! purely webseed-supplied.
//!
//! Chain: assembly `attach_webseeds` (a duplex pseudo-peer + HTTP Range
//! fetches) -> HaveAll/Unchoke opening -> dispatch issues Requests -> the
//! responder prefetches whole pieces (piece-boundary Ranges) -> piece
//! replies -> the store pipeline verifies to disk -> EngineEnd::Completed.
//! Upstream anchor: aria2 webseed = HTTP sources fetching piece-boundary
//! Ranges competing in the same pool as BT (this test = that pool reduced
//! to HTTP sources only). The server is a hand-written tokio TcpListener
//! minimal HTTP/1.1 Range server (206 + Content-Range; the mock-server
//! shape in the in-repo taiji-http tests is not reusable across crates,
//! so an equivalent is written here).
//!
//! Two url-list shapes are covered. The full-file form (the entry is the
//! file's own URL) and the BEP 19 directory form (the entry ends in `/`:
//! the client adds the torrent's `name` to make the full URL).
//!
//! A long url-list is covered as well: every entry is probed first
//! (`webseed.rs` `scout_webseeds`) and only the ones that answer are
//! attached, the nearest first — up to a ceiling at once, past it as a
//! webseed leaves. An entry that fails its probe, or does not answer it,
//! is never attached.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha1::{Digest as _, Sha1};
use taiji_bt::peer_wire::Reserved;
use taiji_bt::piece_id::Addressing;
use taiji_core::engine::{DownloadEngine, EngineConfig, EngineEnd, FaceConfig, FaceKind};
use taiji_store::hashpool::ExpectedPieceHash;
use taiji_store::layout::{Layout, PlanEntry};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const PIECE_LEN: u32 = 512 * 1024;
const TOTAL: u64 = 8 * 1024 * 1024;

/// The scout's probe: one range this long at the start of the file (the
/// engine's own limit for a file at least this big).
const PROBE_LEN: u64 = 64 * 1024;

/// Deterministic pseudo-random payload (xorshift64* — no external
/// dependencies, reproducible), [`TOTAL`] bytes.
fn test_content() -> Vec<u8> {
    test_content_of(TOTAL as usize)
}

/// [`test_content`] of any length.
fn test_content_of(len: usize) -> Vec<u8> {
    let mut state = 0x9E3779B97F4A7C15u64;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The per-piece SHA-1 roots of `content` at [`PIECE_LEN`].
fn piece_roots(content: &[u8]) -> Vec<ExpectedPieceHash> {
    piece_roots_at(content, PIECE_LEN)
}

/// The per-piece SHA-1 roots of `content` at a piece length of `piece_len`.
fn piece_roots_at(content: &[u8], piece_len: u32) -> Vec<ExpectedPieceHash> {
    content
        .chunks(piece_len as usize)
        .map(|c| ExpectedPieceHash::V1(Sha1::digest(c).into()))
        .collect()
}

fn scratch(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!(
        "taiji-webseed-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("{e}"));
    tmp
}

/// v1-only single-face config (engine_loop shape; linear goffs + a short
/// final piece).
fn v1_face_config(
    info_hash: [u8; 20],
    expected: Vec<ExpectedPieceHash>,
    content_len: u64,
    piece_len: u32,
) -> FaceConfig {
    FaceConfig {
        kind: FaceKind::V1,
        info_hash,
        reserved: Reserved::aria2_default(),
        addressing: Addressing::Flat,
        piece_goffs: (0..expected.len() as u64)
            .map(|k| k * u64::from(piece_len))
            .collect(),
        piece_bytes: (0..expected.len() as u64)
            .map(|k| (content_len - k * u64::from(piece_len)).min(u64::from(piece_len)))
            .collect(),
        expected,
        plan_file_lengths: vec![content_len],
        progress_file_lens: vec![content_len],
        cross: Vec::new(),
        hash_files: None,
    }
}

/// A log the test server appends to: one entry per request.
type Log<T> = Arc<Mutex<Vec<T>>>;
/// A logged request: its target and the range it asked for (`None` = no
/// Range header).
type Asked = (String, Option<(u64, u64)>);

/// What one mirror holds of the file.
#[derive(Clone)]
enum Holds {
    /// The whole file.
    All,
    /// Nothing (every request is a missing target).
    Nothing,
    /// Everything but one range ([`OneShort`]).
    AllButOne(Arc<OneShort>),
}

/// A mirror with everything of the file but one range: it answers until
/// `after` answers are out, then lacks the range asked for next for good
/// (a 404, as a mirror without that part answers) and goes on answering
/// every range that does not touch it.
struct OneShort {
    after: usize,
    answered: AtomicUsize,
    /// The range refused (`Some` once it was asked for).
    refused: Mutex<Option<(u64, u64)>>,
}

impl OneShort {
    fn new(after: usize) -> Arc<Self> {
        Arc::new(Self {
            after,
            answered: AtomicUsize::new(0),
            refused: Mutex::new(None),
        })
    }

    /// Whether the request for `range` touches what the mirror lacks:
    /// the first range asked for once `after` answers are out marks it,
    /// and every range overlapping it is refused, whatever the request's
    /// own boundaries (a single piece of it in the endgame as well).
    fn denies(&self, range: Option<(u64, u64)>) -> bool {
        let mut refused = self.refused.lock().unwrap_or_else(|e| panic!("{e}"));
        if refused.is_none()
            && self.answered.load(Ordering::SeqCst) >= self.after
            && let Some(range) = range
        {
            *refused = Some(range);
        }
        refused.is_some_and(|(from, to)| range.is_some_and(|(s, e)| s <= to && e >= from))
    }
}

/// The mirror behind a request target: what it holds, the pause before
/// each of its answers (a probe-sized range may answer at another pace),
/// and a flag it sets once it has answered (`trips`).
#[derive(Clone)]
struct Mirror {
    holds: Holds,
    pause: Duration,
    /// The pause before a probe-sized answer; `None` = `pause`.
    probe_pause: Option<Duration>,
    /// Set every time this mirror answers.
    trips: Option<Arc<AtomicBool>>,
}

impl Mirror {
    fn new(holds: Holds, pause: Duration) -> Self {
        Self {
            holds,
            pause,
            probe_pause: None,
            trips: None,
        }
    }
}

/// Local HTTP/1.1 Range server (206 + Content-Range; a keep-alive loop
/// per connection — matching the HttpClient connection-pool reuse
/// shape). `route` maps a request target to the mirror behind it (the
/// target is percent-decoded first, the way a server resolves its path).
/// A request for what that mirror does not hold — a folder, a missing
/// file, a range past its part — is a 404, as a mirror would answer; a
/// target with no mirror behind it is a 404 at once. Every other answer
/// comes after the mirror's pause. Request line + headers parsed up to
/// the blank line; a GET without a Range header = 200 full body (this
/// engine surface always sends Range; kept only for defensive
/// completeness).
///
/// Returns the origin (`http://127.0.0.1:<port>`), the log of request
/// targets, one entry per request received, and the same log with the
/// range each request asked for (`None` = no Range header).
async fn spawn_mirrors_with_ranges<F>(
    content: Vec<u8>,
    route: F,
) -> (String, Log<String>, Log<Asked>)
where
    F: Fn(&[u8]) -> Option<Mirror> + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    // One copy of the content, shared by every connection (a mirror asked
    // for whole groups runs four connections at once).
    let content = Arc::new(content);
    let targets = Arc::new(Mutex::new(Vec::new()));
    let logged = Arc::clone(&targets);
    let ranges: Log<Asked> = Arc::new(Mutex::new(Vec::new()));
    let range_log = Arc::clone(&ranges);
    let route = Arc::new(route);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let content = Arc::clone(&content);
            let logged = Arc::clone(&logged);
            let route = Arc::clone(&route);
            let range_log = Arc::clone(&range_log);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    buf.clear();
                    // Read until the request-head terminator.
                    loop {
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let target = text
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("")
                        .to_string();
                    logged
                        .lock()
                        .unwrap_or_else(|e| panic!("{e}"))
                        .push(target.clone());
                    let mirror = route(&percent_decode(&target))
                        .unwrap_or(Mirror::new(Holds::Nothing, Duration::ZERO));
                    // Range: bytes=s-e (both ends inclusive).
                    let range = text.lines().find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        if !name.trim().eq_ignore_ascii_case("range") {
                            return None;
                        }
                        value.trim().strip_prefix("bytes=")
                    });
                    let range = range.and_then(|r| r.split_once('-')).and_then(|(s, e)| {
                        Some((s.trim().parse::<u64>().ok()?, e.trim().parse::<u64>().ok()?))
                    });
                    range_log
                        .lock()
                        .unwrap_or_else(|e| panic!("{e}"))
                        .push((target.clone(), range));
                    let len = content.len() as u64;
                    let denied = match &mirror.holds {
                        Holds::AllButOne(short) => short.denies(range),
                        _ => false,
                    };
                    let inside = |s: u64, e: u64| {
                        s <= e
                            && e < len
                            && !denied
                            && match mirror.holds {
                                Holds::All | Holds::AllButOne(_) => true,
                                Holds::Nothing => false,
                            }
                    };
                    let probe = matches!(range, Some((_, e)) if e < PROBE_LEN);
                    tokio::time::sleep(if probe {
                        mirror.probe_pause.unwrap_or(mirror.pause)
                    } else {
                        mirror.pause
                    })
                    .await;
                    if let Some(trip) = &mirror.trips {
                        trip.store(true, Ordering::SeqCst);
                    }
                    let answer = match range {
                        Some((s, e)) if inside(s, e) => Some((
                            "206 Partial Content",
                            format!("Content-Range: bytes {s}-{e}/{len}\r\n"),
                            &content[s as usize..=e as usize],
                        )),
                        None if matches!(mirror.holds, Holds::All | Holds::AllButOne(_)) => Some((
                            "200 OK",
                            format!("Content-Range: bytes 0-{}/{}\r\n", len - 1, len),
                            &content[..],
                        )),
                        _ => None,
                    };
                    if let Holds::AllButOne(short) = &mirror.holds
                        && answer.is_some()
                    {
                        short.answered.fetch_add(1, Ordering::SeqCst);
                    }
                    let Some((status, head_extra, body)) = answer else {
                        let body = &b"not found\n"[..];
                        let head = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                        return;
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{head_extra}\r\n",
                        body.len()
                    );
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    if sock.write_all(body).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), targets, ranges)
}

/// [`spawn_mirrors_with_ranges`] without the range log.
async fn spawn_mirrors<F>(content: Vec<u8>, route: F) -> (String, Arc<Mutex<Vec<String>>>)
where
    F: Fn(&[u8]) -> Option<Mirror> + Send + Sync + 'static,
{
    let (origin, targets, _) = spawn_mirrors_with_ranges(content, route).await;
    (origin, targets)
}

/// One mirror holding the whole file at `file_path`; every other target
/// is a 404 at once.
async fn spawn_range_server(
    content: Vec<u8>,
    file_path: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_mirrors(content, move |path| {
        (path == file_path.as_bytes()).then(|| Mirror::new(Holds::All, Duration::ZERO))
    })
    .await
}

/// Percent-decode a request target (`%20` -> space, `%2F` -> `/`).
fn percent_decode(target: &str) -> Vec<u8> {
    let bytes = target.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        if bytes[i] == b'%' {
            if let Some(v) = hex {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The request targets and ranges the server has logged so far.
fn logged_ranges(ranges: &Log<Asked>) -> Vec<Asked> {
    ranges.lock().unwrap_or_else(|e| panic!("{e}")).clone()
}

/// The request targets the server has logged so far.
fn logged_targets(targets: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    targets.lock().unwrap_or_else(|e| panic!("{e}")).clone()
}

/// The engine under test: a v1-only single-file torrent (`blob.bin` on
/// disk), an empty announce (no tracker, no DHT, no inbound peers —
/// webseeds are the only possible source), and the given url-list.
fn webseed_engine(
    dest: PathBuf,
    piece_len: u32,
    roots: Vec<ExpectedPieceHash>,
    content_len: u64,
    webseeds: Vec<String>,
    webseed_name: Option<&str>,
) -> (
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<EngineEnd>,
) {
    let entries = vec![PlanEntry {
        path: PathBuf::from("blob.bin"),
        length: content_len,
        padding: false,
    }];
    let layout = Layout::plan_v1_padded(&entries, piece_len).unwrap_or_else(|e| panic!("{e}"));
    let root = tokio_util::sync::CancellationToken::new();
    let cfg = EngineConfig {
        // Determinism seams: real clock / OS entropy defaults (zero behavior difference).
        clock: Default::default(),
        rng: Default::default(),
        initial_selection: None,
        preset_progress: None, // default None, no behavior change
        tracker_options: taiji_bt::tracker::TrackerOptions::default(), // announce client options at defaults (same values as aria2)
        egress: None,
        listen_interfaces: Vec::new(),
        peer_id: *b"-TJ0001-ENGINEENGIN1",
        announce: String::new(),
        listen_port: 0,
        piece_len,
        layout,
        dest,
        seed_after_complete: false,
        seed: taiji_core::seed::SeedPolicy::default(),
        writer_factory: None,
        disk_policy: taiji_store::disk_policy::DiskPolicy::default(),
        faces: vec![v1_face_config([7u8; 20], roots, content_len, piece_len)],
        crypto: taiji_bt::mse::CryptoPolicy::optional(),
        dht: taiji_core::engine::DhtWireConfig::default(),
        private: false,
        peer_exchange: false,
        metadata_serve: None,
        limiter: None,
        hook: None,
        nat: None,
        stats: None,
        webseeds,
        webseed_name: webseed_name.map(str::to_string),
    };
    let engine = DownloadEngine::spawn(cfg, &root);
    (root, engine)
}

/// Runs the engine to its end and checks the on-disk product byte for
/// byte (the store pipeline's SHA-1 verification surface comes for free).
async fn complete_and_verify(
    root: &tokio_util::sync::CancellationToken,
    engine: tokio::task::JoinHandle<EngineEnd>,
    tmp: &std::path::Path,
    content: &[u8],
) {
    let end = tokio::time::timeout(Duration::from_secs(60), engine)
        .await
        .unwrap_or_else(|_| panic!("engine timed out (webseed-only download)"));
    root.cancel();
    let end = end.unwrap_or_else(|e| panic!("join: {e}"));
    assert!(matches!(end, EngineEnd::Completed), "got {end:?}");
    // On-disk content check (byte-for-byte = double insurance after all
    // piece-level SHA-1s pass).
    let got = std::fs::read(tmp.join("blob.bin")).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(got, content, "the download must match the HTTP source");
}

/// Criterion: purely webseed supply (empty announce = no tracker, no
/// DHT, no inbound peers) -> all 8MiB / 16 pieces delivered via HTTP
/// Range fetches -> the engine completes + on-disk content matches byte
/// for byte. The url-list entry is the file's own URL.
#[tokio::test]
async fn engine_downloads_from_webseed_only() {
    let content = test_content();
    let tmp = scratch("full-file");
    // Start the HTTP source first (the url is then known).
    let (origin, _) = spawn_range_server(content.clone(), "/payload.bin").await;
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/payload.bin")],
        None,
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

/// BEP 19 directory form: the url-list entry is a folder ("If the
/// url-list URL ends in a slash, "/" the client must add the "name" from
/// the torrent to make the full URL"). The engine asks for the file
/// inside the folder — the folder itself is never requested.
#[tokio::test]
async fn engine_downloads_from_directory_form_webseed() {
    let content = test_content();
    let tmp = scratch("dir-form");
    let (origin, targets) = spawn_range_server(content.clone(), "/pub/blob.bin").await;
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/pub/")],
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let targets = logged_targets(&targets);
    assert!(!targets.is_empty(), "the HTTP source saw no request");
    assert!(
        targets.iter().all(|t| t == "/pub/blob.bin"),
        "every request must be for the file inside the folder, got {targets:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The name added is the torrent's, as one percent-encoded path segment
/// — not the name the file lands under on disk.
#[tokio::test]
async fn directory_form_webseed_uses_the_torrent_name_percent_encoded() {
    let content = test_content();
    let tmp = scratch("dir-form-encoded");
    let (origin, targets) = spawn_range_server(content.clone(), "/pub/my blob (1).iso").await;
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/pub/")],
        Some("my blob (1).iso"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let targets = logged_targets(&targets);
    assert!(
        targets
            .iter()
            .all(|t| percent_decode(t) == b"/pub/my blob (1).iso"),
        "every request must resolve to the file inside the folder, got {targets:?}"
    );
    assert!(
        targets.iter().all(|t| !t.contains(' ')),
        "the name's spaces cannot travel raw in a request line, got {targets:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A folder entry with no name to add (no torrent name given) is
/// requested as given: the mirror answers 404 for the folder, and with
/// no other source nothing can complete.
#[tokio::test]
async fn directory_form_webseed_without_a_name_fetches_the_folder() {
    let content = test_content();
    let tmp = scratch("dir-form-nameless");
    let (origin, targets) = spawn_range_server(content.clone(), "/pub/blob.bin").await;
    let (root, mut engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/pub/")],
        None,
    );
    // The fetch of a piece is five tries; wait for a full piece's worth.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let seen = logged_targets(&targets).len();
        if seen >= 5 || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut engine)
            .await
            .is_err(),
        "a 404 folder cannot complete a download"
    );
    root.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), engine).await;
    let targets = logged_targets(&targets);
    assert!(!targets.is_empty(), "the HTTP source saw no request");
    assert!(
        targets.iter().all(|t| t == "/pub/"),
        "the entry is requested as given, got {targets:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A long url-list: every entry is probed, and the one that answers is
/// attached. The first eight entries are folders the mirror does not
/// have; the ninth has the file.
#[tokio::test]
async fn scout_attaches_the_one_entry_of_a_long_list_that_answers() {
    let content = test_content();
    let tmp = scratch("scout");
    let (origin, targets) = spawn_range_server(content.clone(), "/pub/blob.bin").await;
    let mut url_list: Vec<String> = (0..8).map(|k| format!("{origin}/missing-{k}/")).collect();
    url_list.push(format!("{origin}/pub/"));
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        url_list,
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let targets = logged_targets(&targets);
    assert!(
        targets.iter().any(|t| t == "/pub/blob.bin"),
        "the ninth entry must be attached, got {targets:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A mirror that cannot serve one group of what it is asked for — it
/// lacks that range and answers 404 for it, whatever the boundaries of
/// the request — does not keep the download from its end: it reports the
/// group, what it owes of the group goes back to the pool, and the group
/// is fetched from the other mirror; the download completes and verifies.
#[tokio::test]
async fn a_group_a_mirror_cannot_serve_is_fetched_elsewhere_at_once() {
    let content = test_content_of(64 * PIECE_LEN as usize);
    let tmp = scratch("group-refused");
    let short = OneShort::new(3);
    let (origin, _, ranges) = spawn_mirrors_with_ranges(content.clone(), {
        let short = Arc::clone(&short);
        move |path| {
            if path == b"/short/blob.bin" {
                Some(Mirror::new(
                    Holds::AllButOne(Arc::clone(&short)),
                    Duration::ZERO,
                ))
            } else if path == b"/full/blob.bin" {
                Some(Mirror::new(Holds::All, Duration::ZERO))
            } else {
                None
            }
        }
    })
    .await;
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/short/"), format!("{origin}/full/")],
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let _ = std::fs::remove_dir_all(&tmp);
    let (from, to) = short
        .refused
        .lock()
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("the short mirror was never asked for a fourth range"));
    let asked = logged_ranges(&ranges);
    assert!(
        asked.iter().any(|(target, range)| {
            target == "/full/blob.bin" && range.is_some_and(|(s, e)| s <= to && e >= from)
        }),
        "the other mirror fetched the refused range {from}..={to}: {asked:?}"
    );
}

/// A probed entry past the ceiling (the cap plus the scout's extra) waits
/// as a spare and takes the slot of the first webseed that leaves.
/// Seventeen mirrors answer; the full one answers slowest (400ms on every
/// answer), so sixteen others have filled the ceiling when it is handed
/// over. The first of those sixteen serves everything until the full
/// one's probe is answered and fails everything after — a webseed is
/// closed for three failed requests — and the full one then fetches pieces
/// right away: nothing but a freed slot lets it, and a mirror that fails
/// reports what it gave up on instead of leaving those pieces look in
/// flight (the first mirror would then wait for its next round of
/// answers between two failures).
#[tokio::test]
async fn scout_entry_past_the_ceiling_takes_a_freed_slot() {
    // Small pieces, many of them. A mirror asked for whole groups holds
    // four groups of sixteen pieces in flight, so the fifteen slow mirrors
    // (3000ms per answer) still hold their first 960 pieces when the slot
    // changes hands and most of the torrent is left to ask for.
    const PIECE: u32 = 64 * 1024;
    let content = test_content_of(2048 * PIECE as usize);
    let tmp = scratch("scout-spare");
    let turned = Arc::new(AtomicBool::new(false));
    let trip = Arc::clone(&turned);
    let full = b"/all/blob.bin".as_slice();
    let (origin, targets) = spawn_mirrors(content.clone(), move |path| {
        let mirror = if path == full {
            // The full mirror: 400ms on every answer, so it is always
            // handed over last; answering its probe turns the first
            // mirror bad.
            Mirror {
                trips: Some(Arc::clone(&trip)),
                ..Mirror::new(Holds::All, Duration::from_millis(400))
            }
        } else if path == b"/x/blob.bin".as_slice() {
            let mut mirror = Mirror {
                probe_pause: Some(Duration::ZERO),
                ..Mirror::new(Holds::All, Duration::from_millis(300))
            };
            if turned.load(Ordering::SeqCst) {
                mirror.holds = Holds::Nothing;
                mirror.pause = Duration::ZERO;
            }
            mirror
        } else {
            // The others: a probe answered at once (the entry is near), a
            // piece 3000ms later, so that the first mirror's three failed
            // requests come and go while most pieces are still unasked.
            Mirror {
                probe_pause: Some(Duration::ZERO),
                ..Mirror::new(Holds::All, Duration::from_millis(3000))
            }
        };
        Some(mirror)
    })
    .await;
    let mut url_list: Vec<String> = vec![format!("{origin}/x/")];
    url_list.extend((0..15).map(|k| format!("{origin}/m{k}/")));
    url_list.push(format!("{origin}/all/"));
    let (root, mut engine) = webseed_engine(
        tmp.clone(),
        PIECE,
        piece_roots_at(&content, PIECE),
        content.len() as u64,
        url_list,
        Some("blob.bin"),
    );
    // The engine asks for the probe (64 KiB) at once; a whole piece is
    // only ever asked by an attached webseed.
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_secs(20);
    let mut piece_fetches = 0;
    while tokio::time::Instant::now() < deadline {
        piece_fetches = logged_targets(&targets)
            .iter()
            .filter(|t| t.as_str() == "/all/blob.bin")
            .count();
        if piece_fetches > 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let waited = started.elapsed();
    root.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), &mut engine).await;
    let mut tally: Vec<(String, usize)> = Vec::new();
    for t in logged_targets(&targets) {
        match tally.iter_mut().find(|(p, _)| *p == t) {
            Some((_, n)) => *n += 1,
            None => tally.push((t, 1)),
        }
    }
    assert!(
        piece_fetches > 1 && waited < Duration::from_secs(3),
        "the waiting entry must fetch pieces at once once a webseed left: {} request(s) for it in {waited:?}; targets {:?}",
        piece_fetches,
        tally
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Probing first: an entry that fails its probe is never attached. Two
/// folders the mirror does not have sit ahead of the one that has the
/// file; both are asked for their probe only — never for a piece — and
/// the download is carried by the third alone.
#[tokio::test]
async fn an_entry_that_fails_its_probe_is_never_attached() {
    let content = test_content();
    let tmp = scratch("probe-first-dead");
    let (origin, targets, ranges) = spawn_mirrors_with_ranges(content.clone(), |path| {
        (path == b"/pub/blob.bin".as_slice()).then(|| Mirror::new(Holds::All, Duration::ZERO))
    })
    .await;
    let url_list = vec![
        format!("{origin}/missing-0/"),
        format!("{origin}/missing-1/"),
        format!("{origin}/pub/"),
    ];
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        url_list,
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let targets = logged_targets(&targets);
    assert!(
        targets.iter().any(|t| t == "/pub/blob.bin"),
        "the mirror that answers must be attached, got {targets:?}"
    );
    let asked = logged_ranges(&ranges);
    for (target, range) in &asked {
        if target.starts_with("/missing-") {
            let end = range.map(|(_, e)| e).unwrap_or(u64::MAX);
            assert!(
                end < PROBE_LEN,
                "{target} was asked for {range:?}: an entry that failed its probe is not attached"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A mirror that does not answer at all: it is asked once — for its
/// probe, which is given up on — and never attached, while the download
/// is carried by the mirror that answers.
#[tokio::test]
async fn a_mirror_that_does_not_answer_is_asked_once_and_never_attached() {
    let content = test_content();
    let tmp = scratch("probe-first-silent");
    let (origin, _, ranges) = spawn_mirrors_with_ranges(content.clone(), |path| {
        if path == b"/pub/blob.bin".as_slice() {
            Some(Mirror::new(Holds::All, Duration::ZERO))
        } else if path == b"/hang/blob.bin".as_slice() {
            // Far longer than the probe timeout.
            Some(Mirror::new(Holds::All, Duration::from_secs(60)))
        } else {
            None
        }
    })
    .await;
    let url_list = vec![format!("{origin}/hang/"), format!("{origin}/pub/")];
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        url_list,
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let asked = logged_ranges(&ranges);
    let asked_of_hang: Vec<_> = asked
        .iter()
        .filter(|(target, _)| target == "/hang/blob.bin")
        .collect();
    assert_eq!(
        asked_of_hang.len(),
        1,
        "a silent mirror is asked for its probe only, got {asked:?}"
    );
    assert_eq!(
        asked_of_hang[0].1,
        Some((0, PROBE_LEN - 1)),
        "the one request is the probe"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The one entry of a list that answers sits behind twenty-three that
/// never do. Its probe must not wait for them: with the probes run a few
/// at a time the answering mirror would be reached only after the silent
/// ones ran into the probe timeout (2.5s), and the download would sit
/// that out first.
#[tokio::test]
async fn the_answering_entry_behind_silent_ones_is_attached_without_waiting_for_them() {
    let content = test_content_of(2 * 1024 * 1024);
    let tmp = scratch("probe-gate");
    let (origin, _, _) = spawn_mirrors_with_ranges(content.clone(), |path| {
        if path.starts_with(b"/hang-".as_slice()) {
            // Far longer than the probe timeout.
            Some(Mirror::new(Holds::All, Duration::from_secs(60)))
        } else if path == b"/pub/blob.bin".as_slice() {
            Some(Mirror::new(Holds::All, Duration::ZERO))
        } else {
            None
        }
    })
    .await;
    let mut url_list: Vec<String> = (0..23).map(|k| format!("{origin}/hang-{k}/")).collect();
    url_list.push(format!("{origin}/pub/"));
    let started = std::time::Instant::now();
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        url_list,
        Some("blob.bin"),
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    assert!(
        started.elapsed() < Duration::from_millis(2000),
        "the answering entry waited behind the silent ones: {:?}",
        started.elapsed()
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A url-list mirror is asked for whole groups of adjacent pieces and
/// answers each group with one range request (`BH_WEBSEED_RUN_BYTES`, 1
/// MiB by default = two 512 KiB pieces here): on 64 pieces from one local
/// mirror nearly every request carries two pieces — the mirror is asked
/// two at a time, and the next pair starts where the previous chain ends.
/// Every request starts at a piece boundary, covers whole pieces and at
/// most 1 MiB, each piece is fetched exactly once, and the download
/// completes and verifies. (Piece by piece the mirror would see 64
/// single-piece requests.)
#[tokio::test]
async fn a_mirror_is_asked_for_whole_groups_of_pieces() {
    let content = test_content_of(64 * PIECE_LEN as usize);
    let tmp = scratch("piece-groups");
    let (origin, _, ranges) = spawn_mirrors_with_ranges(content.clone(), |path| {
        (path == b"/payload.bin".as_slice()).then(|| Mirror::new(Holds::All, Duration::ZERO))
    })
    .await;
    let (root, engine) = webseed_engine(
        tmp.clone(),
        PIECE_LEN,
        piece_roots(&content),
        content.len() as u64,
        vec![format!("{origin}/payload.bin")],
        None,
    );
    complete_and_verify(&root, engine, &tmp, &content).await;
    let _ = std::fs::remove_dir_all(&tmp);
    let piece = u64::from(PIECE_LEN);
    // The scout's probe of the entry is not a piece request.
    let asked: Vec<(u64, u64)> = logged_ranges(&ranges)
        .into_iter()
        .filter_map(|(_, range)| range)
        .filter(|&(_, e)| e != PROBE_LEN - 1)
        .collect();
    for &(s, e) in &asked {
        let len = e - s + 1;
        assert_eq!(
            s % piece,
            0,
            "a request starts at a piece boundary: {s}..={e}"
        );
        assert_eq!(len % piece, 0, "a request covers whole pieces: {s}..={e}");
        assert!(
            len <= 1024 * 1024,
            "a request covers at most 1 MiB: {s}..={e}"
        );
    }
    let pieces = content.len() as u64 / piece;
    let requested: u64 = asked.iter().map(|&(s, e)| (e - s + 1) / piece).sum();
    assert_eq!(
        requested, pieces,
        "every piece once, no piece fetched twice"
    );
    // The last pieces are asked for in the endgame mode, piece by piece
    // and from several holders; the rest comes in two-piece requests.
    let paired: u64 = asked
        .iter()
        .filter(|&&(s, e)| e - s + 1 == 2 * piece)
        .map(|_| 2)
        .sum();
    assert!(
        paired * 8 >= pieces * 5,
        "at least five eighths of the pieces come in two-piece requests, asked: {asked:?}"
    );
    assert!(
        asked.len() <= 44,
        "far fewer requests than pieces ({pieces}), asked: {asked:?}"
    );
}
