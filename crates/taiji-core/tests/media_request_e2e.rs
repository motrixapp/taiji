//! The media task's request face, end to end at the session level
//! (addMedia → the phase chain) against a mock HLS source that inspects
//! every request, asserting:
//!
//! * the request keys (`header`, `user-agent`, `referer`,
//!   `http-user`/`http-passwd`) reach **every request of the task** —
//!   the manifest, both playlists, both init sections, every segment;
//! * the same source refuses a task sent without them (the gate is
//!   real, so the first assertion is not vacuous);
//! * `all-proxy` carries every request through a local forward proxy,
//!   identity included, and a dead proxy fails the task without a
//!   single direct connection to the source;
//! * a direct link keeps the face as an HTTP task: the classification
//!   fetch and the download both present the identity;
//! * the face stays in memory, as the HTTP face's identity items do:
//!   the store never holds a credential, a task resumed after a
//!   restart presents no identity until `changeOption` re-arms it — on
//!   a restarted task and on a running one — and `getOption` echoes
//!   the lines the task sends;
//! * a manual `Cookie:` header line yields to the task's structured
//!   cookies on the wire — a set given at the add and a set the host
//!   puts on afterwards alike;
//! * `taiji.probeMedia` takes the same keys: the probe of a gated
//!   source succeeds with them and fails without them;
//! * two neighboring keys reach the track fetcher through the same
//!   delayed source: `media-segment-concurrency` bounds the segment
//!   requests in flight, and `max-tries` is the per-request budget.
//!
//! Native-only synthesis path (fMP4 fixture); the SSRF lab runs
//! allow-private (the loopback mock).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use taiji_core::session::{
    CommandReply, GlobalOptions, SessionActor, SessionCommand, SessionHandle, SessionOptions,
    StatusKind, TaskCookieSpec, TorrentStatusView,
};
use taiji_media::testkit::{
    FixtureSample, audio_init_spec, avcc_sample, build_init, build_segment, sample_bytes,
    video_init_spec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AUDIO_SEGMENTS: usize = 4;
const VIDEO_SEGMENTS: usize = 8;

/// The identity the gated source insists on, and the option keys that
/// produce it.
const REFERER: &str = "https://example.test/page";
const USER_AGENT: &str = "ua/1";
const TOKEN: &str = "t0k";
/// The Basic credentials `u`/`p` in wire form.
const BASIC: &str = "Basic dTpw";

// ---------------------------------------------------------------------------
// mock source
// ---------------------------------------------------------------------------

/// One request as the source saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    /// The request's role in the task.
    kind: &'static str,
    /// The request carried the full identity.
    identity: bool,
    /// The request arrived through the test proxy.
    via_proxy: bool,
    /// The source answered it 403.
    refused: bool,
    /// The `Cookie` header values the request carried, in order.
    cookies: Vec<String>,
}

/// The request kinds an HLS task issues.
const KINDS: &[&str] = &[
    "master",
    "video playlist",
    "audio playlist",
    "video init",
    "audio init",
    "video segment",
    "audio segment",
];

/// What the source insists on before it serves a request.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Gate {
    identity: bool,
    via_proxy: bool,
}

const OPEN: Gate = Gate {
    identity: false,
    via_proxy: false,
};
const IDENTITY: Gate = Gate {
    identity: true,
    via_proxy: false,
};
const IDENTITY_THROUGH_PROXY: Gate = Gate {
    identity: true,
    via_proxy: true,
};

/// One served file: path, request kind, content type, body.
type File = (String, &'static str, &'static str, Vec<u8>);

#[derive(Clone)]
struct Origin {
    files: Arc<Vec<File>>,
    gate: Arc<Mutex<Gate>>,
    log: Arc<Mutex<Vec<Seen>>>,
    /// Every video segment is served no faster than this (the pause
    /// seam).
    delay: Duration,
    /// How many video segments have been served.
    served: tokio::sync::watch::Sender<usize>,
    /// Requests received per path.
    attempts: Arc<Mutex<BTreeMap<String, usize>>>,
    /// Video segment requests in flight right now, and the most there
    /// have been at once.
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
    /// How many leading requests for `/vseg0.m4s` answer 503 (shared
    /// with the served state, so a test sets it after the spawn).
    flaky_first_segment: Arc<AtomicUsize>,
}

/// Counts one video segment request as in flight until dropped.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn header_of(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn carries_identity(headers: &HeaderMap) -> bool {
    header_of(headers, "referer").as_deref() == Some(REFERER)
        && header_of(headers, "user-agent").as_deref() == Some(USER_AGENT)
        && header_of(headers, "x-token").as_deref() == Some(TOKEN)
        && header_of(headers, "authorization").as_deref() == Some(BASIC)
}

fn text(value: &str) -> String {
    value.to_string()
}

/// A response with its length declared (the HTTP task's range face
/// needs the real length).
fn body_response(
    status: StatusCode,
    body: &[u8],
    kind: &'static str,
    range: Option<String>,
) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, kind)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::ACCEPT_RANGES, "bytes");
    if let Some(range) = range {
        builder = builder.header(header::CONTENT_RANGE, range);
    }
    builder
        .body(axum::body::Body::from(body.to_vec()))
        .unwrap_or_else(|e| panic!("response build: {e}"))
}

/// The direct file, answered the way an origin with range support
/// does: 206 + Content-Range under a `bytes=a-b` request, the whole
/// body otherwise.
fn direct_response(headers: &HeaderMap, body: &[u8]) -> Response {
    let Some(bounds) = header_of(headers, "range").and_then(|v| v.strip_prefix("bytes=").map(text))
    else {
        return body_response(StatusCode::OK, body, "video/mp4", None);
    };
    let parsed = bounds.split_once('-').and_then(|(start, end)| {
        let start = start.trim().parse::<usize>().ok()?;
        let end = match end.trim() {
            "" => Some(body.len().saturating_sub(1)),
            digits => digits.parse::<usize>().ok(),
        }?;
        Some((start, end))
    });
    match parsed {
        Some((start, end)) if start <= end && end < body.len() => body_response(
            StatusCode::PARTIAL_CONTENT,
            &body[start..=end],
            "video/mp4",
            Some(format!("bytes {start}-{end}/{}", body.len())),
        ),
        _ => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
    }
}

async fn serve(State(st): State<Origin>, headers: HeaderMap, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let Some((_, kind, content_type, body)) = st.files.iter().find(|(p, ..)| p == &path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let identity = carries_identity(&headers);
    let via_proxy = headers.contains_key("x-test-proxy");
    let gate = *st.gate.lock().unwrap_or_else(|p| p.into_inner());
    let refused = (gate.identity && !identity) || (gate.via_proxy && !via_proxy);
    let cookies: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_string))
        .collect();
    st.log.lock().unwrap_or_else(|p| p.into_inner()).push(Seen {
        kind,
        identity,
        via_proxy,
        refused,
        cookies,
    });
    if refused {
        return StatusCode::FORBIDDEN.into_response();
    }
    let attempt = {
        let mut attempts = st.attempts.lock().unwrap_or_else(|p| p.into_inner());
        let count = attempts.entry(path.clone()).or_insert(0);
        *count += 1;
        *count
    };
    if *kind == "video segment" {
        let _counted = InFlight(&st.in_flight);
        st.peak_in_flight.fetch_max(
            st.in_flight.fetch_add(1, Ordering::SeqCst) + 1,
            Ordering::SeqCst,
        );
        if path == "/vseg0.m4s" && attempt <= st.flaky_first_segment.load(Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        if !st.delay.is_zero() {
            tokio::time::sleep(st.delay).await;
        }
        st.served.send_modify(|count| *count += 1);
    }
    if *kind == "direct file" {
        return direct_response(&headers, body);
    }
    body_response(StatusCode::OK, body, content_type, None)
}

impl Origin {
    fn snapshot(&self) -> Vec<Seen> {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn attempts(&self, path: &str) -> usize {
        self.attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

/// The two-rendition fixture's playlists (the media session e2e's
/// recipe).
fn build_playlists(addr: &SocketAddr) -> (String, String, String) {
    let mut video = String::from("#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:1\n");
    video.push_str(&format!("#EXT-X-MAP:URI=\"http://{addr}/vinit.mp4\"\n"));
    for i in 0..VIDEO_SEGMENTS {
        video.push_str(&format!("#EXTINF:0.099,\nhttp://{addr}/vseg{i}.m4s\n"));
    }
    video.push_str("#EXT-X-ENDLIST\n");

    let mut audio = String::from("#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:1\n");
    audio.push_str(&format!("#EXT-X-MAP:URI=\"http://{addr}/ainit.mp4\"\n"));
    for i in 0..AUDIO_SEGMENTS {
        audio.push_str(&format!("#EXTINF:0.0928,\nhttp://{addr}/aseg{i}.m4s\n"));
    }
    audio.push_str("#EXT-X-ENDLIST\n");

    let master = format!(
        "#EXTM3U\n\
         #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",LANGUAGE=\"en\",NAME=\"EN\",DEFAULT=YES,\
         URI=\"http://{addr}/audio.m3u8\"\n\
         #EXT-X-STREAM-INF:BANDWIDTH=1000000,RESOLUTION=320x240,\
         CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"aud\"\n\
         http://{addr}/video.m3u8\n"
    );
    (master, video, audio)
}

fn video_segments() -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut decode_time = 0u64;
    for seq in 0..VIDEO_SEGMENTS as u32 {
        let samples: Vec<FixtureSample> = (0..3)
            .map(|i| FixtureSample {
                duration: 33,
                size: 512,
                sync: i == 0,
                cts: 0,
            })
            .collect();
        let payload: Vec<u8> = samples
            .iter()
            .enumerate()
            .flat_map(|(i, s)| avcc_sample(i == 0, s.size as usize).into_iter())
            .collect();
        segments.push(build_segment(1, seq, decode_time, &samples, &payload));
        decode_time += 99;
    }
    segments
}

fn audio_segments() -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut decode_time = 0u64;
    for seq in 0..AUDIO_SEGMENTS as u32 {
        let samples: Vec<FixtureSample> = (0..4)
            .map(|_| FixtureSample {
                duration: 1024,
                size: 320,
                sync: true,
                cts: 0,
            })
            .collect();
        let payload: Vec<u8> = samples
            .iter()
            .enumerate()
            .flat_map(|(i, s)| sample_bytes(40 + seq as u8 + i as u8, s.size as usize).into_iter())
            .collect();
        segments.push(build_segment(1, seq, decode_time, &samples, &payload));
        decode_time += 4096;
    }
    segments
}

/// The direct file the source serves besides the HLS tree: a media
/// signature followed by deterministic filler, large enough for the
/// HTTP task's range face.
fn direct_file() -> Vec<u8> {
    let mut body = taiji_media::testkit::bxf(b"ftyp", &[0u8; 64]);
    body.extend((0..(256 * 1024)).map(|i| (i % 251) as u8));
    body
}

/// The mock source: the two-rendition fMP4 fixture plus a direct file,
/// every request logged. `delay` slows each video segment (the pause
/// seam).
async fn spawn_origin(gate: Gate, delay: Duration) -> (SocketAddr, Origin) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let (master, video, audio) = build_playlists(&addr);
    const PLAYLIST: &str = "application/vnd.apple.mpegurl";
    const MEDIA: &str = "video/mp4";
    let mut files: Vec<File> = vec![
        (
            "/master.m3u8".into(),
            "master",
            PLAYLIST,
            master.into_bytes(),
        ),
        (
            "/video.m3u8".into(),
            "video playlist",
            PLAYLIST,
            video.into_bytes(),
        ),
        (
            "/audio.m3u8".into(),
            "audio playlist",
            PLAYLIST,
            audio.into_bytes(),
        ),
        (
            "/vinit.mp4".into(),
            "video init",
            MEDIA,
            build_init(&video_init_spec()),
        ),
        (
            "/ainit.mp4".into(),
            "audio init",
            MEDIA,
            build_init(&audio_init_spec()),
        ),
        ("/movie.mp4".into(), "direct file", MEDIA, direct_file()),
    ];
    for (i, seg) in video_segments().into_iter().enumerate() {
        files.push((format!("/vseg{i}.m4s"), "video segment", MEDIA, seg));
    }
    for (i, seg) in audio_segments().into_iter().enumerate() {
        files.push((format!("/aseg{i}.m4s"), "audio segment", MEDIA, seg));
    }
    let origin = Origin {
        files: Arc::new(files),
        gate: Arc::new(Mutex::new(gate)),
        log: Arc::new(Mutex::new(Vec::new())),
        delay,
        served: tokio::sync::watch::channel(0).0,
        attempts: Arc::new(Mutex::new(BTreeMap::new())),
        in_flight: Arc::new(AtomicUsize::new(0)),
        peak_in_flight: Arc::new(AtomicUsize::new(0)),
        flaky_first_segment: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new().fallback(serve).with_state(origin.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            panic!("serve: {e}");
        }
    });
    (addr, origin)
}

// ---------------------------------------------------------------------------
// test proxy
// ---------------------------------------------------------------------------

/// What the test proxy does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyMode {
    /// Forward it to the source, adding the `x-test-proxy` marker.
    Forward,
    /// Answer 502 and close: a dead proxy.
    Refuse,
}

type ProxyLog = Arc<Mutex<Vec<String>>>;

/// The proxy's side of one connection: read the request head, log the
/// target's path, then forward (the head rewritten with the marker and
/// `connection: close`; the body-less GET piped back until the source
/// closes) or refuse.
async fn proxy_connection(
    mut client: tokio::net::TcpStream,
    mode: ProxyMode,
    log: &ProxyLog,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..n]);
        if head.len() > 64 * 1024 {
            return Ok(());
        }
    };
    let text = String::from_utf8_lossy(&head[..head_end]).into_owned();
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    // `GET http://127.0.0.1:<port>/<path> HTTP/1.1`: the absolute-form
    // target names the source.
    let target = request_line.split_whitespace().nth(1).unwrap_or_default();
    let (authority, path) = target
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(authority, path)| (authority.to_string(), format!("/{path}")))
        .unwrap_or_default();
    log.lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(path.clone());
    if mode == ProxyMode::Refuse {
        client
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }
    let mut origin = tokio::net::TcpStream::connect(authority.as_str()).await?;
    let mut forwarded = format!("{request_line}\r\n");
    for line in lines {
        // The head's closing blank line arrives as an empty piece.
        if line.is_empty() {
            continue;
        }
        let name = line
            .split_once(':')
            .map(|(name, _)| name.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "x-test-proxy"
        ) {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("x-test-proxy: 1\r\nconnection: close\r\n\r\n");
    origin.write_all(forwarded.as_bytes()).await?;
    origin.write_all(&head[head_end..]).await?;
    // The source's reply, back to the client until the source closes.
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let n = origin.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        client.write_all(&buffer[..n]).await?;
    }
    client.shutdown().await
}

/// A minimal HTTP forward proxy on loopback (plain-http targets). Every
/// request's path lands in the log.
async fn spawn_proxy(mode: ProxyMode) -> (SocketAddr, ProxyLog) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let log: ProxyLog = Arc::new(Mutex::new(Vec::new()));
    let log_for_connections = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log_for_connections);
            tokio::spawn(async move {
                let _ = proxy_connection(stream, mode, &log).await;
            });
        }
    });
    (addr, log)
}

// ---------------------------------------------------------------------------
// harness (the media cookie e2e's shape)
// ---------------------------------------------------------------------------

fn tempdir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("media-request-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{e}"));
    path
}

/// A session over a durable store in `dir` (the media admission record
/// persists there).
async fn session_at(dir: &Path) -> SessionHandle {
    let (persist, _join) =
        taiji_store::persist::writer::PersistWriter::spawn(dir.join("taiji.sqlite3"))
            .await
            .unwrap_or_else(|e| panic!("writer spawn: {e}"));
    let options = SessionOptions {
        global: GlobalOptions {
            dir: dir.to_path_buf(),
            one_shot: true,
            media_allow_private_key_url: true,
            ..Default::default()
        },
    };
    let (session, _actor) = SessionActor::spawn_with_persist(options, Some(persist));
    session
}

/// The addMedia options of the gated tests: the task directory and the
/// request keys producing the identity the source insists on.
fn identity_options(dir: &Path) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("dir".to_string(), dir.display().to_string()),
        ("referer".to_string(), REFERER.to_string()),
        ("user-agent".to_string(), USER_AGENT.to_string()),
        ("header".to_string(), format!("X-Token: {TOKEN}")),
        ("http-user".to_string(), "u".to_string()),
        ("http-passwd".to_string(), "p".to_string()),
    ])
}

async fn add_media(
    session: &SessionHandle,
    url: &str,
    options: BTreeMap<String, String>,
) -> String {
    add_media_with_cookies(session, url, options, Vec::new()).await
}

async fn add_media_with_cookies(
    session: &SessionHandle,
    url: &str,
    options: BTreeMap<String, String>,
    cookies: Vec<TaskCookieSpec>,
) -> String {
    match session
        .call(SessionCommand::AddMedia {
            url: url.to_string(),
            options,
            cookies,
            position: None,
        })
        .await
    {
        Ok(CommandReply::Gid(g)) => g.to_string(),
        other => panic!("addMedia: {other:?}"),
    }
}

/// The request keys alone — a changeOption or probeMedia payload.
fn request_keys() -> BTreeMap<String, String> {
    let mut keys = identity_options(Path::new("."));
    keys.remove("dir");
    keys
}

/// One structured cookie for the mock source's host.
fn cookie(name: &str, value: &str) -> Vec<TaskCookieSpec> {
    vec![TaskCookieSpec {
        name: name.to_string(),
        value: value.to_string(),
        domain: "127.0.0.1".to_string(),
        path: "/".to_string(),
        host_only: true,
        secure: false,
        http_only: false,
        expires_utc: None,
    }]
}

async fn get_option(session: &SessionHandle, gid: &str) -> BTreeMap<String, String> {
    match session
        .call(SessionCommand::GetOption {
            gid: gid.to_string(),
        })
        .await
    {
        Ok(CommandReply::Options(m)) => m,
        other => panic!("getOption: {other:?}"),
    }
}

/// changeOption, with a rejection as its message.
async fn change_option(
    session: &SessionHandle,
    gid: &str,
    options: BTreeMap<String, String>,
) -> Result<(), String> {
    match session
        .call(SessionCommand::ChangeOption {
            gid: gid.to_string(),
            options,
        })
        .await
    {
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// The task's terminal status: its view once complete, the error
/// message once it failed.
async fn wait_terminal(session: &SessionHandle, gid: &str) -> Result<TorrentStatusView, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let status = tokio::time::timeout_at(
            deadline,
            session.call(SessionCommand::TellStatus {
                gid: gid.to_string(),
                keys: Vec::new(),
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("terminal wait timeout: {e}"));
        if let Ok(CommandReply::TorrentStatus(view)) = status {
            match view.status {
                StatusKind::Complete => return Ok(*view),
                StatusKind::Error => return Err(view.error_message.clone().unwrap_or_default()),
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn kill_session(session: &SessionHandle) {
    let _ = tokio::time::timeout(Duration::from_secs(5), session.shutdown()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// The source saw a request of every kind, and every one of them
/// passed the gate carrying the full identity.
fn assert_whole_task_carried_the_identity(log: &[Seen], what: &str) {
    for kind in KINDS {
        assert!(
            log.iter().any(|seen| seen.kind == *kind),
            "{what}: the source never saw a {kind} request: {log:?}"
        );
    }
    for seen in log {
        assert!(
            !seen.refused && seen.identity,
            "{what}: a {kind} request reached the source without the identity: {seen:?}",
            kind = seen.kind
        );
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

/// The request keys ride every fetch of the task: manifest, playlists,
/// init sections and segments all reach the gated source with the
/// Referer, the User-Agent, the custom header and the Basic
/// credentials, and the task runs to its product.
#[tokio::test]
async fn request_keys_reach_every_request_of_the_task() {
    let (addr, origin) = spawn_origin(IDENTITY, Duration::ZERO).await;
    let dir = tempdir("identity");
    let session = session_at(&dir).await;
    let gid = add_media(
        &session,
        &format!("http://{addr}/master.m3u8"),
        identity_options(&dir),
    )
    .await;
    let view = wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let product = view
        .media
        .as_ref()
        .and_then(|media| media.output_name.clone())
        .unwrap_or_else(|| panic!("the product's name"));
    assert!(
        dir.join(&product).is_file(),
        "{}: the product is in place",
        product
    );
    assert_whole_task_carried_the_identity(&origin.snapshot(), "the gated download");
    kill_session(&session).await;
}

/// The gate is real: the same source refuses a task sent without the
/// request keys, at its very first fetch, and nothing else is asked
/// for.
#[tokio::test]
async fn without_the_request_keys_the_gated_source_refuses_the_task() {
    let (addr, origin) = spawn_origin(IDENTITY, Duration::ZERO).await;
    let dir = tempdir("refused");
    let session = session_at(&dir).await;
    let gid = add_media(
        &session,
        &format!("http://{addr}/master.m3u8"),
        BTreeMap::from([("dir".to_string(), dir.display().to_string())]),
    )
    .await;
    let error = match wait_terminal(&session, &gid).await {
        Err(error) => error,
        Ok(view) => panic!("the gated task did not fail: {:?}", view.status),
    };
    assert!(error.contains("403"), "{error}");
    let log = origin.snapshot();
    assert!(!log.is_empty(), "the source was asked");
    assert!(
        log.iter().all(|seen| seen.kind == "master" && seen.refused),
        "only the manifest fetch, refused: {log:?}"
    );
    kill_session(&session).await;
}

/// `all-proxy` carries every request of the task through the proxy —
/// the source serves nothing that did not come by way of the proxy —
/// and the identity survives the hop.
#[tokio::test]
async fn the_proxy_carries_every_request_and_the_identity_with_it() {
    let (proxy_addr, proxy_log) = spawn_proxy(ProxyMode::Forward).await;
    let (addr, origin) = spawn_origin(IDENTITY_THROUGH_PROXY, Duration::ZERO).await;
    let dir = tempdir("proxy");
    let session = session_at(&dir).await;
    let mut options = identity_options(&dir);
    options.insert("all-proxy".to_string(), format!("http://{proxy_addr}"));
    let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
    wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let log = origin.snapshot();
    assert_whole_task_carried_the_identity(&log, "the proxied download");
    assert!(
        log.iter().all(|seen| seen.via_proxy),
        "every request arrived through the proxy: {log:?}"
    );
    let forwarded = proxy_log.lock().unwrap_or_else(|p| p.into_inner()).clone();
    for path in [
        "/master.m3u8",
        "/video.m3u8",
        "/audio.m3u8",
        "/vinit.mp4",
        "/ainit.mp4",
    ] {
        assert!(
            forwarded.iter().any(|p| p == path),
            "the proxy never saw {path}: {forwarded:?}"
        );
    }
    assert!(
        forwarded.iter().any(|p| p.starts_with("/vseg")),
        "the proxy never saw a video segment: {forwarded:?}"
    );
    assert!(
        forwarded.iter().any(|p| p.starts_with("/aseg")),
        "the proxy never saw an audio segment: {forwarded:?}"
    );
    kill_session(&session).await;
}

/// A dead proxy fails the task; not one request reaches the source
/// directly (no silent bypass).
#[tokio::test]
async fn a_dead_proxy_fails_the_task_without_a_direct_connection() {
    let (proxy_addr, proxy_log) = spawn_proxy(ProxyMode::Refuse).await;
    let (addr, origin) = spawn_origin(OPEN, Duration::ZERO).await;
    let dir = tempdir("dead-proxy");
    let session = session_at(&dir).await;
    let mut options = identity_options(&dir);
    options.insert("all-proxy".to_string(), format!("http://{proxy_addr}"));
    let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
    let error = match wait_terminal(&session, &gid).await {
        Err(error) => error,
        Ok(view) => panic!("the task completed behind a dead proxy: {:?}", view.status),
    };
    assert!(!error.is_empty(), "the failure is reported: {error}");
    assert!(
        origin.snapshot().is_empty(),
        "the source was reached directly behind the task's back"
    );
    assert!(
        !proxy_log
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "the proxy was asked"
    );
    kill_session(&session).await;
}

/// A direct link keeps the request face as an HTTP task: the
/// classification fetch and every download request present the
/// identity, and the stored file is the source's bytes.
#[tokio::test]
async fn a_direct_link_keeps_the_request_face_as_an_http_task() {
    let (addr, origin) = spawn_origin(IDENTITY, Duration::ZERO).await;
    let dir = tempdir("direct");
    let session = session_at(&dir).await;
    let gid = add_media(
        &session,
        &format!("http://{addr}/movie.mp4"),
        identity_options(&dir),
    )
    .await;
    let view = wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let path = dir.join(view.files[0].path.as_str());
    let stored = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        stored,
        direct_file(),
        "the stored file is the source's bytes"
    );
    let log = origin.snapshot();
    assert!(
        log.len() >= 2,
        "a classification fetch, then the download: {log:?}"
    );
    assert!(
        log.iter()
            .all(|seen| seen.kind == "direct file" && seen.identity && !seen.refused),
        "every request of the converted task carried the identity: {log:?}"
    );
    kill_session(&session).await;
}

/// Add the gated task with one segment worker, pause it with the video
/// track under way and end the session: what is left in `dir` is the
/// task a restart resumes.
async fn paused_mid_download(dir: &Path) -> (SocketAddr, Origin, String) {
    let (addr, origin) = spawn_origin(IDENTITY, Duration::from_millis(600)).await;
    let session = session_at(dir).await;
    let mut options = identity_options(dir);
    // One segment at a time: the video track is long enough to pause
    // in the middle of.
    options.insert("media-segment-concurrency".to_string(), "1".to_string());
    let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
    // Two video segments served, then the pause lands.
    let mut served = origin.served.subscribe();
    let reached = tokio::time::timeout(Duration::from_secs(60), async move {
        while *served.borrow_and_update() < 2 {
            assert!(served.changed().await.is_ok(), "the origin stays up");
        }
    })
    .await;
    assert!(reached.is_ok(), "the download reached the video track");
    let _ = session
        .call(SessionCommand::Pause { gid: gid.clone() })
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = session
            .call(SessionCommand::TellStatus {
                gid: gid.clone(),
                keys: Vec::new(),
            })
            .await;
        if let Ok(CommandReply::TorrentStatus(view)) = status
            && view.status == StatusKind::Paused
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pause never landed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    kill_session(&session).await;
    let before = origin.snapshot();
    assert_whole_task_carried_the_identity(&before, "before the restart");
    let served = before
        .iter()
        .filter(|seen| seen.kind == "video segment")
        .count();
    assert!(
        (2..VIDEO_SEGMENTS).contains(&served),
        "paused with the video track unfinished ({served} of {VIDEO_SEGMENTS} served): {before:?}"
    );
    (addr, origin, gid)
}

/// The face stays in memory — the HTTP rule for identity items. The
/// store the paused task leaves behind holds none of the credentials,
/// the restarted session echoes no request key for it, and its resumed
/// fetches present no identity: the gated source refuses them.
#[tokio::test]
async fn the_request_face_stays_out_of_the_store() {
    let dir = tempdir("not-persisted");
    let (_addr, origin, gid) = paused_mid_download(&dir).await;
    let before = origin.snapshot();
    for name in ["taiji.sqlite3", "taiji.sqlite3-wal", "taiji.sqlite3-shm"] {
        let Ok(bytes) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for secret in [
            REFERER,
            USER_AGENT,
            TOKEN,
            "X-Token",
            BASIC,
            "http-user",
            "http-passwd",
        ] {
            let held = bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes());
            assert!(!held, "{name}: the store holds {secret:?}");
        }
    }

    // The restarted session resumes the paused task over the durable
    // store: the request keys were the host's to keep.
    let session = session_at(&dir).await;
    let echoed = get_option(&session, &gid).await;
    for key in [
        "referer",
        "user-agent",
        "header",
        "http-user",
        "http-passwd",
    ] {
        assert!(
            !echoed.contains_key(key),
            "getOption after a restart echoes {key}: {echoed:?}"
        );
    }
    let _ = session
        .call(SessionCommand::Unpause { gid: gid.clone() })
        .await;
    let error = match wait_terminal(&session, &gid).await {
        Err(error) => error,
        Ok(view) => panic!(
            "the resumed task ran without the identity: {:?}",
            view.status
        ),
    };
    assert!(error.contains("403"), "{error}");
    let after = origin.snapshot();
    assert!(
        after.len() > before.len(),
        "the resumed task reached the source {} time(s)",
        after.len() - before.len()
    );
    assert!(
        after[before.len()..].iter().all(|seen| seen.refused),
        "every resumed fetch was refused: {:?}",
        &after[before.len()..]
    );
    kill_session(&session).await;
}

/// `changeOption` re-arms the face of a restarted task and merges like
/// the HTTP face: the keys a call names replace their members, the
/// others keep theirs; a rejected call changes nothing. `getOption`
/// shows the lines the task will send, and the resumed download
/// presents the full identity to the gated source.
#[tokio::test]
async fn change_option_re_arms_the_face_of_a_restarted_task() {
    let dir = tempdir("re-arm");
    let (_addr, origin, gid) = paused_mid_download(&dir).await;
    let before = origin.snapshot();
    let session = session_at(&dir).await;

    let first = BTreeMap::from([
        ("referer".to_string(), REFERER.to_string()),
        ("user-agent".to_string(), USER_AGENT.to_string()),
    ]);
    change_option(&session, &gid, first)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let echoed = get_option(&session, &gid).await;
    assert_eq!(echoed.get("referer").map(String::as_str), Some(REFERER));
    assert_eq!(
        echoed.get("user-agent").map(String::as_str),
        Some(USER_AGENT)
    );
    assert!(
        !echoed.contains_key("header") && !echoed.contains_key("http-user"),
        "only the keys the call named: {echoed:?}"
    );

    let second = BTreeMap::from([
        ("header".to_string(), format!("X-Token: {TOKEN}")),
        ("http-user".to_string(), "u".to_string()),
        ("http-passwd".to_string(), "p".to_string()),
    ]);
    change_option(&session, &gid, second)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let echoed = get_option(&session, &gid).await;
    let token_line = format!("X-Token: {TOKEN}");
    assert_eq!(
        echoed.get("referer").map(String::as_str),
        Some(REFERER),
        "the first call's members stand: {echoed:?}"
    );
    assert_eq!(
        echoed.get("user-agent").map(String::as_str),
        Some(USER_AGENT)
    );
    assert_eq!(
        echoed.get("header").map(String::as_str),
        Some(token_line.as_str())
    );
    assert_eq!(echoed.get("http-user").map(String::as_str), Some("u"));
    assert_eq!(echoed.get("http-passwd").map(String::as_str), Some("p"));

    // A violation rejects the whole call and leaves the face as it was.
    let bad = BTreeMap::from([
        ("user-agent".to_string(), "motrix/9".to_string()),
        ("timeout".to_string(), "0".to_string()),
    ]);
    let text = match change_option(&session, &gid, bad).await {
        Err(text) => text,
        Ok(()) => panic!("an out-of-domain timeout was accepted"),
    };
    assert!(text.contains("--timeout"), "{text}");
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("user-agent")
            .map(String::as_str),
        Some(USER_AGENT),
        "the rejected call changed nothing"
    );

    let _ = session
        .call(SessionCommand::Unpause { gid: gid.clone() })
        .await;
    wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let after = origin.snapshot();
    assert!(
        after.len() > before.len(),
        "the resumed download fetched more: before {}, after {}",
        before.len(),
        after.len()
    );
    assert_whole_task_carried_the_identity(&after, "with the re-armed face");
    kill_session(&session).await;
}

/// A running task takes the new face through the restart semantics.
/// The bare download is under way when the source starts insisting on
/// the identity (a refused segment is retried without end, so only the
/// restart leaves that loop); `changeOption` re-arms the task and the
/// restarted run presents the identity from its manifest fetch on.
#[tokio::test]
async fn change_option_restarts_a_running_task_with_the_new_face() {
    let (addr, origin) = spawn_origin(OPEN, Duration::from_millis(300)).await;
    let dir = tempdir("running");
    let session = session_at(&dir).await;
    let options = BTreeMap::from([
        ("dir".to_string(), dir.display().to_string()),
        ("media-segment-concurrency".to_string(), "1".to_string()),
        ("max-tries".to_string(), "0".to_string()),
        ("retry-wait".to_string(), "1".to_string()),
    ]);
    let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
    let mut served = origin.served.subscribe();
    let reached = tokio::time::timeout(Duration::from_secs(60), async move {
        while *served.borrow_and_update() < 2 {
            assert!(served.changed().await.is_ok(), "the origin stays up");
        }
    })
    .await;
    assert!(reached.is_ok(), "the download reached the video track");
    *origin.gate.lock().unwrap_or_else(|p| p.into_inner()) = IDENTITY;
    let refused = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if origin.snapshot().iter().any(|seen| seen.refused) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(refused.is_ok(), "the source refused the bare task");

    let echoed = get_option(&session, &gid).await;
    assert!(!echoed.contains_key("referer"), "{echoed:?}");
    change_option(&session, &gid, request_keys())
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("referer")
            .map(String::as_str),
        Some(REFERER)
    );

    wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let log = origin.snapshot();
    let last_refused = log
        .iter()
        .rposition(|seen| seen.refused)
        .unwrap_or_else(|| panic!("the refusal is on record: {log:?}"));
    let tail = &log[last_refused + 1..];
    assert!(!tail.is_empty(), "the restarted run reached the source");
    assert!(
        tail.iter().all(|seen| seen.identity && !seen.refused),
        "every request since the restart carried the identity: {tail:?}"
    );
    // The restarted run resolves again (the manifest and the
    // playlists) and fetches the segments the track still owes.
    for kind in ["master", "video playlist", "video segment"] {
        assert!(
            tail.iter().any(|seen| seen.kind == kind),
            "the restarted run issues a {kind} request: {tail:?}"
        );
    }
    kill_session(&session).await;
}

/// The admission digest leaves the request keys out. A re-sent
/// `addMedia` naming the same `gid` is the same request whatever its
/// request keys — the task keeps the face it holds — while a different
/// task input is still refused as before.
#[tokio::test]
async fn the_admission_digest_leaves_the_request_keys_out() {
    let (addr, _origin) = spawn_origin(OPEN, Duration::ZERO).await;
    let dir = tempdir("admission");
    let session = session_at(&dir).await;
    let url = format!("http://{addr}/master.m3u8");
    let gid_key = "0123456789abcdef".to_string();
    let mut first = identity_options(&dir);
    first.insert("gid".to_string(), gid_key.clone());
    first.insert("pause".to_string(), "true".to_string());
    let gid = add_media(&session, &url, first).await;
    assert_eq!(gid, gid_key);

    // Another token: the same request.
    let mut again = identity_options(&dir);
    again.insert("gid".to_string(), gid_key.clone());
    again.insert("pause".to_string(), "true".to_string());
    again.insert("header".to_string(), "X-Token: another".to_string());
    again.insert("http-passwd".to_string(), "another".to_string());
    assert_eq!(add_media(&session, &url, again).await, gid_key);
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("header")
            .map(String::as_str),
        Some(&format!("X-Token: {TOKEN}")[..]),
        "the task keeps the face it was admitted with"
    );

    // Another task directory: different input.
    let other_dir = dir.join("elsewhere");
    let mut other = identity_options(&other_dir);
    other.insert("gid".to_string(), gid_key.clone());
    other.insert("pause".to_string(), "true".to_string());
    let reply = session
        .call(SessionCommand::AddMedia {
            url: url.clone(),
            options: other,
            cookies: Vec::new(),
            position: None,
        })
        .await;
    let text = reply.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        text.contains("already admitted with different media input"),
        "{text}"
    );
    kill_session(&session).await;
}

/// A manual `Cookie:` header line yields to the task's structured
/// cookies on the wire, and `getOption` shows the lines the task will
/// send. A task that carries the line alone sends it — until the host
/// sets a structured pair on it.
#[tokio::test]
async fn structured_cookies_win_over_a_manual_cookie_line_on_the_wire() {
    let waiting = |dir: &Path| {
        BTreeMap::from([
            ("dir".to_string(), dir.display().to_string()),
            (
                "header".to_string(),
                "Cookie: manual=1\nX-Keep: yes".to_string(),
            ),
            ("pause".to_string(), "true".to_string()),
        ])
    };

    // The set given at the add.
    let (addr, origin) = spawn_origin(OPEN, Duration::ZERO).await;
    let dir = tempdir("cookies");
    let session = session_at(&dir).await;
    let gid = add_media_with_cookies(
        &session,
        &format!("http://{addr}/master.m3u8"),
        waiting(&dir),
        cookie("sid", "s3"),
    )
    .await;
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("header")
            .map(String::as_str),
        Some("X-Keep: yes"),
        "the manual cookie line is not one the task sends"
    );
    let _ = session
        .call(SessionCommand::Unpause { gid: gid.clone() })
        .await;
    wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let log = origin.snapshot();
    assert!(!log.is_empty(), "the source was asked");
    assert!(
        log.iter().all(|seen| seen.cookies == ["sid=s3"]),
        "every request carried the structured cookie alone: {log:?}"
    );
    kill_session(&session).await;

    // The set the host puts on afterwards.
    let (addr, origin) = spawn_origin(OPEN, Duration::ZERO).await;
    let dir = tempdir("cookies-later");
    let session = session_at(&dir).await;
    let gid = add_media(
        &session,
        &format!("http://{addr}/master.m3u8"),
        waiting(&dir),
    )
    .await;
    let manual = "Cookie: manual=1\nX-Keep: yes";
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("header")
            .map(String::as_str),
        Some(manual),
        "no structured cookies: the manual line is the task's to send"
    );
    let set = session
        .call(SessionCommand::SetTaskCookies {
            gid: gid.clone(),
            cookies: cookie("sid", "later"),
        })
        .await;
    assert_eq!(set, Ok(CommandReply::Accepted));
    assert_eq!(
        get_option(&session, &gid)
            .await
            .get("header")
            .map(String::as_str),
        Some("X-Keep: yes"),
        "the structured set is authoritative from the moment it lands"
    );
    let _ = session
        .call(SessionCommand::Unpause { gid: gid.clone() })
        .await;
    wait_terminal(&session, &gid)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let log = origin.snapshot();
    assert!(!log.is_empty(), "the source was asked");
    assert!(
        log.iter().all(|seen| seen.cookies == ["sid=later"]),
        "every request carried the structured cookie alone: {log:?}"
    );
    kill_session(&session).await;
}

/// `taiji.probeMedia` takes the same keys: the probe of a gated source
/// is refused without them and answers a token with them.
#[tokio::test]
async fn probe_media_takes_the_request_keys() {
    let (addr, origin) = spawn_origin(IDENTITY, Duration::ZERO).await;
    let dir = tempdir("probe");
    let session = session_at(&dir).await;
    let url = format!("http://{addr}/master.m3u8");

    let bare = session
        .call(SessionCommand::ProbeMedia {
            url: url.clone(),
            options: Default::default(),
        })
        .await;
    let text = bare.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        text.contains("403"),
        "the gated source refuses the bare probe: {text}"
    );
    assert!(
        origin
            .snapshot()
            .iter()
            .all(|seen| seen.kind == "master" && seen.refused),
        "only the manifest fetch, refused: {:?}",
        origin.snapshot()
    );

    // The per-origin probe interval (one probe a second).
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mut options = identity_options(&dir);
    options.remove("dir");
    let reply = session
        .call(SessionCommand::ProbeMedia { url, options })
        .await;
    match reply {
        Ok(CommandReply::MediaProbe { token, formats, .. }) => {
            assert!(!token.is_empty(), "the probe answers a token");
            assert!(
                !formats.formats.is_empty(),
                "the probe answers the format tree"
            );
        }
        other => panic!("probeMedia with the request keys: {other:?}"),
    }
    // The probe's one fetch is a single attempt: a retry key is
    // unknown to it, refused before the source is asked again.
    let mut with_retry = request_keys();
    with_retry.insert("max-tries".to_string(), "3".to_string());
    let reply = session
        .call(SessionCommand::ProbeMedia {
            url: format!("http://{addr}/master.m3u8"),
            options: with_retry,
        })
        .await;
    let text = reply.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        text.contains("unknown media option \"max-tries\"") && text.contains("single attempt"),
        "{text}"
    );

    // A probe fetches the manifest alone: the bare attempt refused,
    // the keyed one served with the identity.
    assert_eq!(
        origin.snapshot(),
        vec![
            Seen {
                kind: "master",
                identity: false,
                via_proxy: false,
                refused: true,
                cookies: Vec::new(),
            },
            Seen {
                kind: "master",
                identity: true,
                via_proxy: false,
                refused: false,
                cookies: Vec::new(),
            },
        ]
    );
    kill_session(&session).await;
}

/// `media-segment-concurrency` reaches the track fetcher: with one
/// worker the source never holds two video segment requests at once,
/// with four it holds several. (The same delayed source as the restart
/// test, read through its in-flight count.)
#[tokio::test]
async fn segment_concurrency_bounds_the_requests_in_flight() {
    for (workers, at_least, at_most) in [(1, 1, 1), (4, 2, 4)] {
        let (addr, origin) = spawn_origin(OPEN, Duration::from_millis(200)).await;
        let dir = tempdir("concurrency");
        let session = session_at(&dir).await;
        let mut options = BTreeMap::from([("dir".to_string(), dir.display().to_string())]);
        options.insert("media-segment-concurrency".to_string(), workers.to_string());
        let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
        wait_terminal(&session, &gid)
            .await
            .unwrap_or_else(|error| panic!("{workers} workers: {error}"));
        let peak = origin.peak_in_flight.load(Ordering::SeqCst);
        assert!(
            (at_least..=at_most).contains(&peak),
            "{workers} workers: the source held {peak} video segment requests at once"
        );
        kill_session(&session).await;
    }
}

/// `max-tries` is the per-request retry budget: a video segment that
/// answers 503 twice exhausts a budget of two (the task fails having
/// asked exactly twice) and is outrun by the default budget (the third
/// request succeeds).
#[tokio::test]
async fn max_tries_is_the_fetch_retry_budget() {
    for (max_tries, completes, asks) in [(2, false, 2), (5, true, 3), (0, true, 3)] {
        let (addr, origin) = spawn_origin(OPEN, Duration::ZERO).await;
        origin.flaky_first_segment.store(2, Ordering::SeqCst);
        let dir = tempdir("max-tries");
        let session = session_at(&dir).await;
        let mut options = BTreeMap::from([("dir".to_string(), dir.display().to_string())]);
        options.insert("max-tries".to_string(), max_tries.to_string());
        let gid = add_media(&session, &format!("http://{addr}/master.m3u8"), options).await;
        let outcome = wait_terminal(&session, &gid).await;
        assert_eq!(
            outcome.is_ok(),
            completes,
            "max-tries {max_tries}: {outcome:?}"
        );
        assert_eq!(
            origin.attempts("/vseg0.m4s"),
            asks,
            "max-tries {max_tries}: requests for the flaky segment"
        );
        kill_session(&session).await;
    }
}
