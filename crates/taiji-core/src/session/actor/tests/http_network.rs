// ---- Requests that get no answer ----
//
// An HTTP task must not fail because the network dropped. These tests
// take the origin off the air — its listener closed, so every new
// connection is refused, and its responses in flight cut — which is
// what a task sees from a dropped network or a stopped local proxy.
// Before the wait (`taiji_http::network`) the task reached `error`
// within seconds of such an outage beginning: `--max-tries` ran out
// for one source, the source ledger for several, a probe that got no
// answer failed the task at once, and a cut single-connection stream
// was a failure on the spot.
//
// The tests run on a multi-threaded runtime, as the engine does: on a
// single thread a response that was cut is not reported to the client
// for many seconds, and the cuts here would not be seen in time.

/// An origin that can be taken off the air.
struct OutageOrigin {
    addr: std::net::SocketAddr,
    /// Connections the origin has taken.
    accepts: Arc<std::sync::atomic::AtomicU64>,
    /// Connections open at the moment.
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    /// The bytes handed to data requests, per stretch of uptime: a
    /// stretch ends each time the origin goes off the air.
    served: Arc<std::sync::Mutex<Vec<(u64, u64)>>>,
    up: tokio::sync::watch::Sender<bool>,
}

/// Counts one open connection of an origin for as long as it lives.
struct Connection(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How an origin answers.
#[derive(Clone, Copy, PartialEq)]
enum OriginShape {
    /// 206 to a Range request: the segmented paths.
    Range,
    /// 200 with a length to everything: no Range support, the degraded
    /// path, a response that carries its length.
    Single,
    /// The probe is answered with the length; the data response carries
    /// none and ends where the connection ends.
    Delimited,
    /// 200 without a length to everything, the probe included: the task
    /// never learns a length, and the body ends at EOF.
    Eof,
    /// 206 with the range's length, but the body stops after its first
    /// [`CUT_AFTER`] bytes and the connection closes: a source that
    /// answers, delivers something, and cuts the response.
    Truncate,
    /// 206 with the range's length and not one byte of body: the head
    /// arrives and the connection closes. A source that answers and
    /// delivers nothing.
    HeadOnly,
}

/// What an origin does to the responses in flight when it goes off
/// the air.
#[derive(Clone, Copy, PartialEq)]
enum Takedown {
    /// Closes them. A response that stands for a declared length shows
    /// the cut.
    Close,
    /// Resets them. A response with no length anywhere ends where the
    /// connection ends, so only a reset tells a cut from the end.
    Reset,
    /// Neither: they stay open and fall silent, as on a network that
    /// drops the packets.
    Hold,
}

/// How fast an origin hands out a body: one `chunk`-sized write, then a
/// pause of `gap` — so a download lasts long enough to be interrupted.
#[derive(Clone, Copy)]
struct Pace {
    chunk: usize,
    gap: Duration,
}

/// Everything an origin needs to know about how it answers.
#[derive(Clone)]
struct OriginForm {
    shape: OriginShape,
    takedown: Takedown,
    pace: Pace,
    /// The origin goes off the air for good once it has answered a
    /// probe: a mirror that is there for the probe and gone by the time
    /// the task asks it for data.
    retire_after_probe: bool,
    /// Off the air, the origin still answers - every request with a
    /// 504 - instead of refusing connections: a proxy whose own link is
    /// a proxy whose own link is down and cannot reach the source.
    gateway: bool,
    /// Off the air the way a flapping link is, after the probe: one data
    /// request in two is answered with a head and cut there, the other is
    /// not answered at all. The count is the origin's, over every
    /// connection.
    alternate: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl OriginForm {
    fn plain(shape: OriginShape, takedown: Takedown, pace: Pace) -> Self {
        OriginForm {
            shape,
            takedown,
            pace,
            retire_after_probe: false,
            gateway: false,
            alternate: None,
        }
    }
}

/// Writes one response. `throttle` = pace the body and count it as
/// data (a probe's body is never read by the client). `false` = the
/// connection ended first.
async fn write_response(
    sock: &mut tokio::net::TcpStream,
    head: &str,
    body: &[u8],
    pace: Pace,
    served: &std::sync::Mutex<Vec<(u64, u64)>>,
    stretch: u64,
    throttle: bool,
) -> bool {
    use tokio::io::AsyncWriteExt as _;
    if sock.write_all(head.as_bytes()).await.is_err() {
        return false;
    }
    for piece in body.chunks(pace.chunk.max(1)) {
        if sock.write_all(piece).await.is_err() {
            return false;
        }
        if throttle {
            served
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((stretch, piece.len() as u64));
            tokio::time::sleep(pace.gap).await;
        }
    }
    true
}

/// A proxy can receive idle preconnected sockets. Sending a status before a
/// GET arrives gives the HTTP client an unsolicited response, not a gateway failure.
async fn outage_request_head(sock: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt as _;
    let mut head = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&head[..end + 4]).into_owned());
        }
    }
}

/// Answers one request: requests come one per connection here
/// (`Connection: close`). `true` = it was the probe, and it was
/// answered.
async fn serve_outage_request(
    sock: &mut tokio::net::TcpStream,
    body: &[u8],
    shape: OriginShape,
    pace: Pace,
    served: &std::sync::Mutex<Vec<(u64, u64)>>,
    stretch: u64,
    alternate: Option<&std::sync::atomic::AtomicU64>,
) -> bool {
    use tokio::io::AsyncWriteExt as _;
    let total = body.len() as u64;
    let Some(head) = outage_request_head(sock).await else {
        return false;
    };
    let range = head
        .to_ascii_lowercase()
        .split("\r\n")
        .find_map(|l| l.strip_prefix("range: bytes="))
        .and_then(|v| {
            let (s, e) = v.trim().split_once('-')?;
            Some((s.parse::<u64>().ok()?, e.parse::<u64>().ok()?))
        });
    let tail = format!("Last-Modified: {LAST_MODIFIED_MOCK}\r\nConnection: close\r\n\r\n");
    let whole = || format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n{tail}");
    let (head, start, end, throttle) = match (shape, range) {
        (OriginShape::Range | OriginShape::Truncate | OriginShape::HeadOnly, Some((s, e))) => {
            let end = e.min(total.saturating_sub(1));
            (
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{end}/{total}\r\n\
                     Accept-Ranges: bytes\r\nETag: \"outage-{total}\"\r\nContent-Length: {}\r\n{tail}",
                    end - s + 1
                ),
                s,
                end,
                // The probe reads the head only; its byte is not data.
                !matches!(range, Some((0, 0))),
            )
        }
        // A source without Range support: the verdict comes from the
        // status line and the length; the probe's body is never read —
        // ... unless it declares no length at all.
        (OriginShape::Eof, _) => (
            format!("HTTP/1.1 200 OK\r\n{tail}"),
            0,
            total - 1,
            // The probe reads the head only here too; its body is not data.
            !matches!(range, Some((0, 0))),
        ),
        (OriginShape::Range | OriginShape::Truncate | OriginShape::HeadOnly, None)
        | (_, Some((0, 0))) => (whole(), 0, total - 1, false),
        (OriginShape::Single, _) => (whole(), 0, total - 1, true),
        (OriginShape::Delimited, _) => (format!("HTTP/1.1 200 OK\r\n{tail}"), 0, total - 1, true),
    };
    let probe = matches!(range, Some((0, 0))) || shape == OriginShape::Eof;
    // The request that is not answered at all (never the probe's).
    if let Some(count) = alternate.filter(|_| throttle) {
        if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 2 == 1 {
            return false;
        }
    }
    let body = &body[start as usize..=end as usize];
    // A source that cuts answers its probe whole (the probe's byte is
    // not data) and cuts the data.
    let limit = match (shape, throttle) {
        (OriginShape::Truncate, true) => CUT_AFTER,
        (OriginShape::HeadOnly, true) => 0,
        _ => usize::MAX,
    };
    let body = &body[..body.len().min(limit)];
    let answered = write_response(sock, &head, body, pace, served, stretch, throttle).await;
    if answered {
        let _ = sock.shutdown().await;
    }
    probe && answered
}

/// Resolves once the origin is off the air.
async fn went_down(is_up: &mut tokio::sync::watch::Receiver<bool>) {
    while *is_up.borrow_and_update() {
        if is_up.changed().await.is_err() {
            return;
        }
    }
}

/// Serves one connection until its response is out or the origin goes
/// off the air. `retire` = tell this sender when the probe has been
/// answered ([`OriginForm::retire_after_probe`]).
async fn serve_outage_connection(
    mut sock: tokio::net::TcpStream,
    body: Arc<Vec<u8>>,
    form: OriginForm,
    served: Arc<std::sync::Mutex<Vec<(u64, u64)>>>,
    stretch: u64,
    mut is_up: tokio::sync::watch::Receiver<bool>,
    retire: Option<tokio::sync::watch::Sender<bool>>,
) {
    use tokio::io::AsyncWriteExt as _;
    if form.gateway && !*is_up.borrow_and_update() {
        if outage_request_head(&mut sock).await.is_none() {
            return;
        }
        let _ = sock
            .write_all(
                b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = sock.shutdown().await;
        return;
    }
    tokio::select! {
        answered = serve_outage_request(
            &mut sock,
            &body,
            form.shape,
            form.pace,
            &served,
            stretch,
            form.alternate.as_deref(),
        ) => {
            if let (true, Some(up)) = (answered, retire) {
                let _ = up.send(false);
            }
        }
        _ = went_down(&mut is_up) => {
            match form.takedown {
                Takedown::Reset => {
                    let _ = sock.set_zero_linger();
                }
                Takedown::Hold => {
                    // Open and silent until the origin is back.
                    while !*is_up.borrow_and_update() {
                        if is_up.changed().await.is_err() {
                            break;
                        }
                    }
                }
                Takedown::Close => {}
            }
        }
    }
}

async fn spawn_outage_origin(
    body: Arc<Vec<u8>>,
    shape: OriginShape,
    chunk: usize,
    gap: Duration,
) -> OutageOrigin {
    // A response with no length anywhere ends where the connection
    // ends: closed cleanly, the cut cannot be told from the end.
    let takedown = if shape == OriginShape::Eof {
        Takedown::Reset
    } else {
        Takedown::Close
    };
    spawn_outage_origin_as(body, shape, takedown, chunk, gap).await
}

/// An origin that answers its probe and goes off the air for good
/// ([`OriginForm::retire_after_probe`]).
async fn spawn_probe_retiring_origin(
    body: Arc<Vec<u8>>,
    chunk: usize,
    gap: Duration,
) -> OutageOrigin {
    let mut form = OriginForm::plain(OriginShape::Range, Takedown::Close, Pace { chunk, gap });
    form.retire_after_probe = true;
    spawn_origin(form, body).await
}

async fn spawn_outage_origin_as(
    body: Arc<Vec<u8>>,
    shape: OriginShape,
    takedown: Takedown,
    chunk: usize,
    gap: Duration,
) -> OutageOrigin {
    spawn_origin(
        OriginForm::plain(shape, takedown, Pace { chunk, gap }),
        body,
    )
    .await
}

/// An origin that is off the air the way a flapping link is, once it
/// has answered the probe ([`OriginForm::alternate`]).
async fn spawn_alternating_origin(body: Arc<Vec<u8>>) -> OutageOrigin {
    let mut form = OriginForm::plain(
        OriginShape::HeadOnly,
        Takedown::Close,
        Pace {
            chunk: 64 * 1024,
            gap: Duration::from_millis(2),
        },
    );
    form.alternate = Some(Arc::new(std::sync::atomic::AtomicU64::new(0)));
    spawn_origin(form, body).await
}

/// An origin that stands in for a proxy whose link is down
/// ([`OriginForm::gateway`]): off the air, it answers every request
/// with a 504 instead of refusing it.
async fn spawn_gateway_origin(body: Arc<Vec<u8>>, chunk: usize, gap: Duration) -> OutageOrigin {
    let mut form = OriginForm::plain(OriginShape::Range, Takedown::Close, Pace { chunk, gap });
    form.gateway = true;
    spawn_origin(form, body).await
}

async fn spawn_origin(form: OriginForm, body: Arc<Vec<u8>>) -> OutageOrigin {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    drop(listener);
    let accepts = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (up, mut is_up) = tokio::sync::watch::channel(true);
    let taken = Arc::clone(&accepts);
    let open = Arc::clone(&in_flight);
    let fed = Arc::clone(&served);
    let retire_on = up.clone();
    tokio::spawn(async move {
        let mut stretch = 0u64;
        loop {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .unwrap_or_else(|e| panic!("rebind {addr}: {e}"));
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = is_up.changed() => {
                        // A gateway keeps listening while it is off the
                        // air: answering 504 is how it is off the air.
                        if !*is_up.borrow() && !form.gateway {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        taken.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let open = Connection(Arc::clone(&open));
                        let body = Arc::clone(&body);
                        let served = Arc::clone(&fed);
                        let is_up = is_up.clone();
                        let retire = form.retire_after_probe.then(|| retire_on.clone());
                        let form = form.clone();
                        conns.spawn(async move {
                            let _open = open;
                            serve_outage_connection(
                                sock,
                                body,
                                form,
                                served,
                                stretch,
                                is_up,
                                retire,
                            )
                            .await;
                        });
                    }
                }
            }
            // Off the air: no listener (every connection is refused from
            // here on), and the responses in flight are dealt with as
            // the takedown says — each connection does that on its own
            // when it sees the origin go; one stuck in a write to a
            // client that stopped reading is not waited for.
            drop(listener);
            if form.takedown == Takedown::Close {
                conns.abort_all();
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while conns.join_next().await.is_some() {}
            })
            .await;
            conns.abort_all();
            while conns.join_next().await.is_some() {}
            while !*is_up.borrow_and_update() {
                if is_up.changed().await.is_err() {
                    return;
                }
            }
            stretch += 1;
        }
    });
    OutageOrigin {
        addr,
        accepts,
        in_flight,
        served,
        up,
    }
}

impl OutageOrigin {
    fn url(&self) -> String {
        self.url_as("f.bin")
    }

    /// The same origin under another file name (two tasks of one batch
    /// group must not write one file).
    fn url_as(&self, name: &str) -> String {
        format!("http://{}/{name}", self.addr)
    }

    fn set_up(&self, up: bool) {
        let _ = self.up.send(up);
    }

    /// Connections open at the moment.
    fn in_flight(&self) -> usize {
        self.in_flight.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Waits until connections to the origin are refused (`up` = false) or
/// taken again (`up` = true).
async fn wait_origin(origin: &OutageOrigin, up: bool) {
    for _ in 0..500 {
        let connected = tokio::net::TcpStream::connect(origin.addr).await.is_ok();
        if connected == up {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the origin at {} did not come {}",
        origin.addr,
        if up { "up" } else { "down" }
    );
}

async fn take_down(origins: &[OutageOrigin]) {
    for origin in origins {
        origin.set_up(false);
    }
    for origin in origins {
        wait_origin(origin, false).await;
    }
}

async fn bring_up(origins: &[OutageOrigin]) {
    for origin in origins {
        origin.set_up(true);
    }
    for origin in origins {
        wait_origin(origin, true).await;
    }
}

/// Bytes the origins handed out in the stretches of uptime from
/// `stretch` on.
fn served_since(origins: &[OutageOrigin], stretch: u64) -> u64 {
    origins
        .iter()
        .map(|o| {
            o.served
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|(s, _)| *s >= stretch)
                .map(|(_, n)| n)
                .sum::<u64>()
        })
        .sum()
}

fn outage_body(len: usize) -> Arc<Vec<u8>> {
    Arc::new(
        (0..len)
            .map(|i| (i.wrapping_mul(31).wrapping_add(i / 7) % 251) as u8)
            .collect(),
    )
}

/// The settle window of the outage waits (the wait after an outage is
/// capped at the backoff ceiling; a download of the rest comes on top).
const SETTLE_WINDOW: Duration = Duration::from_secs(30);

/// Poll until the condition holds, within `budget` (a step whose work
/// grows with the task's payload can ask for more than
/// [`SETTLE_WINDOW`]).
async fn settle_until_within(budget: Duration, mut f: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + budget;
    loop {
        if f().await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "condition not reached within {} seconds",
            budget.as_secs()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Poll until the condition holds, for up to thirty seconds.
async fn settle_until(f: impl AsyncFnMut() -> bool) {
    settle_until_within(SETTLE_WINDOW, f).await;
}

async fn add_task(
    handle: &SessionHandle,
    dir: &std::path::Path,
    uris: Vec<String>,
    extra: &[(&str, String)],
) -> Gid {
    let mut options = BTreeMap::from([("dir".to_string(), dir.display().to_string())]);
    options.extend(extra.iter().map(|(k, v)| (k.to_string(), v.clone())));
    gid_of(
        &call(
            handle,
            SessionCommand::AddUri {
                uris,
                options,
                position: None,
            },
        )
        .await,
    )
}

/// What `tellStatus` says of an HTTP task's connections and sources.
async fn http_face(handle: &SessionHandle, gid: &Gid) -> (u64, Vec<HttpSourceState>) {
    match call(
        handle,
        SessionCommand::TellStatus {
            gid: gid.to_string(),
            keys: vec![],
        },
    )
    .await
    {
        Ok(CommandReply::TorrentStatus(v)) => v
            .http
            .map(|http| {
                (
                    http.connections,
                    http.sources.into_iter().map(|s| s.state).collect(),
                )
            })
            .unwrap_or_default(),
        other => panic!("expected TorrentStatus reply, got {other:?}"),
    }
}

/// Where a task is, and its status there.
async fn where_is(handle: &SessionHandle, gid: &Gid) -> Option<StatusKind> {
    for list in [
        SessionCommand::TellActive { keys: vec![] },
        SessionCommand::TellWaiting {
            offset: 0,
            num: u32::MAX,
            keys: vec![],
        },
        SessionCommand::TellStopped {
            offset: 0,
            num: u32::MAX,
            keys: vec![],
        },
    ] {
        if let Some(v) = status_list(&call(handle, list).await)
            .into_iter()
            .find(|v| v.gid == *gid)
        {
            return Some(v.status);
        }
    }
    None
}

/// The stopped entry of a task (its error message lives there).
async fn stopped_view(handle: &SessionHandle, gid: &Gid) -> TorrentStatusView {
    status_list(
        &call(
            handle,
            SessionCommand::TellStopped {
                offset: 0,
                num: u32::MAX,
                keys: vec![],
            },
        )
        .await,
    )
    .into_iter()
    .find(|v| v.gid == *gid)
    .unwrap_or_else(|| panic!("the task is not stopped"))
}

async fn wait_stopped(handle: &SessionHandle, gid: &Gid) -> TorrentStatusView {
    settle_until(async || {
        status_list(
            &call(
                handle,
                SessionCommand::TellStopped {
                    offset: 0,
                    num: u32::MAX,
                    keys: vec![],
                },
            )
            .await,
        )
        .iter()
        .any(|v| v.gid == *gid)
    })
    .await;
    stopped_view(handle, gid).await
}

async fn completed_length(handle: &SessionHandle, gid: &Gid) -> u64 {
    match call(
        handle,
        SessionCommand::TellStatus {
            gid: gid.to_string(),
            keys: vec![],
        },
    )
    .await
    {
        Ok(CommandReply::TorrentStatus(v)) => v.completed_length,
        other => panic!("expected TorrentStatus reply, got {other:?}"),
    }
}

async fn wait_published(path: &std::path::Path, len: usize) {
    wait_published_within(path, len, SETTLE_WINDOW).await;
}

/// The same wait within `budget` (a payload-sized wait).
async fn wait_published_within(path: &std::path::Path, len: usize, budget: Duration) {
    settle_until_within(budget, async || {
        std::fs::metadata(path)
            .map(|m| m.len() == len as u64)
            .unwrap_or(false)
    })
    .await;
}

fn assert_file_is(path: &std::path::Path, body: &[u8], what: &str) {
    let got = std::fs::read(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    assert!(
        got == body,
        "{what}: the published file is not the origin's"
    );
}

async fn end_session(
    handle: SessionHandle,
    join: tokio::task::JoinHandle<()>,
    dir: &std::path::Path,
) {
    handle.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// The outage of the mid-download tests: three seconds. Before the
/// wait the task reached `error` 0.02-1.5s into one; this leaves a
/// margin over that for a loaded machine, and is past the point at
/// which the waits reach their ceiling.
const OUTAGE: Duration = Duration::from_secs(3);
/// The post-outage settle budget of the default-connection-count test,
/// derived from its payload: the origins serve 32 KiB per 10 ms per
/// connection, and with the machine idle the slower mode (static,
/// three connections per source on two sources) transfers the
/// 104 MiB in 9.7 s. The payload stays a round size above the premise
/// floor rather than shrinking to it: the segment count is
/// min(split, max(total / min_split_size, 1)), so five default
/// segments stand from exactly 5 x 20 MiB. The CI runners that ran
/// this step out of the default window were past thirty seconds,
/// three measured transfers, on the way into the suite; ten measured
/// transfers is the room this budget gives, and an engine that has
/// genuinely stalled still runs into it.
const DEFAULT_COUNT_SETTLE: Duration = Duration::from_secs(100);
const MIB: u64 = 1024 * 1024;
/// What a cutting origin sends of a data response before it closes.
const CUT_AFTER: usize = 64 * 1024;

/// A segmented task must outlive a network outage, on both schedulers
/// and with one or two sources. The origins go off the air in the
/// middle of the download and come back: the task is still active
/// meanwhile, then finishes from where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_waits_out_an_outage_and_resumes() {
    for (mode, sources) in [("dynamic", 1), ("static", 1), ("dynamic", 2), ("static", 2)] {
        let what = format!("{mode}, {sources} source(s)");
        let body = outage_body(24 * 1024 * 1024);
        let mut origins = Vec::new();
        for _ in 0..sources {
            origins.push(
                spawn_outage_origin(
                    Arc::clone(&body),
                    OriginShape::Range,
                    64 * 1024,
                    Duration::from_millis(8),
                )
                .await,
            );
        }
        let (handle, join) = SessionActor::spawn();
        let dir = temp_dir("http-outage-mid");
        let gid = add_task(
            &handle,
            &dir,
            origins.iter().map(|o| o.url()).collect(),
            &[
                ("http-scheduler", mode.to_string()),
                ("split", "2".to_string()),
                ("max-connection-per-server", "2".to_string()),
            ],
        )
        .await;
        settle_until(async || served_since(&origins, 0) >= 6 * MIB).await;
        take_down(&origins).await;
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&handle, &gid).await,
            Some(StatusKind::Active),
            "{what}: the task must not fail while the network is down"
        );
        let kept = completed_length(&handle, &gid).await;
        bring_up(&origins).await;
        let out = dir.join("f.bin");
        wait_published(&out, body.len()).await;
        assert_file_is(&out, &body, &what);
        // The file is out a moment before the task's status turns.
        settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
        assert!(kept > 0, "{what}: nothing had been recorded at the outage");
        // The default scheduler picks the rest up from the byte it had
        // reached. (The static one fetches an extent again from its
        // start after any failure; that is its own granularity.)
        let resumed = served_since(&origins, 1);
        if mode == "dynamic" {
            // The rest, and no more than what was in flight at the cut
            // on top (a block half written is fetched again).
            assert!(
                resumed > 0 && resumed + kept <= body.len() as u64 + 4 * MIB,
                "{what}: {} bytes fetched after the outage for the {} left \
                 ({} had been recorded)",
                resumed,
                body.len() as u64 - kept,
                kept
            );
        }
        end_session(handle, join, &dir).await;
    }
}

/// The per-source states `tellStatus` reports for a task.
async fn source_states(handle: &SessionHandle, gid: &Gid) -> Vec<HttpSourceState> {
    match call(
        handle,
        SessionCommand::TellStatus {
            gid: gid.to_string(),
            keys: vec![],
        },
    )
    .await
    {
        Ok(CommandReply::TorrentStatus(v)) => v
            .http
            .map(|http| http.sources.into_iter().map(|s| s.state).collect())
            .unwrap_or_default(),
        other => panic!("expected TorrentStatus reply, got {other:?}"),
    }
}

/// The same outage with the default options, which is how a task runs
/// unless someone says otherwise - several connections per source. At
/// the start of the outage every one of them fails: its response began,
/// and was then cut. Those failures say nothing yet about the sources -
/// the network did it - and must not be booked against them at once.
/// On the default scheduler five connections of a source fail together,
/// and five booked failures remove it: every source went in the first
/// second or two. The static scheduler spreads its five default segments
/// over the two sources, three to one at most: booked at once, that is
/// a demotion each time a network blips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_waits_out_an_outage_with_the_default_connection_count() {
    for (mode, connections) in [("dynamic", 5usize), ("static", 3)] {
        let what = format!("{mode}, 2 sources, default options");
        // Large enough for the default split to make five segments, of
        // twenty mebibytes each.
        let task = start_outage_task(
            "default",
            104 * 1024 * 1024,
            OriginShape::Range,
            2,
            &[("http-scheduler", mode.to_string())],
            0,
        )
        .await;
        // The premise: that many connections in flight on every source
        // when the outage begins.
        settle_until(async || task.origins.iter().all(|o| o.in_flight() >= connections)).await;
        take_down(&task.origins).await;
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&task.handle, &task.gid).await,
            Some(StatusKind::Active),
            "{what}: the task must not fail while the network is down"
        );
        let states = source_states(&task.handle, &task.gid).await;
        assert_eq!(states.len(), 2, "{what}");
        // Neither demoted nor removed (`Waiting`: the source's requests
        // are going unanswered, which is booked nowhere).
        assert!(
            states
                .iter()
                .all(|s| matches!(s, HttpSourceState::Active | HttpSourceState::Waiting)),
            "{what}: the cuts at the start of the outage were booked against the sources: {states:?}"
        );
        bring_up(&task.origins).await;
        let out = task.dir.join("f.bin");
        // The rest of the 104 MiB transfer is the long step of this
        // test, and on a loaded runner it outgrows the default window
        // (see DEFAULT_COUNT_SETTLE).
        wait_published_within(&out, task.body.len(), DEFAULT_COUNT_SETTLE).await;
        assert_file_is(&out, &task.body, &what);
        settle_until_within(DEFAULT_COUNT_SETTLE, async || {
            where_is(&task.handle, &task.gid).await == Some(StatusKind::Complete)
        })
        .await;
        end_session(task.handle, task.join, &task.dir).await;
    }
}

/// The other side of the held cut. A source whose every response begins
/// and then fails before it delivers anything is failing, not the
/// victim of an outage: a failure is booked against it for every window
/// of two seconds that it goes on, and the ledger removes it after
/// five. A task whose sources all do that ends as an error in good time
/// instead of asking forever. (The default scheduler only: a static
/// worker counts every cut against its own failure cap, and a task
/// with one source has no ledger.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_ends_when_its_sources_deliver_nothing() {
    let task = start_outage_task(
        "nothing",
        24 * 1024 * 1024,
        OriginShape::HeadOnly,
        2,
        &[("http-scheduler", "dynamic".to_string())],
        0,
    )
    .await;
    let stopped = wait_stopped(&task.handle, &task.gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    let message = stopped.error_message.as_deref().unwrap_or("");
    assert!(
        !message.contains("no answer from the network"),
        "a source that answers and delivers nothing is the source's failure: {message}"
    );
    // Held, then booked one window at a time: not at once, and not one
    // failure per cut.
    assert!(
        task.cut.elapsed() >= 4 * CUT_WINDOW,
        "the sources were removed {:?} into a stretch of cuts",
        task.cut.elapsed()
    );
    assert!(!task.dir.join("f.bin").exists(), "nothing is published");
    end_session(task.handle, task.join, &task.dir).await;
}

/// How long a source must go on failing after its response began
/// before one failure is booked against it
/// (`taiji_http::coordinator::CUT_WINDOW`).
const CUT_WINDOW: Duration = Duration::from_millis(2000);

/// A source that is cut only after it has delivered something goes on
/// being asked. The cuts are held like any other, and every extent that
/// completes clears what its source had cut; so a task whose sources
/// deliver, are cut, deliver, are cut, still finishes. Booked at once,
/// the cuts removed both sources inside the first second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_finishes_from_sources_that_cut_what_they_deliver() {
    let task = start_outage_task(
        "truncating",
        24 * 1024 * 1024,
        OriginShape::Truncate,
        2,
        &[("http-scheduler", "dynamic".to_string())],
        0,
    )
    .await;
    let out = task.dir.join("f.bin");
    wait_published(&out, task.body.len()).await;
    assert_file_is(&out, &task.body, "sources that cut what they deliver");
    settle_until(async || where_is(&task.handle, &task.gid).await == Some(StatusKind::Complete))
        .await;
    end_session(task.handle, task.join, &task.dir).await;
}

/// The same outage without a host reporting the network change: the
/// task comes back by itself, within the wait ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_comes_back_from_an_outage_on_its_own() {
    let body = outage_body(12 * 1024 * 1024);
    let origins = [spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        64 * 1024,
        Duration::from_millis(8),
    )
    .await];
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-alone");
    let gid = add_task(&handle, &dir, vec![origins[0].url()], &[]).await;
    settle_until(async || served_since(&origins, 0) >= 4 * MIB).await;
    take_down(&origins).await;
    // Long enough for the waits to reach their ceiling.
    tokio::time::sleep(OUTAGE + Duration::from_secs(1)).await;
    assert_eq!(where_is(&handle, &gid).await, Some(StatusKind::Active));
    bring_up(&origins).await;
    let out = dir.join("f.bin");
    let back = Instant::now();
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "one source");
    // The ceiling is two seconds (a quarter of fuzz on top); the rest
    // of the body is a moment's work.
    assert!(
        back.elapsed() < Duration::from_secs(4),
        "the task took {:?} to notice the network was back",
        back.elapsed()
    );
    end_session(handle, join, &dir).await;
}

/// A network change reported by the host (`taiji.notifyNetworkChange`)
/// makes a waiting task ask again at once instead of at the end of its
/// wait. One connection, so the waits are known: by two seconds into
/// the outage the worker is in a wait of 1.6s at least that nothing
/// but the change ends before 3.05s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reported_network_change_wakes_a_waiting_task() {
    let body = outage_body(12 * 1024 * 1024);
    let origins = [spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        64 * 1024,
        Duration::from_millis(8),
    )
    .await];
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-notify");
    let gid = add_task(
        &handle,
        &dir,
        vec![origins[0].url()],
        &[
            ("http-scheduler", "static".to_string()),
            ("split", "1".to_string()),
            ("max-connection-per-server", "1".to_string()),
        ],
    )
    .await;
    settle_until(async || served_since(&origins, 0) >= 10 * MIB).await;
    take_down(&origins).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(where_is(&handle, &gid).await, Some(StatusKind::Active));
    bring_up(&origins).await;
    let before = origins[0].accepts.load(std::sync::atomic::Ordering::SeqCst);
    call(&handle, SessionCommand::NotifyNetworkChange)
        .await
        .unwrap_or_else(|e| panic!("notify: {e}"));
    // Half a second: less than the second the wait had at the very
    // least, more than a task needs to connect.
    let asked = async {
        while origins[0].accepts.load(std::sync::atomic::Ordering::SeqCst) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_millis(500), asked)
        .await
        .unwrap_or_else(|_| panic!("the task did not ask again once the change was reported"));
    let out = dir.join("f.bin");
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "one connection");
    end_session(handle, join, &dir).await;
}

/// The network is down when the task starts: the probe gets no answer,
/// and the task waits for the network instead of failing. It begins
/// with the first byte once the origin is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_waits_for_the_network_before_the_first_byte() {
    let body = outage_body(8 * 1024 * 1024);
    let origins = [spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        64 * 1024,
        Duration::from_millis(2),
    )
    .await];
    take_down(&origins).await;
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-probe");
    let gid = add_task(&handle, &dir, vec![origins[0].url()], &[]).await;
    tokio::time::sleep(OUTAGE).await;
    assert_eq!(
        where_is(&handle, &gid).await,
        Some(StatusKind::Active),
        "a probe that gets no answer must not fail the task"
    );
    assert_eq!(served_since(&origins, 0), 0);
    bring_up(&origins).await;
    let out = dir.join("f.bin");
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "probe during an outage");
    end_session(handle, join, &dir).await;
}

/// The static scheduler has no ledger to hold cuts with, and its
/// workers count every failure - a cut, with bytes or without - against
/// their own failure cap: a source that answers and then cuts its
/// responses still ends a static task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_static_task_fails_when_its_source_cuts_its_responses() {
    let task = start_outage_task(
        "static-cut",
        12 * 1024 * 1024,
        OriginShape::Truncate,
        1,
        &[
            ("http-scheduler", "static".to_string()),
            ("split", "2".to_string()),
            ("max-connection-per-server", "2".to_string()),
        ],
        0,
    )
    .await;
    let stopped = wait_stopped(&task.handle, &task.gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    let message = stopped.error_message.as_deref().unwrap_or("");
    assert!(
        !message.contains("no answer from the network"),
        "a cutting source is the source's failure, not the network's: {message}"
    );
    assert!(!task.dir.join("f.bin").exists(), "nothing is published");
    end_session(task.handle, task.join, &task.dir).await;
}

/// The probe phase gives up on the same clock: the network is down
/// when the task starts and stays down, and with the patience at two
/// seconds the task ends then, with the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_gives_up_before_the_first_byte_when_its_offline_wait_runs_out() {
    let origins = [spawn_outage_origin(
        Arc::clone(&outage_body(1024 * 1024)),
        OriginShape::Range,
        64 * 1024,
        Duration::from_millis(2),
    )
    .await];
    take_down(&origins).await;
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-probe-patience");
    let started = Instant::now();
    let gid = add_task(
        &handle,
        &dir,
        vec![origins[0].url()],
        &[("http-offline-wait", "2".to_string())],
    )
    .await;
    let stopped = wait_stopped(&handle, &gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "the task gave up {:?} after it started",
        started.elapsed()
    );
    assert_gave_up(&stopped, "the probe phase");
    assert_eq!(served_since(&origins, 0), 0);
    end_session(handle, join, &dir).await;
}

/// The task ended because the network stayed silent for its patience,
/// and says so.
fn assert_gave_up(stopped: &TorrentStatusView, what: &str) {
    let message = stopped
        .error_message
        .as_deref()
        .unwrap_or_else(|| panic!("{what}: the reason is reported"));
    assert!(
        message.contains("no answer from the network for")
            && message.contains("gave up: --http-offline-wait 2s"),
        "{what}: {message}"
    );
    // The same engine code on every path - the network's, rendered by
    // the RPC layer as aria2's network problem - not a collapse into
    // "unknown".
    assert_network_failure(stopped, what);
}

/// The task's engine failure is the network's own code: what the RPC
/// layer renders as aria2's network problem.
fn assert_network_failure(stopped: &TorrentStatusView, what: &str) {
    let failure = stopped
        .error_engine
        .as_ref()
        .unwrap_or_else(|| panic!("{what}: the failure is structured"));
    assert_eq!(
        (failure.code.as_str(), failure.kind),
        (
            "taiji.http.transport",
            crate::session::EngineFailureKind::Bare
        ),
        "{what}: {}",
        stopped.error_message.as_deref().unwrap_or("")
    );
}

/// An origin that answers 404 to everything, the probe included.
async fn spawn_404_origin() -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut piece = [0u8; 4096];
                let _ = sock.read(&mut piece).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    addr
}

/// A source that answers — even with a failure — next to one that does
/// not: the network reaches a source, so what is left is the sources'
/// failure. The task fails on it as before and does not wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_fails_promptly_when_a_source_answers_next_to_a_silent_one() {
    let answering = spawn_404_origin().await;
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-mixed");
    let gid = add_task(
        &handle,
        &dir,
        vec![
            "http://127.0.0.1:1/f.bin".to_string(),
            format!("http://{answering}/f.bin"),
        ],
        &[],
    )
    .await;
    let stopped = wait_stopped(&handle, &gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    assert!(
        stopped
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("probe merge failed")),
        "the sources' failure, not a wait: {:?}",
        stopped.error_message
    );
    end_session(handle, join, &dir).await;
}

/// A task on `sources` origins, started and left alone once the origins
/// have handed out `served` bytes.
struct OutageTask {
    body: Arc<Vec<u8>>,
    origins: Vec<OutageOrigin>,
    handle: SessionHandle,
    join: tokio::task::JoinHandle<()>,
    dir: std::path::PathBuf,
    gid: Gid,
    /// When the origins began answering: the zero of the outage clocks.
    cut: Instant,
}

/// Starts a task of `len` bytes on `sources` origins of `shape`, with
/// `extra` options on top of `dir`, and waits until `served` bytes have
/// been handed out.
#[allow(
    clippy::too_many_arguments,
    reason = "the scenario is spelled out once for every test that shares it"
)]
async fn start_outage_task(
    tag: &str,
    len: usize,
    shape: OriginShape,
    sources: usize,
    extra: &[(&str, String)],
    served: u64,
) -> OutageTask {
    let body = outage_body(len);
    let mut origins = Vec::new();
    for _ in 0..sources {
        origins.push(
            spawn_outage_origin(
                Arc::clone(&body),
                shape,
                32 * 1024,
                Duration::from_millis(10),
            )
            .await,
        );
    }
    let cut = Instant::now();
    let (handle, join) = SessionActor::spawn();
    // One directory per task: tests run in parallel and each removes
    // its own.
    static STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = STARTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = temp_dir(&format!("http-outage-{tag}-{n}"));
    let gid = add_task(
        &handle,
        &dir,
        origins.iter().map(|o| o.url()).collect(),
        extra,
    )
    .await;
    settle_until(async || served_since(&origins, 0) >= served).await;
    OutageTask {
        body,
        origins,
        handle,
        join,
        dir,
        gid,
        cut,
    }
}

/// The options that put a task on the small-file path: two ranges.
fn small<'s>(extra: &[(&'s str, String)]) -> Vec<(&'s str, String)> {
    let mut options = vec![("split", "2".to_string())];
    options.extend(extra.iter().cloned());
    options
}

/// The small-file path (parallel ranges, no bitmap): the same outage,
/// the same outcome. One source puts the task's ranges in a shared
/// queue; two put each range on its own source. Both must hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_small_task_waits_out_an_outage() {
    for sources in [1, 2] {
        let what = format!("{sources} source(s)");
        let task = start_outage_task(
            "small",
            6 * 1024 * 1024,
            OriginShape::Range,
            sources,
            &small(&[]),
            2 * MIB,
        )
        .await;
        take_down(&task.origins).await;
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&task.handle, &task.gid).await,
            Some(StatusKind::Active),
            "{what}: the small-file path must not fail while the network is down"
        );
        bring_up(&task.origins).await;
        let out = task.dir.join("f.bin");
        wait_published(&out, task.body.len()).await;
        assert_file_is(&out, &task.body, &what);
        end_session(task.handle, task.join, &task.dir).await;
    }
}

/// The small-file paths give up on the same clock as the rest of the
/// task. With the patience at two seconds, sources that stay silent end
/// the task then, with the reason: the silence is booked nowhere, and is
/// not spent against a range's retry cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_small_task_gives_up_when_its_offline_wait_runs_out() {
    for sources in [1, 2] {
        let what = format!("{sources} source(s)");
        let task = start_outage_task(
            "small-patience",
            6 * 1024 * 1024,
            OriginShape::Range,
            sources,
            &small(&[("http-offline-wait", "2".to_string())]),
            2 * MIB,
        )
        .await;
        take_down(&task.origins).await;
        let cut = Instant::now();
        let stopped = wait_stopped(&task.handle, &task.gid).await;
        assert_eq!(stopped.status, StatusKind::Error, "{what}");
        assert!(
            cut.elapsed() >= Duration::from_secs(2),
            "{what}: the task gave up {:?} into the outage",
            cut.elapsed()
        );
        assert_gave_up(&stopped, &what);
        end_session(task.handle, task.join, &task.dir).await;
    }
}

/// The other side of the wait. A source that answers and then cuts its
/// response has failed; it is not the network going silent. The failure
/// is spent against the range's retry cap, so the task ends as an error
/// in good time instead of waiting out its patience on a source that
/// will never deliver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_small_task_fails_when_its_sources_cut_their_responses() {
    // Failures a range survives before the task ends.
    const RANGE_FAILURE_CAP: u64 = 8;
    for (shape, cutting) in [
        (OriginShape::Truncate, "cut what they deliver"),
        (OriginShape::HeadOnly, "answer and deliver nothing"),
    ] {
        for sources in [1, 2] {
            let what = format!("{sources} source(s) that {cutting}");
            let task =
                start_outage_task("small-cut", 512 * 1024, shape, sources, &small(&[]), 0).await;
            let stopped = wait_stopped(&task.handle, &task.gid).await;
            assert_eq!(stopped.status, StatusKind::Error, "{what}");
            let message = stopped.error_message.as_deref().unwrap_or("");
            assert!(
                !message.contains("no answer from the network"),
                "{what}: a cutting source is the source's failure, not the network's: {message}"
            );
            // The cap was walked: every failure was another cut response.
            // (Each origin also took the task's probe.)
            let taken: u64 = task
                .origins
                .iter()
                .map(|o| o.accepts.load(std::sync::atomic::Ordering::SeqCst))
                .sum();
            assert!(
                taken >= sources as u64 + RANGE_FAILURE_CAP,
                "{what}: the origin took {taken} requests"
            );
            assert!(
                !task.dir.join("f.bin").exists(),
                "{what}: nothing is published"
            );
            end_session(task.handle, task.join, &task.dir).await;
        }
    }
}

/// The single-connection paths have no breakpoint: a stream that is cut
/// starts again from zero and finishes once the network is back. One
/// origin shape for each way a task has of knowing when the file is
/// whole: a response that carries its length, one that stands for the
/// length the probe declared but carries none of its own, and one with
/// no length anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_single_connection_stream_restarts_after_an_outage() {
    for (n, (shape, what)) in [
        (OriginShape::Single, "a response with its length"),
        (
            OriginShape::Delimited,
            "a response without a length of its own",
        ),
        (OriginShape::Eof, "no length at all"),
    ]
    .into_iter()
    .enumerate()
    {
        let body = outage_body(6 * 1024 * 1024);
        let origins = [spawn_outage_origin(
            Arc::clone(&body),
            shape,
            64 * 1024,
            Duration::from_millis(8),
        )
        .await];
        let (handle, join) = SessionActor::spawn();
        let dir = temp_dir(&format!("http-outage-stream-{n}"));
        let gid = add_task(&handle, &dir, vec![origins[0].url()], &[]).await;
        settle_until(async || served_since(&origins, 0) >= MIB).await;
        take_down(&origins).await;
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&handle, &gid).await,
            Some(StatusKind::Active),
            "{what}: the task must not fail while the network is down"
        );
        bring_up(&origins).await;
        let out = dir.join("f.bin");
        wait_published(&out, body.len()).await;
        assert_file_is(&out, &body, what);
        // From zero: the cut stream's bytes were thrown away, and the
        // whole body came again.
        assert_eq!(served_since(&origins, 1), body.len() as u64, "{what}");
        // The file is out a moment before the task's status turns.
        settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
        end_session(handle, join, &dir).await;
    }
}

/// A single-connection stream has no breakpoint: every outage costs
/// the whole stream and a restart from zero. They are still not what
/// spends the restart budget - the request that follows the cut gets no
/// answer, and that gives the restart back - so more outages than the
/// budget leave the task finishing. What the budget is for, a stream
/// that dies again and again while the network keeps answering, is the
/// unit test's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_single_connection_stream_survives_more_outages_than_the_restart_budget() {
    const BUDGET: u64 = 5;
    let body = outage_body(6 * 1024 * 1024);
    let origins = [spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Single,
        64 * 1024,
        Duration::from_millis(4),
    )
    .await];
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-restarts");
    let gid = add_task(&handle, &dir, vec![origins[0].url()], &[]).await;
    for outage in 0..BUDGET + 1 {
        settle_until(async || served_since(&origins, outage) >= MIB).await;
        take_down(&origins).await;
        // Long enough for the cut stream to be started again into a
        // refused connection.
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(
            where_is(&handle, &gid).await,
            Some(StatusKind::Active),
            "outage #{}: an outage is not spent against the restart budget",
            outage + 1
        );
        // Between its streams the task has no connection, and says so
        // (it is trying again every so often; the wait is what shows
        // most of the time).
        settle_until(async || {
            http_face(&handle, &gid).await == (0, vec![HttpSourceState::Waiting])
        })
        .await;
        bring_up(&origins).await;
    }
    let out = dir.join("f.bin");
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "more outages than the restart budget");
    settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
    end_session(handle, join, &dir).await;
}

/// A stream that goes silent — the connection stays open and nothing
/// comes, as on a network that drops the packets — is started again
/// too, once it has been idle for `--timeout`. One response for each
/// way of standing for its length without carrying one: the length the
/// probe declared, or none at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_stream_without_a_length_restarts_after_going_idle() {
    for (shape, what) in [
        (
            OriginShape::Delimited,
            "a response without a length of its own",
        ),
        (OriginShape::Eof, "no length at all"),
    ] {
        let body = outage_body(6 * 1024 * 1024);
        let origins = [spawn_outage_origin_as(
            Arc::clone(&body),
            shape,
            Takedown::Hold,
            64 * 1024,
            Duration::from_millis(8),
        )
        .await];
        let (handle, join) = SessionActor::spawn();
        let dir = temp_dir("http-outage-idle");
        let gid = add_task(
            &handle,
            &dir,
            vec![origins[0].url()],
            &[("timeout", "1".to_string())],
        )
        .await;
        settle_until(async || served_since(&origins, 0) >= MIB).await;
        take_down(&origins).await;
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&handle, &gid).await,
            Some(StatusKind::Active),
            "{what}: a stream that went silent must not fail the task"
        );
        bring_up(&origins).await;
        let out = dir.join("f.bin");
        wait_published(&out, body.len()).await;
        assert_file_is(&out, &body, &format!("{what}: a stream that went idle"));
        assert_eq!(served_since(&origins, 1), body.len() as u64, "{what}");
        settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
        end_session(handle, join, &dir).await;
    }
}

/// A task waits as long as `--http-offline-wait` says and no longer: a
/// source that stays silent ends the task on that clock, with the
/// reason, instead of a second in on a failure count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_gives_up_when_its_offline_wait_runs_out() {
    let body = outage_body(24 * 1024 * 1024);
    let origins = [spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        64 * 1024,
        Duration::from_millis(8),
    )
    .await];
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-patience");
    let gid = add_task(
        &handle,
        &dir,
        vec![origins[0].url()],
        &[("http-offline-wait", "2".to_string())],
    )
    .await;
    settle_until(async || served_since(&origins, 0) >= 6 * MIB).await;
    take_down(&origins).await;
    let cut = Instant::now();
    let stopped = wait_stopped(&handle, &gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    assert!(
        cut.elapsed() >= Duration::from_secs(2),
        "the task gave up {:?} into the outage",
        cut.elapsed()
    );
    let message = stopped
        .error_message
        .as_deref()
        .unwrap_or_else(|| panic!("the reason is reported"));
    assert!(
        message.contains("no answer from the network for")
            && message.contains("gave up: --http-offline-wait 2s"),
        "{message}"
    );
    end_session(handle, join, &dir).await;
}

/// Pausing a task in the middle of an outage lands it in `paused` - on
/// either scheduler, and on the small-file path with one source or two
/// - and it finishes once it is unpaused with the network back. A range
/// that stopped because of the pause must not come out of it as a
/// failure: the task would land in `error` instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_paused_during_an_outage_resumes() {
    for (n, (what, len, sources, options)) in [
        (
            "the default scheduler",
            24 * 1024 * 1024usize,
            1usize,
            vec![],
        ),
        (
            "the static scheduler",
            24 * 1024 * 1024,
            1,
            vec![("http-scheduler", "static".to_string())],
        ),
        ("a small file, one source", 6 * 1024 * 1024, 1, small(&[])),
        ("a small file, two sources", 6 * 1024 * 1024, 2, small(&[])),
    ]
    .into_iter()
    .enumerate()
    {
        let task = start_outage_task(
            &format!("pause-{n}"),
            len,
            OriginShape::Range,
            sources,
            &options,
            MIB,
        )
        .await;
        take_down(&task.origins).await;
        // The workers are in their waits by now.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let _ = call(
            &task.handle,
            SessionCommand::Pause {
                gid: task.gid.to_string(),
            },
        )
        .await;
        settle_until(async || {
            matches!(
                where_is(&task.handle, &task.gid).await,
                Some(StatusKind::Paused) | Some(StatusKind::Error) | Some(StatusKind::Complete)
            )
        })
        .await;
        assert_eq!(
            where_is(&task.handle, &task.gid).await,
            Some(StatusKind::Paused),
            "{what}: a task paused during an outage"
        );
        bring_up(&task.origins).await;
        let _ = call(
            &task.handle,
            SessionCommand::Unpause {
                gid: task.gid.to_string(),
            },
        )
        .await;
        let out = task.dir.join("f.bin");
        wait_published(&out, task.body.len()).await;
        assert_file_is(&out, &task.body, what);
        settle_until(async || {
            where_is(&task.handle, &task.gid).await == Some(StatusKind::Complete)
        })
        .await;
        end_session(task.handle, task.join, &task.dir).await;
    }
}

/// Two small tasks on one origin, one with two ranges and one with
/// eight: ten workers in one batch group, taking each other's ranges as
/// a matter of course.
struct BatchPair {
    body: Arc<Vec<u8>>,
    origins: Vec<OutageOrigin>,
    handle: SessionHandle,
    join: tokio::task::JoinHandle<()>,
    dir: std::path::PathBuf,
    /// The task with two ranges, with `extra` on top of the options
    /// that make it small.
    first: Gid,
    /// The task with eight ranges.
    second: Gid,
}

async fn start_batch_pair(tag: &str, extra: &[(&str, String)]) -> BatchPair {
    let body = outage_body(6 * 1024 * 1024);
    let origin = spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        32 * 1024,
        Duration::from_millis(10),
    )
    .await;
    let (a, b) = (origin.url_as("a.bin"), origin.url_as("b.bin"));
    let origins = vec![origin];
    let (handle, join) = SessionActor::spawn();
    static STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = STARTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = temp_dir(&format!("http-outage-{tag}-{n}"));
    let mut first_options = small(&[("max-connection-per-server", "2".to_string())]);
    first_options.extend(extra.iter().cloned());
    let first = add_task(&handle, &dir, vec![a], &first_options).await;
    let second = add_task(
        &handle,
        &dir,
        vec![b],
        &[
            ("split", "8".to_string()),
            ("max-connection-per-server", "8".to_string()),
        ],
    )
    .await;
    settle_until(async || served_since(&origins, 0) >= MIB).await;
    BatchPair {
        body,
        origins,
        handle,
        join,
        dir,
        first,
        second,
    }
}

/// Pausing one task of a batch group in the middle of an outage must
/// not take another task's ranges with it. The paused task's workers
/// are then in a wait, each holding a range - its own task's or the
/// other's; the queue is shared, and a worker that started late takes
/// what is left. A range of the other task's used to be lost with the
/// workers, and the task it belonged to waited for it forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pausing_a_batch_task_during_an_outage_does_not_strand_another() {
    let pair = start_batch_pair("batch-pause", &[]).await;
    take_down(&pair.origins).await;
    // Every worker of the group is in a wait by now.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let _ = call(
        &pair.handle,
        SessionCommand::Pause {
            gid: pair.first.to_string(),
        },
    )
    .await;
    settle_until(async || {
        matches!(
            where_is(&pair.handle, &pair.first).await,
            Some(StatusKind::Paused) | Some(StatusKind::Error)
        )
    })
    .await;
    assert_eq!(
        where_is(&pair.handle, &pair.first).await,
        Some(StatusKind::Paused)
    );
    tokio::time::sleep(OUTAGE - Duration::from_millis(700)).await;
    assert_eq!(
        where_is(&pair.handle, &pair.second).await,
        Some(StatusKind::Active),
        "the task that was not paused waits out the outage like any other"
    );
    bring_up(&pair.origins).await;
    let out = pair.dir.join("b.bin");
    wait_published(&out, pair.body.len()).await;
    assert_file_is(&out, &pair.body, "the task that was not paused");
    settle_until(async || where_is(&pair.handle, &pair.second).await == Some(StatusKind::Complete))
        .await;
    assert_eq!(
        where_is(&pair.handle, &pair.first).await,
        Some(StatusKind::Paused)
    );
    end_session(pair.handle, pair.join, &pair.dir).await;
}

/// The wait after an unanswered request belongs to the range, not to
/// the worker holding it: the range's own task's backoff, the range's
/// own task's patience. (In a batch group the queue is shared, so the
/// worker is often another task's.) The task with two ranges here
/// gives up after two seconds of silence, the other would after ten
/// minutes. The first ends with the reason - whichever worker held its
/// ranges at the time - and the second is still waiting when the
/// network returns, and finishes. Judged on a clock of its own, the
/// range was waited for forever; judged by the holding task's clock,
/// it is the other task's patience that decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stolen_range_is_waited_for_on_its_owners_clock() {
    let pair = start_batch_pair("batch-clock", &[("http-offline-wait", "2".to_string())]).await;
    take_down(&pair.origins).await;
    let stopped = wait_stopped(&pair.handle, &pair.first).await;
    assert_eq!(stopped.status, StatusKind::Error);
    assert_gave_up(&stopped, "the task with the short patience");
    assert_eq!(
        where_is(&pair.handle, &pair.second).await,
        Some(StatusKind::Active),
        "the other task's patience is its own"
    );
    bring_up(&pair.origins).await;
    let out = pair.dir.join("b.bin");
    wait_published(&out, pair.body.len()).await;
    assert_file_is(&out, &pair.body, "the patient task");
    settle_until(async || where_is(&pair.handle, &pair.second).await == Some(StatusKind::Complete))
        .await;
    assert!(
        !pair.dir.join("a.bin").exists(),
        "the task that gave up publishes nothing"
    );
    end_session(pair.handle, pair.join, &pair.dir).await;
}

/// A small task with two sources, one of which is gone by the time the
/// task asks it for data. The range that starts on that one gets no
/// answer: it waits, and then goes to the other source. It must not sit
/// on the mirror that is not there until the task's patience runs out
/// while the other source would deliver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_small_task_moves_on_from_a_mirror_that_is_gone() {
    let body = outage_body(6 * 1024 * 1024);
    // First in the list: the first range starts there.
    let gone =
        spawn_probe_retiring_origin(Arc::clone(&body), 32 * 1024, Duration::from_millis(10)).await;
    let there = spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        32 * 1024,
        Duration::from_millis(10),
    )
    .await;
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-mirror-gone");
    let gid = add_task(&handle, &dir, vec![gone.url(), there.url()], &small(&[])).await;
    // The premise: the mirror answered the task's probe, and is gone
    // from here on.
    wait_origin(&gone, false).await;
    let out = dir.join("f.bin");
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "a mirror gone after its probe");
    settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
    end_session(handle, join, &dir).await;
}

/// Two outages in one task, each shorter than its patience. The second
/// is waited for from its own beginning: the transfer between the two
/// was the network answering, and the patience starts again with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_waits_out_two_outages() {
    for (n, (what, len, options)) in [
        (
            "the default scheduler, one connection",
            24 * 1024 * 1024usize,
            vec![
                ("split", "1".to_string()),
                ("max-connection-per-server", "1".to_string()),
                ("http-offline-wait", "4".to_string()),
            ],
        ),
        (
            "the small-file path",
            6 * 1024 * 1024,
            small(&[("http-offline-wait", "4".to_string())]),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let task = start_outage_task(
            &format!("twice-{n}"),
            len,
            OriginShape::Range,
            1,
            &options,
            MIB,
        )
        .await;
        for outage in 1..=2 {
            take_down(&task.origins).await;
            tokio::time::sleep(OUTAGE - Duration::from_millis(500)).await;
            assert_eq!(
                where_is(&task.handle, &task.gid).await,
                Some(StatusKind::Active),
                "{what}: the task must not fail during outage {outage}"
            );
            if outage == 1 {
                bring_up(&task.origins).await;
                // Transferring again.
                settle_until(async || served_since(&task.origins, 1) >= MIB).await;
            }
        }
        bring_up(&task.origins).await;
        let out = task.dir.join("f.bin");
        wait_published(&out, task.body.len()).await;
        assert_file_is(&out, &task.body, what);
        settle_until(async || {
            where_is(&task.handle, &task.gid).await == Some(StatusKind::Complete)
        })
        .await;
        end_session(task.handle, task.join, &task.dir).await;
    }
}

/// The status an origin standing in for a proxy answers a request
/// with; `None` = it did not answer.
async fn gateway_status(origin: &OutageOrigin) -> Option<u16> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut sock = tokio::net::TcpStream::connect(origin.addr).await.ok()?;
    sock.write_all(
        b"GET http://behind-the-proxy.invalid/f.bin HTTP/1.1\r\nHost: \
                    behind-the-proxy.invalid\r\n\r\n",
    )
    .await
    .ok()?;
    let mut head = [0u8; 12];
    sock.read_exact(&mut head).await.ok()?;
    std::str::from_utf8(&head)
        .ok()?
        .trim_start_matches("HTTP/1.1 ")
        .trim()
        .parse()
        .ok()
}

/// A task reaches its source through a proxy, and the proxy's own link
/// goes down. The proxy is still there and answers every request the
/// only way it can, with a 504: it could not reach the source. Every
/// source fails the same way at once, which is what an outage looks
/// like, and the task waits it out - once in the middle of a download,
/// once before the first byte, where it is the probe that is answered
/// with a 504. Booked as the source's failure, the task ended within a
/// second or two, and a probe so answered failed it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_waits_out_an_outage_behind_a_proxy() {
    for during in ["the download", "the probe"] {
        let what = format!("the link drops behind a proxy during {during}");
        let body = outage_body(if during == "the download" {
            64 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        });
        let proxy =
            spawn_gateway_origin(Arc::clone(&body), 32 * 1024, Duration::from_millis(10)).await;
        let origins = [proxy];
        let (handle, join) = SessionActor::spawn();
        let dir = temp_dir("http-outage-proxy");
        if during == "the probe" {
            origins[0].set_up(false);
            settle_until(async || gateway_status(&origins[0]).await == Some(504)).await;
        }
        let gid = add_task(
            &handle,
            &dir,
            vec!["http://behind-the-proxy.invalid/f.bin".to_string()],
            &[("all-proxy", format!("http://{}", origins[0].addr))],
        )
        .await;
        if during == "the download" {
            settle_until(async || served_since(&origins, 0) >= 8 * MIB).await;
            origins[0].set_up(false);
            // Off the air: every request is answered with a 504 from here
            // on (the probe's shape is what the helper asks for).
            settle_until(async || gateway_status(&origins[0]).await == Some(504)).await;
        }
        tokio::time::sleep(OUTAGE).await;
        assert_eq!(
            where_is(&handle, &gid).await,
            Some(StatusKind::Active),
            "{what}: the task must not fail while the proxy cannot reach its source"
        );
        origins[0].set_up(true);
        settle_until(async || gateway_status(&origins[0]).await == Some(200)).await;
        let out = dir.join("f.bin");
        wait_published(&out, body.len()).await;
        assert_file_is(&out, &body, &what);
        settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
        end_session(handle, join, &dir).await;
    }
}

/// A source that is never silent for long and never delivers
/// either - one request answered with a head and cut, the next not
/// answered at all - was never booked: the cut was held, the silence
/// ended the stretch, and the task stayed active at nothing for good.
/// The patience bounds that as it bounds silence: no byte of the file
/// for as long, and the task ends with the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_task_gives_up_when_nothing_ever_arrives() {
    let body = outage_body(6 * 1024 * 1024);
    let origins = [
        spawn_alternating_origin(Arc::clone(&body)).await,
        spawn_alternating_origin(Arc::clone(&body)).await,
    ];
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-nothing");
    let gid = add_task(
        &handle,
        &dir,
        vec![origins[0].url(), origins[1].url()],
        &[("http-offline-wait", "2".to_string())],
    )
    .await;
    let stopped = wait_stopped(&handle, &gid).await;
    assert_eq!(stopped.status, StatusKind::Error);
    let message = stopped.error_message.as_deref().unwrap_or("");
    assert!(
        message.contains("no byte of the file has arrived for")
            && message.contains("gave up: --http-offline-wait 2s"),
        "{message}"
    );
    assert_network_failure(&stopped, "a source that only cuts");
    assert!(!dir.join("f.bin").exists(), "nothing is published");
    end_session(handle, join, &dir).await;
}

/// A mirror that is gone keeps asking and getting no answer, while the
/// other source is still writing a range that takes longer than the
/// patience. The task must not give up: data is coming in. Only the
/// first byte of a fetch was an answer, and that silence ran its full
/// length.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_does_not_give_up_while_data_is_flowing() {
    let body = outage_body(6 * 1024 * 1024);
    let gone =
        spawn_probe_retiring_origin(Arc::clone(&body), 32 * 1024, Duration::from_millis(10)).await;
    // No range of it starts or ends within the patience.
    let slow = spawn_outage_origin(
        Arc::clone(&body),
        OriginShape::Range,
        16 * 1024,
        Duration::from_millis(40),
    )
    .await;
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-flowing");
    let gid = add_task(
        &handle,
        &dir,
        vec![gone.url(), slow.url()],
        &[("http-offline-wait", "1".to_string())],
    )
    .await;
    let out = dir.join("f.bin");
    wait_published(&out, body.len()).await;
    assert_file_is(&out, &body, "data flowing next to a mirror that is gone");
    settle_until(async || where_is(&handle, &gid).await == Some(StatusKind::Complete)).await;
    end_session(handle, join, &dir).await;
}

/// How long a task whose name has never resolved asks for it when it
/// has a patience to speak of (`taiji_http::network::FIRST_NAME_WAIT`).
const FIRST_NAME_WAIT: Duration = Duration::from_secs(10);

/// `--http-offline-wait=0` means what it says. A name that does not
/// resolve is the case cut short otherwise when the task never heard it
/// resolve; with no patience at all the task keeps asking for as long
/// as it is told nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_offline_wait_zero_never_gives_up() {
    let (handle, join) = SessionActor::spawn();
    let dir = temp_dir("http-outage-zero");
    let gid = add_task(
        &handle,
        &dir,
        vec!["http://offline-wait-zero.invalid/f.bin".to_string()],
        &[("http-offline-wait", "0".to_string())],
    )
    .await;
    // Well past the first-name wait, and past the backoff that follows
    // it: the next request after one that has run out of its wait comes
    // up to one backoff later.
    tokio::time::sleep(FIRST_NAME_WAIT + Duration::from_secs(6)).await;
    assert_eq!(
        where_is(&handle, &gid).await,
        Some(StatusKind::Active),
        "with no patience the task never gives up, on a name that does not resolve either"
    );
    end_session(handle, join, &dir).await;
}

/// A failed task that is retried keeps its mirrors. The retry used to
/// rebuild the task from the row's url alone, so a multi-source task
/// came back with one source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_task_keeps_its_mirrors() {
    let body: Arc<Vec<u8>> = Arc::new((0..24 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect());
    let a = spawn_drifting_origin(Arc::clone(&body), 404).await;
    let b = spawn_drifting_origin(Arc::clone(&body), 404).await;
    let dir = temp_dir("http-retry-mirrors");
    let db = tmp_db("http-retry-mirrors");
    let (persist, writer) = ok(TestPersistWriter::spawn(db.clone()).await, "spawn writer");
    let global = GlobalOptions {
        dir: dir.clone(),
        ..Default::default()
    };
    let (handle, join) = SessionActor::spawn_with_persist(SessionOptions { global }, Some(persist));
    let gid = add_task(&handle, &dir, vec![a.url("f.bin"), b.url("f.bin")], &[]).await;
    settle_until(async || {
        status_list(
            &call(
                &handle,
                SessionCommand::TellStopped {
                    offset: 0,
                    num: u32::MAX,
                    keys: vec![],
                },
            )
            .await,
        )
        .iter()
        .any(|v| v.gid == gid && v.status == StatusKind::Error)
    })
    .await;
    let (first, second) = (a.data_request_count(), b.data_request_count());
    assert!(
        first > 0 && second > 0,
        "both sources are tried: {first} + {second}"
    );
    match call(
        &handle,
        SessionCommand::Unpause {
            gid: gid.to_string(),
        },
    )
    .await
    {
        Ok(CommandReply::Gid(g)) => assert_eq!(g, gid),
        other => panic!("a failed task must be unpausable for a retry, got {other:?}"),
    }
    settle_until(async || {
        status_list(
            &call(
                &handle,
                SessionCommand::TellStopped {
                    offset: 0,
                    num: u32::MAX,
                    keys: vec![],
                },
            )
            .await,
        )
        .iter()
        .any(|v| v.gid == gid && v.status == StatusKind::Error)
    })
    .await;
    assert!(
        a.data_request_count() > first && b.data_request_count() > second,
        "the retry must use both sources again: {} -> {}, {} -> {}",
        first,
        a.data_request_count(),
        second,
        b.data_request_count()
    );
    end_session(handle, join, &dir).await;
    drop(writer);
    let _ = std::fs::remove_file(&db);
}
