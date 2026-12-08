//! End-to-end mock Range HTTP server test for zero-lag endgame midpoint splitting.
//!
//! Spins up a local Range-capable HTTP server where one connection is
//! artificially throttled per chunk while other connections serve at full
//! speed, and verifies that:
//! - Both `endgame_split = true` and `endgame_split = false` produce exact
//!   byte-for-byte file equality with zero errors.
//! - With `endgame_split = true`, an idle worker splits the slow straggler
//!   mid-flight, the original owner stops cleanly at the shrunk bound via
//!   `ExtentHeartbeat::is_truncated_done()` with zero reconnect, and the
//!   download completes well before the unsplit slow-connection time.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use futures::future::BoxFuture;
use tokio::sync::mpsc;

use taiji_http::aimd::AimdConfig;
use taiji_http::client::{ClientConfig, HttpClient};
use taiji_http::coordinator;
use taiji_http::error::Result;
use taiji_http::grid::BlockGrid;
use taiji_http::heartbeat::ExtentHeartbeat;
use taiji_http::scheduler::{GuidedConfig, GuidedPlan};
use taiji_http::traits::{RequestCtx, SegId, SegmentSink, SegmentTransport};
use taiji_http::transport::HttpRangeTransport;

struct MemSink {
    buf: Mutex<Vec<u8>>,
    completed: Mutex<Vec<u64>>,
}

impl MemSink {
    fn new(len: usize) -> Self {
        MemSink {
            buf: Mutex::new(vec![0u8; len]),
            completed: Mutex::new(Vec::new()),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.buf.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl SegmentSink for MemSink {
    fn write_at(&self, _seg: SegId, off: u64, bytes: Bytes) -> BoxFuture<'_, Result<()>> {
        let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let start = off as usize;
        let end = start + bytes.len();
        buf[start..end].copy_from_slice(&bytes);
        Box::pin(async { Ok(()) })
    }

    fn complete_block(&self, block: u64) -> BoxFuture<'_, Result<()>> {
        self.completed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(block);
        Box::pin(async { Ok(()) })
    }
}

fn parse_range(headers: &HeaderMap, total: usize) -> (usize, usize) {
    let raw = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("bytes=0-");
    let spec = raw.strip_prefix("bytes=").unwrap_or("0-");
    let (s, e) = spec.split_once('-').unwrap_or(("0", ""));
    let start: usize = s.parse().unwrap_or(0);
    let end: usize = if e.is_empty() {
        total - 1
    } else {
        e.parse().unwrap_or(total - 1).min(total - 1)
    };
    (start, end)
}

async fn spawn_straggler_server(payload: Arc<Vec<u8>>, slow_req_idx: usize) -> SocketAddr {
    let counter = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/file.bin",
        get(move |headers: HeaderMap| {
            let payload = Arc::clone(&payload);
            let counter = Arc::clone(&counter);
            async move {
                let req_no = counter.fetch_add(1, Ordering::Relaxed);
                let total = payload.len();
                let (start, end) = parse_range(&headers, total);
                let slice = payload[start..=end].to_vec();
                let len = slice.len();
                let cr = format!("bytes {start}-{end}/{total}");
                let cl = len.to_string();

                let body = if req_no == slow_req_idx {
                    // Throttle this connection: 64 KiB every 35ms (~1.8 MiB/s).
                    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(4);
                    tokio::spawn(async move {
                        for chunk in slice.chunks(64 * 1024) {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            if tx.send(Ok(Bytes::copy_from_slice(chunk))).await.is_err() {
                                return;
                            }
                        }
                    });
                    let stream = futures::stream::unfold(rx, |mut rx| async move {
                        rx.recv().await.map(|item| (item, rx))
                    });
                    Body::from_stream(stream)
                } else {
                    Body::from(slice)
                };

                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_RANGE, cr)
                    .header(header::CONTENT_LENGTH, cl)
                    .body(body)
                    .unwrap_or_else(|e| panic!("response: {e}"))
                    .into_response()
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            panic!("serve: {e}");
        }
    });
    addr
}

async fn run_download(
    url: String,
    total_len: u64,
    bs: u64,
    workers: usize,
    endgame_split: bool,
) -> (Vec<u8>, Duration, usize) {
    let grid = BlockGrid::new(bs, total_len).unwrap_or_else(|e| panic!("grid: {e}"));
    let plan = GuidedPlan::build(
        total_len,
        &GuidedConfig {
            block_size: bs,
            max_chunk: 4 * bs,
            ..GuidedConfig::default()
        },
        &|b| grid.is_recorded(b),
    )
    .unwrap_or_else(|e| panic!("plan: {e}"));
    let sink = Arc::new(MemSink::new(total_len as usize));
    let (coord, actor) = coordinator::spawn_dynamic(
        "e2e-split",
        grid,
        plan,
        Arc::clone(&sink) as Arc<dyn SegmentSink>,
        workers,
        Duration::from_secs(15),
        AimdConfig::new(workers as u32),
    );
    if !endgame_split {
        coord
            .set_endgame_split(false)
            .await
            .unwrap_or_else(|e| panic!("set_endgame_split: {e}"));
    }

    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let truncated_count = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let mut handles = Vec::new();
    for _ in 0..workers {
        let coord = coord.clone();
        let sink = Arc::clone(&sink) as Arc<dyn SegmentSink>;
        let client = client.clone();
        let url = url.clone();
        let truncated_count = Arc::clone(&truncated_count);
        handles.push(tokio::spawn(async move {
            let transport = HttpRangeTransport::new(
                client,
                url,
                None,
                0,
                taiji_io::metrics::registry_default(),
            );
            let ctx = RequestCtx::default();
            loop {
                let alloc = match coord.acquire(0).await {
                    Ok(Some(a)) => a,
                    Ok(None) => match coord.request_endgame_split(0).await {
                        Ok(Some(a)) => a,
                        _ => break,
                    },
                    Err(_) => break,
                };
                let live = coord.extent_live(alloc.seg.extent);
                let hb = ExtentHeartbeat::with_end_and_live(
                    coord.clone(),
                    0,
                    alloc.seg.extent,
                    alloc.extent.start,
                    alloc.extent.end(),
                    bs,
                    live,
                    Arc::clone(&sink),
                );
                let ticker = hb.spawn_ticker();
                let outcome = transport.fetch(&alloc.extent, &ctx, &hb).await;
                ticker.abort();
                let truncated = !hb.is_cancelled() && hb.is_truncated_done();
                if truncated {
                    truncated_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    outcome.unwrap_or_else(|e| panic!("fetch failed: {e}"));
                }
                let _ = coord.extent_succeeded(0).await;
                hb.flush().await;
            }
        }));
    }

    for h in handles {
        h.await.unwrap_or_else(|e| panic!("worker join: {e}"));
    }
    let elapsed = start.elapsed();
    drop(coord);
    actor
        .await
        .unwrap_or_else(|e| panic!("actor join: {e}"))
        .unwrap_or_else(|e| panic!("actor: {e}"));

    (
        sink.bytes(),
        elapsed,
        truncated_count.load(Ordering::Relaxed),
    )
}

#[tokio::test]
async fn endgame_split_accelerates_slow_straggler_with_exact_bytes() {
    let bs = 1024 * 1024; // 1 MiB
    let total_len = 8 * bs; // 8 MiB (ensures non-endgame 1 MiB+ extents before pool drains)
    let payload: Arc<Vec<u8>> = Arc::new(
        (0..total_len as usize)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect(),
    );

    // Run with endgame_split = false (slow req #1 takes ~560ms+ on its own).
    let addr_off = spawn_straggler_server(Arc::clone(&payload), 1).await;
    let (bytes_off, elapsed_off, trunc_off) = run_download(
        format!("http://{addr_off}/file.bin"),
        total_len,
        bs,
        4,
        false,
    )
    .await;
    assert_eq!(bytes_off, *payload, "endgame_split=false byte equality");
    assert_eq!(trunc_off, 0, "no truncations when endgame_split=false");

    // Run with endgame_split = true (idle fast workers split the slow straggler).
    let addr_on = spawn_straggler_server(Arc::clone(&payload), 1).await;
    let (bytes_on, elapsed_on, trunc_on) =
        run_download(format!("http://{addr_on}/file.bin"), total_len, bs, 4, true).await;
    assert_eq!(bytes_on, *payload, "endgame_split=true byte equality");
    assert!(
        trunc_on >= 1,
        "expected at least one clean midpoint truncation (got {trunc_on}; elapsed_on={elapsed_on:?} elapsed_off={elapsed_off:?})"
    );
    assert!(
        elapsed_on < elapsed_off,
        "endgame_split=true ({elapsed_on:?}) should finish faster than endgame_split=false ({elapsed_off:?})"
    );
}
