//! Wire-level cross-validation of the start-URL fast path
//! (`HttpRangeTransport::request_uri`): the data-plane extent fetch
//! dials the probe-converged final URL directly instead of re-walking
//! the redirect chain, so the chain's cross-endpoint credential
//! stripping never runs on its own. A cross-origin start must carry no
//! credentials — the entry site's credential headers and explicit
//! cookie pairs stay home, non-credential headers pass — exactly what a
//! cross-host 302 would have produced. Before the fix the start hop
//! stripped only the preset auth and leaked the rest to the final host.
//!
//! The mock face adds no TLS termination (same posture as
//! redirect_mock.rs); a different 127.0.0.1 port is a different origin.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde_json::{Value, json};
use taiji_http::client::{ClientConfig, HttpClient};
use taiji_http::error::HttpError;
use taiji_http::traits::{AuthScheme, Extent, NoopSink, RequestCtx, SegmentTransport};
use taiji_http::transport::HttpRangeTransport;

/// Every request the mock saw, reduced to the credential-relevant
/// header set.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Value>>>);

impl Seen {
    fn push(&self, headers: &HeaderMap) {
        let h = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        self.0
            .lock()
            .unwrap_or_else(|e| panic!("seen lock: {e}"))
            .push(json!({
                "authorization": h("authorization"),
                "proxy-authorization": h("proxy-authorization"),
                "cookie": h("cookie"),
                "x-custom": h("x-custom"),
                "range": h("range"),
            }));
    }

    fn requests(&self) -> Vec<Value> {
        self.0
            .lock()
            .unwrap_or_else(|e| panic!("seen lock: {e}"))
            .clone()
    }
}

/// A 206 answering `bytes=0-7` in full (the extent every case fetches).
async fn range_sink(State(seen): State<Seen>, headers: HeaderMap) -> Response {
    seen.push(&headers);
    (
        StatusCode::PARTIAL_CONTENT,
        [
            (header::CONTENT_RANGE, "bytes 0-7/8"),
            (header::CONTENT_LENGTH, "8"),
        ],
        vec![b'x'; 8],
    )
        .into_response()
}

/// Serve a mock on a random 127.0.0.1 port and return its address.
async fn serve(app: Router) -> SocketAddr {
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

/// The one-route mock (every request answers the extent) on a random
/// port: its address plus what it saw.
async fn spawn() -> (SocketAddr, Seen) {
    let seen = Seen::default();
    let app = Router::new()
        .route("/f.bin", get(range_sink))
        .with_state(seen.clone());
    let addr = serve(app).await;
    (addr, seen)
}

/// The entry site's full credential set: preset Basic, credential
/// headers, an explicit cookie pair, and one non-credential header.
fn authed_ctx() -> RequestCtx {
    RequestCtx {
        headers: vec![
            ("Authorization".to_string(), "Bearer topsecret".to_string()),
            ("Proxy-Authorization".to_string(), "Basic prx".to_string()),
            ("X-Custom".to_string(), "keepme".to_string()),
        ],
        cookies: vec![("sid".to_string(), "abc".to_string())],
        auth: Some(AuthScheme::Basic {
            user: "u".to_string(),
            passwd: "p".to_string(),
        }),
        ..RequestCtx::default()
    }
}

/// A start-URL transport: `entry` is the source-entry URI,
/// `request_uri` the probe-converged start.
fn transport(entry: String, request_uri: Option<String>) -> HttpRangeTransport {
    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    HttpRangeTransport::new(
        client,
        entry,
        request_uri,
        0,
        taiji_io::metrics::registry_default(),
    )
}

/// One extent fetch (`bytes=0-7`, the entry site's credential set).
async fn fetch_with(transport: &HttpRangeTransport) -> Result<(), HttpError> {
    let extent = Extent { start: 0, len: 8 };
    transport
        .fetch(&extent, &authed_ctx(), &NoopSink::default())
        .await
}

/// One extent fetch through a fresh start-URL transport.
async fn fetch_extent(entry: String, request_uri: Option<String>) -> Result<(), HttpError> {
    fetch_with(&transport(entry, request_uri)).await
}

/// A cross-origin start (different port) carries no credentials: the
/// final host sees neither the entry site's credential headers nor its
/// explicit cookie pair, while the non-credential header passes. The
/// entry host is never contacted (the fast path skips the chain).
#[tokio::test]
async fn cross_origin_start_carries_no_credentials() {
    let (final_addr, final_seen) = spawn().await;
    let (entry_addr, entry_seen) = spawn().await;

    fetch_extent(
        format!("http://{entry_addr}/f.bin"),
        Some(format!("http://{final_addr}/f.bin")),
    )
    .await
    .unwrap_or_else(|e| panic!("fetch: {e}"));

    assert!(
        entry_seen.requests().is_empty(),
        "the start-URL fast path must not walk the entry chain"
    );
    let requests = final_seen.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let seen = &requests[0];
    assert_eq!(seen["authorization"], Value::Null, "{seen}");
    assert_eq!(seen["proxy-authorization"], Value::Null, "{seen}");
    assert_eq!(
        seen["cookie"],
        Value::Null,
        "the entry site's explicit cookie pair must not reach the final host"
    );
    assert_eq!(seen["x-custom"], json!("keepme"), "{seen}");
    assert_eq!(seen["range"], json!("bytes=0-7"), "{seen}");
}

/// A same-origin start keeps the full credential scope (401
/// challenge-response unchanged): preset Basic and the explicit cookie
/// pair travel as on a plain first hop.
#[tokio::test]
async fn same_origin_start_keeps_credentials() {
    let (addr, seen) = spawn().await;

    fetch_extent(
        format!("http://{addr}/entry.bin"),
        Some(format!("http://{addr}/f.bin")),
    )
    .await
    .unwrap_or_else(|e| panic!("fetch: {e}"));

    let requests = seen.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let seen = &requests[0];
    let authorization = seen["authorization"].as_str().unwrap_or_default();
    assert!(authorization.contains("Bearer topsecret"), "{seen}");
    let cookie = seen["cookie"].as_str().unwrap_or_default();
    assert!(cookie.contains("sid=abc"), "{seen}");
    assert_eq!(seen["x-custom"], json!("keepme"), "{seen}");
}

/// A pinned start whose address is no longer served — 403 from an
/// expired signed URL, 404 or 410 from a rotated or removed object —
/// falls back to the entry chain once, exactly like a transport error,
/// and the self-heal moves the start to the address the chain hands out
/// now. Before the fix the status fell straight through as
/// `UnexpectedResponse` and the task failed, although one chain walk
/// held the current address.
#[tokio::test]
async fn stale_pinned_start_falls_back_to_the_chain_and_self_heals() {
    let stale_seen = Seen::default();
    let fresh_seen = Seen::default();
    // The final host: the pinned address is no longer served, the
    // current one still answers the extent.
    let final_addr = {
        let stale = stale_seen.clone();
        let app = Router::new()
            .route(
                "/stale/f.bin",
                get(move |headers: HeaderMap| {
                    let stale = stale.clone();
                    async move {
                        stale.push(&headers);
                        StatusCode::FORBIDDEN.into_response()
                    }
                }),
            )
            .route("/fresh/f.bin", get(range_sink))
            .with_state(fresh_seen.clone());
        serve(app).await
    };
    // The entry site hands out the current address on every walk.
    let entry_seen = Seen::default();
    let entry_addr = {
        let fresh = format!("http://{final_addr}/fresh/f.bin");
        let app = Router::new()
            .route(
                "/f.bin",
                get(move |State(seen): State<Seen>, headers: HeaderMap| {
                    let fresh = fresh.clone();
                    async move {
                        seen.push(&headers);
                        Redirect::to(&fresh).into_response()
                    }
                }),
            )
            .with_state(entry_seen.clone());
        serve(app).await
    };
    let transport = transport(
        format!("http://{entry_addr}/f.bin"),
        Some(format!("http://{final_addr}/stale/f.bin")),
    );

    fetch_with(&transport)
        .await
        .unwrap_or_else(|e| panic!("first fetch: {e}"));
    assert_eq!(
        stale_seen.requests().len(),
        1,
        "the pinned address is tried first"
    );
    assert_eq!(
        entry_seen.requests().len(),
        1,
        "a stale start must fall back to the chain once"
    );
    assert_eq!(
        fresh_seen.requests().len(),
        1,
        "the chain's current address serves the extent"
    );

    // Self-healed: the next extent starts at the current address, with
    // no chain walk.
    fetch_with(&transport)
        .await
        .unwrap_or_else(|e| panic!("second fetch: {e}"));
    assert_eq!(stale_seen.requests().len(), 1);
    assert_eq!(
        entry_seen.requests().len(),
        1,
        "a healed start must not walk the chain again"
    );
    assert_eq!(fresh_seen.requests().len(), 2);
}

/// Only the "no longer served" family triggers the fallback. A transient
/// server error on the pinned start stays with the retry policy: no
/// chain walk (it would only hand back the same address), and the
/// entry site is never contacted.
#[tokio::test]
async fn transient_failure_on_pinned_start_does_not_walk_the_chain() {
    let final_seen = Seen::default();
    let final_addr = {
        let seen = final_seen.clone();
        let app = Router::new().route(
            "/f.bin",
            get(move |headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.push(&headers);
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }),
        );
        serve(app).await
    };
    // The entry site would answer the extent: it must not be asked.
    let (entry_addr, entry_seen) = spawn().await;

    let err = match fetch_extent(
        format!("http://{entry_addr}/f.bin"),
        Some(format!("http://{final_addr}/f.bin")),
    )
    .await
    {
        Ok(()) => panic!("a transient status on the pinned start must fail the extent"),
        Err(e) => e,
    };
    assert!(
        matches!(err, HttpError::UnexpectedResponse { status: 500 }),
        "{err:?}"
    );
    assert_eq!(final_seen.requests().len(), 1);
    assert!(
        entry_seen.requests().is_empty(),
        "a transient status must not send the start hop through the chain"
    );
}
