//! Wire-level User-Agent face: a request carries exactly one
//! `User-Agent` value (upstream aria2 #2272: the dedicated option wins
//! and a `User-Agent` line among the custom headers is dropped — two
//! values make strict HTTP/2 servers reject the request).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;

use taiji_http::client::{ClientConfig, HttpClient};
use taiji_http::traits::RequestCtx;

async fn spawn(app: Router) -> SocketAddr {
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

type Captured = Arc<Mutex<Vec<HeaderMap>>>;

/// The dedicated `user-agent` option wins: a `User-Agent` line among
/// the custom headers is dropped (logged, never sent), so the wire
/// carries exactly one User-Agent value — the option's.
#[tokio::test]
async fn a_user_agent_header_line_yields_to_the_option() {
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let app = Router::new().route(
        "/f.bin",
        get(move |headers: HeaderMap| async move {
            sink.lock().unwrap_or_else(|p| p.into_inner()).push(headers);
            (
                axum::http::StatusCode::PARTIAL_CONTENT,
                [(
                    axum::http::header::CONTENT_RANGE,
                    axum::http::HeaderValue::from_static("bytes 0-9/100"),
                )],
                vec![b'x'; 10],
            )
                .into_response()
        }),
    );
    let addr = spawn(app).await;

    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let ctx = RequestCtx {
        user_agent: Some("opt-ua/1".to_string()),
        headers: vec![
            ("User-Agent".to_string(), "header-ua/2".to_string()),
            ("X-Custom".to_string(), "kept".to_string()),
        ],
        ..RequestCtx::default()
    };
    client
        .get_range(&format!("http://{addr}/f.bin"), &ctx, 0, 9)
        .await
        .unwrap_or_else(|e| panic!("get_range: {e}"));

    let heads = captured.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(heads.len(), 1, "one request");
    let ua_values = heads[0]
        .get_all(axum::http::header::USER_AGENT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(
        ua_values,
        vec!["opt-ua/1"],
        "exactly one User-Agent (the option's); two values make strict \
         HTTP/2 servers reject the request"
    );
    // The rest of the custom headers travel untouched.
    assert_eq!(
        heads[0]
            .get("x-custom")
            .map(|v| v.to_str().unwrap_or_else(|e| panic!("x-custom: {e}"))),
        Some("kept")
    );
}

/// Without the dedicated option, a `User-Agent` line among the custom
/// headers is the request's only UA fact (it is not dropped).
#[tokio::test]
async fn a_user_agent_header_line_alone_is_kept() {
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let app = Router::new().route(
        "/f.bin",
        get(move |headers: HeaderMap| async move {
            sink.lock().unwrap_or_else(|p| p.into_inner()).push(headers);
            (
                axum::http::StatusCode::PARTIAL_CONTENT,
                [(
                    axum::http::header::CONTENT_RANGE,
                    axum::http::HeaderValue::from_static("bytes 0-9/100"),
                )],
                vec![b'x'; 10],
            )
                .into_response()
        }),
    );
    let addr = spawn(app).await;

    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let ctx = RequestCtx {
        headers: vec![("User-Agent".to_string(), "header-ua/2".to_string())],
        ..RequestCtx::default()
    };
    client
        .get_range(&format!("http://{addr}/f.bin"), &ctx, 0, 9)
        .await
        .unwrap_or_else(|e| panic!("get_range: {e}"));

    let heads = captured.lock().unwrap_or_else(|p| p.into_inner());
    let ua_values = heads[0]
        .get_all(axum::http::header::USER_AGENT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(ua_values, vec!["header-ua/2"]);
}

/// Two `User-Agent` lines among the custom headers with the option
/// unset still carry exactly one value: the FIRST case-insensitive
/// line wins, later duplicates are dropped (the stacked values made
/// strict HTTP/2 servers reject the request — the same defect the
/// option case fixes, reachable through a different input).
#[tokio::test]
async fn duplicate_user_agent_lines_keep_the_first() {
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let app = Router::new().route(
        "/f.bin",
        get(move |headers: HeaderMap| async move {
            sink.lock().unwrap_or_else(|p| p.into_inner()).push(headers);
            (
                StatusCode::PARTIAL_CONTENT,
                [(
                    axum::http::header::CONTENT_RANGE,
                    axum::http::HeaderValue::from_static("bytes 0-9/100"),
                )],
                vec![b'x'; 10],
            )
                .into_response()
        }),
    );
    let addr = spawn(app).await;

    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let ctx = RequestCtx {
        headers: vec![
            ("User-Agent".to_string(), "first-ua/1".to_string()),
            ("user-agent".to_string(), "second-ua/2".to_string()),
        ],
        ..RequestCtx::default()
    };
    client
        .get_range(&format!("http://{addr}/f.bin"), &ctx, 0, 9)
        .await
        .unwrap_or_else(|e| panic!("get_range: {e}"));

    let heads = captured.lock().unwrap_or_else(|p| p.into_inner());
    let ua_values = heads[0]
        .get_all(axum::http::header::USER_AGENT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(
        ua_values,
        vec!["first-ua/1"],
        "the first case-insensitive line wins, later duplicates are dropped"
    );
}
