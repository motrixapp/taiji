//! Wire-level checks of what counts as an answer
//! (`taiji_http::network`): a TLS peer that says something during the
//! handshake, a proxy's own verdicts on a tunnel, and the gateway
//! statuses a source is reported through a proxy by. Raw TCP mocks:
//! each case is one response, written byte for byte.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use taiji_http::client::{ClientConfig, HttpClient};
use taiji_http::error::HttpError;
use taiji_http::network::NetworkWait;
use taiji_http::probe::probe_uri;
use taiji_http::traits::RequestCtx;

/// Answers every connection with `text` once its request has arrived.
async fn answers(text: impl Into<Vec<u8>>) -> u16 {
    let text = text.into();
    raw(Arc::new(move |mut sock: TcpStream| {
        let text = text.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut piece = [0u8; 4096];
            loop {
                match sock.read(&mut piece).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        buf.extend_from_slice(&piece[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let _ = sock.write_all(&text).await;
            let _ = sock.shutdown().await;
        });
    }))
    .await
}

/// Writes `bytes` and closes, without reading the request.
async fn says(bytes: Vec<u8>) -> u16 {
    raw(Arc::new(move |mut sock: TcpStream| {
        let bytes = bytes.clone();
        tokio::spawn(async move {
            let _ = sock.write_all(&bytes).await;
            let _ = sock.shutdown().await;
        });
    }))
    .await
}

async fn raw(handler: Arc<dyn Fn(TcpStream) + Send + Sync>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"))
        .port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            handler(sock);
        }
    });
    port
}

fn client(proxy: Option<String>) -> HttpClient {
    HttpClient::new(ClientConfig {
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        // The mocks present no certificate worth verifying; the
        // handshake cases are about what the peer says, not about
        // trust.
        accept_invalid_certs: true,
        proxy,
        ..ClientConfig::default()
    })
    .unwrap_or_else(|e| panic!("client: {e}"))
}

/// The error of a probe that fails.
async fn probe_failure(client: &HttpClient, url: &str) -> HttpError {
    probe_uri(client, url, &RequestCtx::default())
        .await
        .err()
        .unwrap_or_else(|| panic!("{url}: the mock does not answer a probe with a verdict"))
}

/// The probe fails and the task's wait books it as silence.
macro_rules! no_answer {
    ($client:expr, $url:expr) => {{
        let url = $url;
        let err = probe_failure(&$client, &url).await;
        assert!(
            NetworkWait::default().is_loss(&err),
            "{url}: must be no answer, got {err:?}"
        );
        err
    }};
}

/// The probe fails and the task's wait books it as an answer.
macro_rules! answered {
    ($client:expr, $url:expr) => {{
        let url = $url;
        let err = probe_failure(&$client, &url).await;
        assert!(
            !NetworkWait::default().is_loss(&err),
            "{url}: must be an answer, got {err:?}"
        );
        err
    }};
}

/// A TLS record: content type and payload.
fn tls_record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut record = vec![kind, 0x03, 0x03, 0x00, payload.len() as u8];
    record.extend_from_slice(payload);
    record
}

fn with_status(status: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

/// What the peer says during a TLS handshake is an answer: a fatal
/// alert (here handshake_failure - a server that takes the connection
/// and refuses the handshake), a message it should not have sent. Each
/// is a failure to report - the task fails on its failure budget, as
/// before - and not a silence to wait the patience out on. They arrive
/// inside a connect-phase wrapper and used to be read as a connection
/// that could not be made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_tls_peer_says_during_the_handshake_is_an_answer() {
    // alert: level 2 (fatal), description 40 (handshake_failure).
    let alert = says(tls_record(21, &[0x02, 0x28])).await;
    let err = answered!(client(None), format!("https://127.0.0.1:{alert}/f.bin"));
    assert!(
        matches!(err, HttpError::Transport(ref text) if text.contains("received fatal alert")),
        "{err:?}"
    );

    // A plain-text reply where a TLS record was expected (written at
    // once: a TLS client sends no request head to wait for).
    let garbage = says(with_status("400 Bad Request")).await;
    let err = answered!(client(None), format!("https://127.0.0.1:{garbage}/f.bin"));
    assert!(
        matches!(err, HttpError::Transport(ref text) if text.contains("received corrupt message")),
        "{err:?}"
    );
}

/// A proxy's own refusal of the tunnel - 407, wrong credentials - is
/// an answer: nothing to wait for. Its failure to reach the source
/// (502, 503, 504 to a CONNECT, reported by the connector as "tunnel
/// error: unsuccessful") is no answer: a local proxy whose link is
/// down says it for every source at once, and the task waits for the
/// link as for any outage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxied_tunnel_fails_by_what_the_proxy_said() {
    let refused = answers(with_status("407 Proxy Authentication Required")).await;
    let err = answered!(
        client(Some(format!("http://127.0.0.1:{refused}"))),
        "https://source.invalid/f.bin".to_string()
    );
    assert!(
        matches!(err, HttpError::Transport(ref text) if text.contains("proxy authorization required")),
        "{err:?}"
    );

    for status in [
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ] {
        let unreachable = answers(with_status(status)).await;
        let err = no_answer!(
            client(Some(format!("http://127.0.0.1:{unreachable}"))),
            "https://source.invalid/f.bin".to_string()
        );
        assert!(
            matches!(err, HttpError::Unreachable(ref text) if text.contains("tunnel error: unsuccessful")),
            "{status}: {err:?}"
        );
    }
}

/// A plain-http source is asked for through a proxy in absolute-form,
/// and the proxy's verdict comes back as the status of the response.
/// 502 and 504 there may be the proxy's own - it could not reach the
/// source - and are no answer, like the same proxy's tunnel failing.
/// A 503 is left as the source's, and every status is the source's
/// when no proxy is in the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_status_through_a_proxy_is_no_answer() {
    for status in ["502 Bad Gateway", "504 Gateway Timeout"] {
        let gateway = answers(with_status(status)).await;
        no_answer!(
            client(Some(format!("http://127.0.0.1:{gateway}"))),
            "http://source.invalid/f.bin".to_string()
        );
        // The same status straight from the source.
        let err = answered!(client(None), format!("http://127.0.0.1:{gateway}/f.bin"));
        assert!(
            matches!(err, HttpError::UnexpectedResponse { status: s } if s.to_string() == status[..3]),
            "{status} from the source itself: {err:?}"
        );
    }
    for status in ["500 Internal Server Error", "503 Service Unavailable"] {
        let origin = answers(with_status(status)).await;
        let err = answered!(
            client(Some(format!("http://127.0.0.1:{origin}"))),
            "http://source.invalid/f.bin".to_string()
        );
        assert!(
            matches!(err, HttpError::UnexpectedResponse { status: s } if s.to_string() == status[..3]),
            "a {status} is the source's own: {err:?}"
        );
    }
}
