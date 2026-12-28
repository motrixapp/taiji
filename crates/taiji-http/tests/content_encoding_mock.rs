//! Wire-level forced-Content-Encoding face (upstream aria2 #1389 /
//! PR#2268): a data-plane response whose `Content-Encoding` header is
//! still present was not decoded — a forced undecodable coding fails
//! the task naming the encoding instead of writing the compressed
//! bytes as the file; a forced gzip is decoded (tower-http strips the
//! header) and completes with the decoded bytes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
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

/// A 206 with an extra raw header line (the forced-encoding carrier).
fn echo_response_206(
    content_range: &'static str,
    encoding: Option<&'static str>,
    body: Vec<u8>,
) -> Response {
    let mut response = (
        StatusCode::PARTIAL_CONTENT,
        [
            (
                header::CONTENT_RANGE,
                axum::http::HeaderValue::from_static(content_range),
            ),
            (
                header::CONTENT_LENGTH,
                axum::http::HeaderValue::from_str(&body.len().to_string())
                    .unwrap_or_else(|e| panic!("content-length: {e}")),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(enc) = encoding {
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            axum::http::HeaderValue::from_static(enc),
        );
    }
    response
}

async fn get_range(addr: SocketAddr, path: &str) -> Result<Vec<u8>, taiji_http::error::HttpError> {
    use taiji_http::traits::{SegmentSink, SegmentTransport};
    use taiji_http::transport::HttpRangeTransport;

    /// A collecting sink (the extent's bytes).
    struct Collect(Mutex<Vec<u8>>);
    impl SegmentSink for Collect {
        fn write_at(
            &self,
            _id: taiji_http::traits::SegId,
            offset: u64,
            data: bytes::Bytes,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = taiji_http::error::Result<()>> + Send + '_>,
        > {
            let mut buf = self.0.lock().unwrap_or_else(|p| p.into_inner());
            let end = offset as usize + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(&data);
            Box::pin(std::future::ready(Ok(())))
        }

        fn complete_block(
            &self,
            _block: u64,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = taiji_http::error::Result<()>> + Send + '_>,
        > {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let transport = HttpRangeTransport::new(
        client,
        format!("http://{addr}{path}"),
        None,
        0,
        Arc::new(taiji_io::metrics::MetricsRegistry::new()),
    );
    let sink = Arc::new(Collect(Mutex::new(Vec::new())));
    let extent = taiji_http::traits::Extent { start: 0, len: 50 };
    transport
        .fetch(&extent, &RequestCtx::default(), sink.as_ref())
        .await?;
    Ok(sink.0.lock().unwrap_or_else(|p| p.into_inner()).clone())
}

/// A forced `Content-Encoding: deflate` is undecodable (tower-http
/// decodes byte-exactly `gzip` only): the fetch fails naming the
/// encoding — the compressed bytes are never written as the file.
#[tokio::test]
async fn forced_deflate_fails_naming_the_encoding() {
    let app = Router::new().route(
        "/f.bin",
        get(|| async { echo_response_206("bytes 0-49/100", Some("deflate"), vec![b'x'; 50]) }),
    );
    let addr = spawn(app).await;
    let err = get_range(addr, "/f.bin")
        .await
        .err()
        .unwrap_or_else(|| panic!("a forced deflate must fail the fetch"));
    let text = err.to_string();
    assert!(
        text.contains("forced content-encoding deflate"),
        "the error names the encoding: {text}"
    );
}

/// Other undecodable codings fail the same way (a case variant of gzip
/// is not the byte-exact `gzip` tower-http decodes).
#[tokio::test]
async fn forced_gzip_case_variant_fails() {
    let app = Router::new().route(
        "/f.bin",
        get(|| async { echo_response_206("bytes 0-49/100", Some("GZIP"), vec![b'x'; 50]) }),
    );
    let addr = spawn(app).await;
    let err = get_range(addr, "/f.bin")
        .await
        .err()
        .unwrap_or_else(|| panic!("a forced GZIP (case variant) must fail the fetch"));
    assert!(
        err.to_string().contains("forced content-encoding GZIP"),
        "{}",
        err
    );
}

/// `Content-Encoding: identity` is a legitimate "no transformation"
/// marker (RFC 9110 §8.4.1): the fetch completes.
#[tokio::test]
async fn forced_identity_is_not_encoded() {
    let app = Router::new().route(
        "/f.bin",
        get(|| async { echo_response_206("bytes 0-49/100", Some("identity"), vec![b'x'; 50]) }),
    );
    let addr = spawn(app).await;
    let got = get_range(addr, "/f.bin")
        .await
        .unwrap_or_else(|e| panic!("identity must not fail: {e}"));
    assert_eq!(got, vec![b'x'; 50]);
}

/// CRC-32 (IEEE 802.3, bitwise — no codec dependency in tests).
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// A minimal gzip stream (one stored deflate block) — the byte-exact
/// `gzip` tower-http decodes.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 65_535, "one stored block in these fixtures");
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored), padding bits
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A forced byte-exact `gzip` is decoded by the transport (the header
/// is stripped after decoding): the fetch completes with the decoded
/// bytes — forced gzip keeps working.
#[tokio::test]
async fn forced_gzip_completes_with_decoded_bytes() {
    let plain: Vec<u8> = (0..50u8).collect();
    let encoded = gzip_stored(&plain);
    let app = Router::new().route(
        "/f.bin",
        get(move || {
            let body = encoded.clone();
            async move { echo_response_206("bytes 0-49/100", Some("gzip"), body) }
        }),
    );
    let addr = spawn(app).await;
    let got = get_range(addr, "/f.bin")
        .await
        .unwrap_or_else(|e| panic!("forced gzip must decode: {e}"));
    assert_eq!(got, plain, "the decoded bytes land, not the gzip stream");
}
