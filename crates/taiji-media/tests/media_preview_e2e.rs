//! Play-while-downloading preview e2e: a two-rendition HLS source over a
//! local axum origin, programmatic drive (no RPC), an in-memory
//! ledger.
//!
//! The video segments sit behind a permit gate the test opens in
//! batches, so the preview is taken **while the primary track is still
//! downloading**:
//!
//! * the plan is published before any track runs and audio renditions
//!   run first (the origin sees every audio segment before the first
//!   video segment);
//! * the preview stays `Pending` while the audio is whole and the
//!   video track has no segment, with nothing written;
//! * with three video segments on disk the snapshot is a master
//!   playlist whose audio rendition is cut to the video prefix, and
//!   every `EXT-X-BYTERANGE` span addresses the bytes the origin
//!   served;
//! * the per-track media playlists are archived next to the archives;
//! * once the run completes the snapshot is the whole presentation —
//!   the same plan the ledger alone reproduces — grown in place under
//!   the same names.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::future::BoxFuture;
use taiji_http::client::{ClientConfig, HttpClient};
use taiji_http::traits::RequestCtx;
use taiji_media::keys::KeyRecord;
use taiji_media::mediadl::{MediaDownload, MediaDownloadConfig};
use taiji_media::preview::{
    FeedTrack, FeedTrackRun, FeedTrackState, PreviewStatus, PreviewVariant, SegmentPrefix,
    materialize_preview, plan_from_ledger,
};
use taiji_media::trackdl::{
    MediaLedger, MediaTaskRecord, SegmentRecord, TrackFetchConfig, TrackRecord,
};
use taiji_media::trackset::TrackSetConfig;
use taiji_media::{Playlist, PreviewFeed, TrackKind, TrackSetVerdict, parse_manifest};

const GID: &str = "80000000000000c1";
const AUDIO_SEGMENTS: u64 = 6;
const VIDEO_SEGMENTS: u64 = 8;

// ---------------------------------------------------------------------------
// mock source
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct OriginState {
    /// Served segment requests in arrival order: (tag, index).
    served: Arc<StdMutex<Vec<(char, u64)>>>,
    /// The video segments' gate: one permit per segment the test lets
    /// through.
    gate: Arc<tokio::sync::Semaphore>,
}

/// Per-segment deterministic bodies (the tag and index both feed the
/// length and the bytes, so a span that addresses the wrong segment
/// cannot compare equal).
fn body(tag: char, index: u64) -> Vec<u8> {
    let len = 600 + (index as usize) * 130 + (tag as usize) * 7;
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(37)
                .wrapping_add(tag as u8 + index as u8)
        })
        .collect()
}

fn full_body(body: Vec<u8>) -> Response {
    (StatusCode::OK, [("content-type", "video/mp2t")], body).into_response()
}

fn note(st: &OriginState, tag: char, index: u64) {
    st.served
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((tag, index));
}

fn video_playlist(addr: &SocketAddr) -> String {
    let mut t = String::from("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n");
    for i in 0..VIDEO_SEGMENTS {
        t.push_str(&format!("#EXTINF:2.0,\nhttp://{addr}/vseg{i}.ts\n"));
    }
    t.push_str("#EXT-X-ENDLIST\n");
    t
}

fn audio_playlist(addr: &SocketAddr) -> String {
    let mut t = String::from("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n");
    for i in 0..AUDIO_SEGMENTS {
        t.push_str(&format!("#EXTINF:2.0,\nhttp://{addr}/aseg{i}.ts\n"));
    }
    t.push_str("#EXT-X-ENDLIST\n");
    t
}

fn master_playlist(addr: &SocketAddr) -> String {
    format!(
        "#EXTM3U\n\
         #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",LANGUAGE=\"en\",NAME=\"English\",DEFAULT=YES,\
         URI=\"http://{addr}/audio.m3u8\"\n\
         #EXT-X-STREAM-INF:BANDWIDTH=1500000,RESOLUTION=1280x720,\
         CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"aud\"\n\
         http://{addr}/video.m3u8\n"
    )
}

/// Bind first, then build the app (the playlists embed the bound
/// address as absolute URIs). Video segments wait for a gate permit
/// before they are served; audio segments never wait.
async fn spawn_origin() -> (SocketAddr, OriginState) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let state = OriginState {
        served: Arc::new(StdMutex::new(Vec::new())),
        gate: Arc::new(tokio::sync::Semaphore::new(0)),
    };
    let manifest = master_playlist(&addr).into_bytes();
    let video = video_playlist(&addr).into_bytes();
    let audio = audio_playlist(&addr).into_bytes();
    let mut router = Router::new()
        .route(
            "/master.m3u8",
            get(move || async move { full_body(manifest.clone()) }),
        )
        .route(
            "/video.m3u8",
            get(move || async move { full_body(video.clone()) }),
        )
        .route(
            "/audio.m3u8",
            get(move || async move { full_body(audio.clone()) }),
        );
    for i in 0..VIDEO_SEGMENTS {
        router = router.route(
            &format!("/vseg{i}.ts"),
            get(move |State(st): State<OriginState>| async move {
                // Arrival order is noted before the wait, so a gated
                // request still counts as requested.
                note(&st, 'v', i);
                // The gate is never closed; a closed gate serves the
                // segment rather than hanging the origin.
                if let Ok(permit) = st.gate.acquire().await {
                    permit.forget();
                }
                full_body(body('v', i))
            }),
        );
    }
    for i in 0..AUDIO_SEGMENTS {
        router = router.route(
            &format!("/aseg{i}.ts"),
            get(move |State(st): State<OriginState>| async move {
                note(&st, 'a', i);
                full_body(body('a', i))
            }),
        );
    }
    let app = router.with_state(state.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            panic!("serve: {e}");
        }
    });
    (addr, state)
}

// ---------------------------------------------------------------------------
// in-memory ledger
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemLedger {
    tasks: StdMutex<HashMap<String, MediaTaskRecord>>,
    tracks: StdMutex<Vec<(TrackRecord, Vec<SegmentRecord>)>>,
    keys: StdMutex<Vec<KeyRecord>>,
}

impl MediaLedger for MemLedger {
    fn ensure_task<'a>(
        &'a self,
        row: &'a MediaTaskRecord,
    ) -> BoxFuture<'a, Result<(), taiji_media::MediaError>> {
        Box::pin(async move {
            self.tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(row.gid.clone(), row.clone());
            Ok(())
        })
    }

    fn save_track<'a>(
        &'a self,
        _gid: &'a str,
        track: &'a TrackRecord,
        segments: &'a [SegmentRecord],
    ) -> BoxFuture<'a, Result<(), taiji_media::MediaError>> {
        Box::pin(async move {
            let mut tracks = self.tracks.lock().unwrap_or_else(|e| e.into_inner());
            tracks.retain(|(t, _)| t.track_idx != track.track_idx);
            tracks.push((track.clone(), segments.to_vec()));
            tracks.sort_by_key(|(t, _)| t.track_idx);
            Ok(())
        })
    }

    fn load_track<'a>(
        &'a self,
        _gid: &'a str,
        track_idx: usize,
    ) -> BoxFuture<'a, Result<Option<(TrackRecord, Vec<SegmentRecord>)>, taiji_media::MediaError>>
    {
        Box::pin(async move {
            Ok(self
                .tracks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(t, _)| t.track_idx == track_idx)
                .map(|(t, s)| (t.clone(), s.clone())))
        })
    }

    fn upsert_media_keys<'a>(
        &'a self,
        _gid: &'a str,
        keys: &'a [KeyRecord],
    ) -> BoxFuture<'a, Result<(), taiji_media::MediaError>> {
        Box::pin(async move {
            self.keys
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(keys);
            Ok(())
        })
    }

    fn load_media_keys<'a>(
        &'a self,
        _gid: &'a str,
    ) -> BoxFuture<'a, Result<Vec<KeyRecord>, taiji_media::MediaError>> {
        Box::pin(async move { Ok(self.keys.lock().unwrap_or_else(|e| e.into_inner()).clone()) })
    }
}

impl MemLedger {
    fn rows(&self) -> Vec<(TrackRecord, Vec<SegmentRecord>)> {
        self.tracks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn tempdir(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "taiji-media-preview-e2e-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("tempdir: {e}"));
    path
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn media(text: &str) -> taiji_media::m3u8::MediaPlaylist {
    match parse_manifest(text.as_bytes()).unwrap_or_else(|e| panic!("parse: {e}")) {
        Playlist::Media(m) => m,
        other => panic!("expected media, got {other:?}"),
    }
}

/// Poll until `ready` holds: a bounded wait that ends the test on a
/// deadline instead of a fixed sleep deciding the outcome.
async fn wait_until(what: &str, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn track(feed: &PreviewFeed, label: &str) -> Option<taiji_media::PlanTrack> {
    feed.plan().tracks.into_iter().find(|t| t.label == label)
}

fn delivered(feed: &PreviewFeed, label: &str) -> usize {
    track(feed, label).map_or(0, |t| t.prefix.delivered())
}

fn preview_files(gid_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(gid_dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", gid_dir.display()))
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("preview"))
        .collect();
    names.sort();
    names
}

fn mtime(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .modified()
        .unwrap_or_else(|e| panic!("mtime {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// the scenario
// ---------------------------------------------------------------------------

#[tokio::test]
async fn preview_follows_the_download_and_the_ledger_reproduces_it() {
    // Zero permits: every video segment waits until the test opens
    // the gate.
    let (addr, origin) = spawn_origin().await;
    let out_dir = tempdir("run");
    let feed = Arc::new(PreviewFeed::new());
    let client = HttpClient::new(ClientConfig::default()).unwrap_or_else(|e| panic!("client: {e}"));
    let mut dl = MediaDownload::new(
        GID,
        client,
        RequestCtx::default(),
        MediaDownloadConfig {
            track_set: TrackSetConfig {
                segment_concurrency: 2,
                ..TrackSetConfig::default()
            },
            fetch: TrackFetchConfig::default(),
            allow_private_key_url: true,
            output_dir: out_dir.clone(),
            ..MediaDownloadConfig::default()
        },
    );
    dl.preview = Some(Arc::clone(&feed));
    let ledger = Arc::new(MemLedger::default());
    let manifest_url = format!("http://{addr}/master.m3u8");
    let run = tokio::spawn({
        let ledger = Arc::clone(&ledger);
        async move { dl.run(&manifest_url, ledger.as_ref()).await }
    });
    let gid_dir = out_dir.join(".taiji-b").join(GID);

    // 1. The plan is public before any track runs: audio first, then
    //    the variant; the master row's attributes ride along.
    wait_until("the plan to be published", || feed.plan().tracks.len() == 2).await;
    let plan = feed.plan();
    assert_eq!(plan.tracks[0].label, "a");
    assert_eq!(plan.tracks[0].kind, TrackKind::Audio);
    assert_eq!(plan.tracks[1].label, "v");
    assert_eq!(plan.tracks[1].kind, TrackKind::Video);
    assert!(plan.tracks[0].hls && plan.tracks[1].hls);
    assert_eq!(
        plan.variant,
        Some(PreviewVariant {
            bandwidth: Some(1_500_000),
            resolution: Some((1280, 720)),
            codecs: Some("avc1.64001f,mp4a.40.2".into()),
        })
    );

    // 2. Audio whole, video started but gated to nothing: the preview
    //    is pending and nothing is written. The wait ends on the
    //    origin's own observation — its served log holds the video
    //    track's first request — not on the driver's state alone:
    //    "started" can run ahead of the request on a loaded machine,
    //    and the assertion below reads that log.
    wait_until(
        "the audio rendition to finish and the origin to see the \
         video track's first request",
        || {
            delivered(&feed, "a") == AUDIO_SEGMENTS as usize
                && track(&feed, "v").is_some_and(|t| t.started())
                && origin
                    .served
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(tag, _)| *tag == 'v')
        },
    )
    .await;
    let out = materialize_preview(&gid_dir, &feed.plan()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, PreviewStatus::Pending);
    assert!(out.playlist.is_none());
    assert!(preview_files(&gid_dir).is_empty());
    // Every audio segment was requested before the first video one.
    let served = origin
        .served
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let first_video = served
        .iter()
        .position(|(tag, _)| *tag == 'v')
        .unwrap_or_else(|| panic!("the video track requested a segment"));
    assert_eq!(first_video, AUDIO_SEGMENTS as usize);
    assert!(served[..first_video].iter().all(|(tag, _)| *tag == 'a'));
    // The per-track playlists are archived next to the archives.
    assert_eq!(read(&gid_dir.join("source-a.m3u8")), audio_playlist(&addr));
    assert_eq!(read(&gid_dir.join("source-v.m3u8")), video_playlist(&addr));

    // 3. Three video segments on disk: a master playlist with the
    //    audio rendition cut to the video prefix.
    origin.gate.add_permits(3);
    wait_until("three video segments", || delivered(&feed, "v") >= 3).await;
    assert_eq!(
        delivered(&feed, "v"),
        3,
        "the gate holds the fourth segment back"
    );
    let out = materialize_preview(&gid_dir, &feed.plan()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, PreviewStatus::Ready);
    assert!(!out.complete);
    assert_eq!(out.duration_ms, 6000);
    assert_eq!(out.total_duration_ms, 16000);
    assert_eq!(
        out.playlist.as_deref(),
        Some(gid_dir.join("preview.m3u8").as_path())
    );
    assert_eq!(
        preview_files(&gid_dir),
        vec![
            "preview-a.m3u8".to_string(),
            "preview-v.m3u8".to_string(),
            "preview.m3u8".to_string(),
        ]
    );
    assert_eq!(
        read(&gid_dir.join("preview.m3u8")),
        "#EXTM3U\n\
         #EXT-X-VERSION:7\n\
         #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"a\",LANGUAGE=\"en\",\
         DEFAULT=YES,AUTOSELECT=YES,URI=\"preview-a.m3u8\"\n\
         #EXT-X-STREAM-INF:BANDWIDTH=1500000,RESOLUTION=1280x720,\
         CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"audio\"\n\
         preview-v.m3u8\n"
    );
    // Each track's playlist names its own archive; the audio playlist
    // (six segments on disk) is cut to the three the video has.
    let video = media(&read(&gid_dir.join("preview-v.m3u8")));
    let audio = media(&read(&gid_dir.join("preview-a.m3u8")));
    assert_eq!(video.segments.len(), 3);
    assert_eq!(audio.segments.len(), 3);
    assert!(video.segments.iter().all(|s| s.uri == "archive-v.ts"));
    assert!(audio.segments.iter().all(|s| s.uri == "archive-a.ts"));
    assert_eq!(video.version, Some(4), "EXT-X-BYTERANGE needs version 4");
    // Every listed span addresses exactly the bytes the origin served.
    for (playlist, tag, name) in [(&video, 'v', "archive-v.ts"), (&audio, 'a', "archive-a.ts")] {
        let archive =
            std::fs::read(gid_dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
        for (i, seg) in playlist.segments.iter().enumerate() {
            let br = seg
                .byte_range
                .unwrap_or_else(|| panic!("segment {i} carries a byte range"));
            let span = &archive[br.offset as usize..(br.offset + br.length) as usize];
            assert_eq!(span, &body(tag, i as u64)[..], "{name} segment {i}");
        }
        // The video track's listed prefix is its whole archive (the
        // gate holds the rest back); the audio archive runs on past
        // its cut playlist.
        let listed: u64 = playlist
            .segments
            .iter()
            .map(|s| s.byte_range.map_or(0, |br| br.length))
            .sum();
        if tag == 'v' {
            assert_eq!(
                listed,
                archive.len() as u64,
                "{name}: the listed prefix is the whole archive"
            );
        } else {
            assert!(
                archive.len() as u64 > listed,
                "{name}: the audio archive holds the whole rendition past the cut"
            );
        }
    }
    assert_eq!(out.tracks[0].segments_listed, 3);
    assert_eq!(out.tracks[0].segments_delivered, 6);
    assert_eq!(out.tracks[1].segments_listed, 3);

    // 4. The rest of the gate: the run completes and the snapshot is
    //    the whole presentation, grown in place under the same names.
    origin.gate.add_permits(VIDEO_SEGMENTS as usize);
    let report = run
        .await
        .unwrap_or_else(|e| panic!("run task: {e}"))
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert!(
        matches!(report.verdict, TrackSetVerdict::Complete { ref degraded } if degraded.is_empty()),
        "verdict: {:?}",
        report.verdict
    );
    let out = materialize_preview(&gid_dir, &feed.plan()).unwrap_or_else(|e| panic!("{e}"));
    assert!(out.complete);
    assert_eq!(out.duration_ms, 16000);
    assert_eq!(
        out.playlist.as_deref(),
        Some(gid_dir.join("preview.m3u8").as_path())
    );
    assert_eq!(preview_files(&gid_dir).len(), 3);
    let video = media(&read(&gid_dir.join("preview-v.m3u8")));
    assert_eq!(video.segments.len(), VIDEO_SEGMENTS as usize);
    assert!(video.endlist);
    let written = mtime(&gid_dir.join("preview-v.m3u8"));

    // 5. The persisted plan plus the ledger reproduce the finished
    //    plan (the face a paused or restarted task is served from): the
    //    plan file carries the run order and the variant row, the rows
    //    carry the prefixes. The plan renders the same text as what
    //    is on disk: the file is not rewritten (its mtime stands).
    let rows = ledger.rows();
    assert_eq!(rows.len(), 2);
    let file = taiji_media::PlanFile::read(&gid_dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("the driver wrote the plan file"));
    assert_eq!(file, feed.to_plan_file());
    let from_ledger = plan_from_ledger("hls", &rows, Some(&file));
    let out = materialize_preview(&gid_dir, &from_ledger).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, PreviewStatus::Ready);
    assert!(out.complete);
    assert_eq!(out.tracks[0].label, "a");
    assert_eq!(out.tracks[0].segments_listed, 6);
    assert_eq!(out.tracks[1].label, "v");
    assert_eq!(out.tracks[1].segments_listed, 8);
    assert_eq!(out.duration_ms, 16000);
    assert_eq!(out.total_duration_ms, 16000);
    assert_eq!(mtime(&gid_dir.join("preview-v.m3u8")), written);
    assert_eq!(preview_files(&gid_dir).len(), 3);

    // Without the plan file the ledger rows stand alone, in track
    // order (a staging tree from before the plan file existed).
    let legacy = plan_from_ledger("hls", &rows, None);
    let out = materialize_preview(&gid_dir, &legacy).unwrap_or_else(|e| panic!("{e}"));
    assert!(out.complete);
    assert_eq!(out.tracks[0].label, "v");
    assert_eq!(out.tracks[0].segments_listed, 8);
    assert_eq!(out.tracks[1].label, "a");
    assert_eq!(preview_files(&gid_dir).len(), 3);

    let _ = std::fs::remove_dir_all(&out_dir);
}

/// A DASH task has no HLS media playlist: the feed says so and the
/// preview answers `Unsupported` instead of a broken playlist.
#[test]
fn a_dash_plan_is_unsupported() {
    let dir = tempdir("dash");
    let feed = PreviewFeed::new();
    feed.reset(
        None,
        vec![FeedTrack {
            label: "v".into(),
            kind: TrackKind::Video,
            language: None,
            hls: false,
            state: FeedTrackState::Started(FeedTrackRun {
                archive: "archive-v.m4s".into(),
                init_files: Vec::new(),
                prefix: Arc::new(SegmentPrefix::new(4, false)),
            }),
        }],
    );
    let out = materialize_preview(&dir, &feed.plan()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status, PreviewStatus::Unsupported);
    assert!(out.playlist.is_none());
    assert!(preview_files(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
