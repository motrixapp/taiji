//! `taiji.getMediaPreview` at the session level: the media task driven
//! through the SessionActor (addMedia → the phase chain) against a
//! mock fMP4 HLS source whose video segments sit behind a gate the
//! test opens in steps, asserting:
//!
//! * the preview follows the download — `pending` while only the audio
//!   rendition is on disk, `ready` with a master playlist once the
//!   video track has segments (the same path, grown in place), and
//!   `finished` naming the product once the task is done;
//! * `tellStatus` reports per-segment progress while a track
//!   downloads (`media.tracks[].segmentsDone` and `completedLength`
//!   move between the track-boundary notes);
//! * a paused task previews from its plan, and after a restart the
//!   reply names the ledger checkpoint gap of the interrupted video
//!   track instead of serving an audio-only playlist; the resumed
//!   task runs to its product;
//! * a non-media task is refused as such.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use taiji_core::session::{
    CommandReply, GlobalOptions, MediaPreviewReply, MediaTrackState, MediaView, SessionActor,
    SessionCommand, SessionHandle, SessionOptions, StatusKind,
};
use taiji_media::testkit::{
    FixtureSample, audio_init_spec, avcc_sample, build_init, build_segment, sample_bytes,
    video_init_spec,
};

const AUDIO_SEGMENTS: usize = 4;
const VIDEO_SEGMENTS: usize = 8;

// ---------------------------------------------------------------------------
// mock source
// ---------------------------------------------------------------------------

/// How many video segments the origin serves. A count, not a permit
/// queue: segment `i` is served as soon as the count passes `i`,
/// whatever order the engine asks in.
#[derive(Clone)]
struct OriginState {
    released: Arc<tokio::sync::watch::Sender<usize>>,
}

fn full_body(body: Vec<u8>, kind: &'static str) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, kind)], body).into_response()
}

/// The mock two-rendition fixture (video fMP4 with one init section,
/// audio fMP4 — the media session e2e's recipe).
struct Fixture {
    master: String,
    video: String,
    audio: String,
    video_segments: Vec<Vec<u8>>,
    audio_segments: Vec<Vec<u8>>,
    video_init: Vec<u8>,
    audio_init: Vec<u8>,
}

fn build_fixture(addr: &SocketAddr) -> Fixture {
    let video_init = build_init(&video_init_spec());
    let mut video_segments = Vec::new();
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
        video_segments.push(build_segment(1, seq, decode_time, &samples, &payload));
        decode_time += 99;
    }
    let mut video = String::from("#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:1\n");
    video.push_str(&format!("#EXT-X-MAP:URI=\"http://{addr}/vinit.mp4\"\n"));
    for i in 0..VIDEO_SEGMENTS {
        video.push_str(&format!("#EXTINF:0.099,\nhttp://{addr}/vseg{i}.m4s\n"));
    }
    video.push_str("#EXT-X-ENDLIST\n");

    let audio_init = build_init(&audio_init_spec());
    let mut audio_segments = Vec::new();
    let mut adt = 0u64;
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
        audio_segments.push(build_segment(1, seq, adt, &samples, &payload));
        adt += 4096;
    }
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
    Fixture {
        master,
        video,
        audio,
        video_segments,
        audio_segments,
        video_init,
        audio_init,
    }
}

/// Bind first, then build the app. Video segment `i` waits until the
/// released count passes it; everything else is served at once.
async fn spawn_origin() -> (SocketAddr, OriginState) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let state = OriginState {
        released: Arc::new(tokio::sync::watch::channel(0).0),
    };
    let fixture = build_fixture(&addr);
    let master = fixture.master.into_bytes();
    let video = fixture.video.into_bytes();
    let audio = fixture.audio.into_bytes();
    let video_init = fixture.video_init.clone();
    let audio_init = fixture.audio_init.clone();
    let mut router = Router::new()
        .route(
            "/master.m3u8",
            get(move || async move { full_body(master.clone(), "application/vnd.apple.mpegurl") }),
        )
        .route(
            "/video.m3u8",
            get(move || async move { full_body(video.clone(), "application/vnd.apple.mpegurl") }),
        )
        .route(
            "/audio.m3u8",
            get(move || async move { full_body(audio.clone(), "application/vnd.apple.mpegurl") }),
        )
        .route(
            "/vinit.mp4",
            get(move || async move { full_body(video_init.clone(), "video/mp4") }),
        )
        .route(
            "/ainit.mp4",
            get(move || async move { full_body(audio_init.clone(), "video/mp4") }),
        );
    for (i, seg) in fixture.video_segments.iter().enumerate() {
        let seg = seg.clone();
        router = router.route(
            &format!("/vseg{i}.m4s"),
            get(move |State(st): State<OriginState>| async move {
                let mut released = st.released.subscribe();
                loop {
                    if *released.borrow_and_update() > i {
                        break;
                    }
                    if released.changed().await.is_err() {
                        return StatusCode::GONE.into_response();
                    }
                }
                full_body(seg, "video/mp4")
            }),
        );
    }
    for (i, seg) in fixture.audio_segments.iter().enumerate() {
        let seg = seg.clone();
        router = router.route(
            &format!("/aseg{i}.m4s"),
            get(move || async move { full_body(seg.clone(), "video/mp4") }),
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
// harness
// ---------------------------------------------------------------------------

fn tempdir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "media-preview-core-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("tempdir: {e}"));
    path
}

/// A persisted session over `dir` (the mock lives on loopback, so the
/// media private-URL flag is on — the established mock-source
/// precedent).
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

fn media_options(dir: &Path) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("dir".to_string(), dir.display().to_string()),
        (
            "media-allow-private-key-url".to_string(),
            "true".to_string(),
        ),
    ])
}

/// The task's status: `(status, error note, completedLength, media)`.
/// `media` is `None` before the task's first phase and after it left
/// the session's task table.
async fn status_of(
    session: &SessionHandle,
    gid: &str,
) -> (StatusKind, Option<String>, u64, Option<MediaView>) {
    match session
        .call(SessionCommand::TellStatus {
            gid: gid.to_string(),
            keys: Vec::new(),
        })
        .await
    {
        Ok(CommandReply::TorrentStatus(view)) => (
            view.status,
            view.error_message,
            view.completed_length,
            view.media,
        ),
        other => panic!("tellStatus: {other:?}"),
    }
}

async fn add_media(session: &SessionHandle, addr: SocketAddr, dir: &Path) -> String {
    match session
        .call(SessionCommand::AddMedia {
            url: format!("http://{addr}/master.m3u8"),
            options: media_options(dir),
            cookies: Vec::new(),
            position: None,
        })
        .await
    {
        Ok(CommandReply::Gid(g)) => g.to_string(),
        other => panic!("addMedia: {other:?}"),
    }
}

fn segments_done(media: &MediaView, label: &str) -> Option<usize> {
    media
        .tracks
        .iter()
        .find(|t| t.label == label)
        .map(|t| t.segments_done)
}

fn track_state(media: &MediaView, label: &str) -> Option<MediaTrackState> {
    media
        .tracks
        .iter()
        .find(|t| t.label == label)
        .map(|t| t.state)
}

/// Poll `probe` until it answers `Some`. A task that fails ends the
/// test with its note; a deadline ends it instead of a fixed sleep
/// deciding the outcome.
async fn wait_for<T>(
    what: &str,
    session: &SessionHandle,
    gid: &str,
    mut probe: impl AsyncFnMut() -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        let (status, note, _, _) = status_of(session, gid).await;
        assert_ne!(
            status,
            StatusKind::Error,
            "the task failed, waiting for {what}: {note:?}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what} (status {status:?})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_audio_whole_video_started(session: &SessionHandle, gid: &str) {
    wait_for(
        "the audio rendition and the video track start",
        session,
        gid,
        || async {
            let media = status_of(session, gid).await.3?;
            let audio_done = media.tracks.iter().any(|t| {
                t.label == "a"
                    && t.state == MediaTrackState::Done
                    && t.segments_done == AUDIO_SEGMENTS
            });
            let video_started = segments_done(&media, "v").is_some();
            (audio_done && video_started).then_some(())
        },
    )
    .await;
}

async fn wait_video_segments(session: &SessionHandle, gid: &str, at_least: usize) {
    wait_for("video segments on disk", session, gid, || async {
        let media = status_of(session, gid).await.3?;
        (segments_done(&media, "v").unwrap_or(0) >= at_least).then_some(())
    })
    .await;
}

async fn wait_complete(session: &SessionHandle, gid: &str) {
    wait_for("the task to complete", session, gid, || async {
        (status_of(session, gid).await.0 == StatusKind::Complete).then_some(())
    })
    .await;
}

async fn wait_paused(session: &SessionHandle, gid: &str) {
    wait_for("the paused status", session, gid, || async {
        (status_of(session, gid).await.0 == StatusKind::Paused).then_some(())
    })
    .await;
}

async fn preview(session: &SessionHandle, gid: &str) -> Result<MediaPreviewReply, String> {
    match session
        .call(SessionCommand::GetMediaPreview {
            gid: gid.to_string(),
        })
        .await
    {
        Ok(CommandReply::MediaPreview(reply)) => Ok(*reply),
        Ok(other) => panic!("getMediaPreview reply: {other:?}"),
        Err(e) => Err(e.to_string()),
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn listed(reply: &MediaPreviewReply, label: &str) -> usize {
    reply
        .tracks
        .iter()
        .find(|t| t.label == label)
        .unwrap_or_else(|| panic!("track {label} in the reply"))
        .segments_listed
}

fn delivered(reply: &MediaPreviewReply, label: &str) -> usize {
    reply
        .tracks
        .iter()
        .find(|t| t.label == label)
        .unwrap_or_else(|| panic!("track {label} in the reply"))
        .segments_delivered
}

fn bytes_of(segments: &[Vec<u8>]) -> u64 {
    segments.iter().map(|s| s.len() as u64).sum()
}

async fn kill_session(session: &SessionHandle) {
    let _ = tokio::time::timeout(Duration::from_secs(5), session.shutdown()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn preview_follows_the_session_task() {
    let (addr, origin) = spawn_origin().await;
    let fixture = build_fixture(&addr);
    let dir = tempdir("follow");
    let session = session_at(&dir).await;
    let gid = add_media(&session, addr, &dir).await;

    // 1. Audio whole, video gated to nothing: the preview is pending
    //    and the status already shows the audio track finished and its
    //    bytes counted.
    wait_audio_whole_video_started(&session, &gid).await;
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        reply.status,
        MediaPreviewReply::PENDING,
        "{:?}",
        reply.reason
    );
    assert!(reply.playlist.is_none());
    let (status, _, completed, media) = status_of(&session, &gid).await;
    let media = media.unwrap_or_else(|| panic!("media sub-dictionary"));
    assert_eq!(status, StatusKind::Active);
    assert_eq!(segments_done(&media, "a"), Some(AUDIO_SEGMENTS));
    assert_eq!(segments_done(&media, "v"), Some(0));
    assert_eq!(track_state(&media, "v"), Some(MediaTrackState::Active));
    assert_eq!(
        completed,
        bytes_of(&fixture.audio_segments),
        "completedLength counts the delivered segments"
    );

    // 2. Three video segments: a master playlist over both renditions
    //    under fixed names; the status counts follow per segment.
    origin.released.send_replace(3);
    wait_video_segments(&session, &gid, 3).await;
    let (status, _, completed, media) = status_of(&session, &gid).await;
    let media = media.unwrap_or_else(|| panic!("media sub-dictionary"));
    assert_eq!(status, StatusKind::Active);
    assert_eq!(
        segments_done(&media, "v"),
        Some(3),
        "the gate holds the fourth segment back"
    );
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reply.status, MediaPreviewReply::READY, "{:?}", reply.reason);
    assert!(reply.reason.is_none());
    assert!(!reply.complete);
    assert_eq!(reply.duration_ms, 297);
    assert_eq!(reply.total_duration_ms, 792);
    let entry = PathBuf::from(
        reply
            .playlist
            .clone()
            .unwrap_or_else(|| panic!("playlist path")),
    );
    let staging = dir.join(".taiji-b").join(&gid);
    assert_eq!(entry, staging.join("preview.m3u8"));
    assert_eq!(
        read(&entry),
        "#EXTM3U\n\
         #EXT-X-VERSION:7\n\
         #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"a\",LANGUAGE=\"en\",\
         DEFAULT=YES,AUTOSELECT=YES,URI=\"preview-a.m3u8\"\n\
         #EXT-X-STREAM-INF:BANDWIDTH=1000000,RESOLUTION=320x240,\
         CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"audio\"\n\
         preview-v.m3u8\n"
    );
    assert_eq!(
        read(&staging.join("preview-v.m3u8"))
            .matches("archive-v.m4s")
            .count(),
        3
    );
    // The whole (shorter) audio rendition fits under the video prefix.
    assert_eq!(
        read(&staging.join("preview-a.m3u8"))
            .matches("archive-a.m4s")
            .count(),
        AUDIO_SEGMENTS
    );
    assert_eq!(listed(&reply, "v"), 3);
    assert_eq!(delivered(&reply, "v"), 3);
    assert_eq!(listed(&reply, "a"), AUDIO_SEGMENTS);
    assert_eq!(
        completed,
        bytes_of(&fixture.video_segments[..3]) + bytes_of(&fixture.audio_segments),
        "completedLength is the sum of the on-disk prefixes"
    );

    // 3. The rest of the gate: the task completes and the reply names
    //    the product.
    origin.released.send_replace(VIDEO_SEGMENTS);
    wait_complete(&session, &gid).await;
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reply.status, MediaPreviewReply::FINISHED);
    assert!(reply.complete);
    let output = PathBuf::from(
        reply
            .output_path
            .clone()
            .unwrap_or_else(|| panic!("output path")),
    );
    assert!(output.is_file(), "{}", output.display());
    assert_eq!(output.parent(), Some(dir.as_path()));

    let _ = kill_session(&session).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_paused_task_previews_and_names_the_checkpoint_gap_after_a_restart() {
    let (addr, origin) = spawn_origin().await;
    let dir = tempdir("paused");
    let session = session_at(&dir).await;
    let gid = add_media(&session, addr, &dir).await;
    wait_audio_whole_video_started(&session, &gid).await;
    origin.released.send_replace(3);
    wait_video_segments(&session, &gid, 3).await;

    // Pause with the fourth segment at the gate: the task keeps its
    // staging tree and the preview still answers from what landed.
    session
        .call(SessionCommand::Pause { gid: gid.clone() })
        .await
        .unwrap_or_else(|e| panic!("pause: {e}"));
    wait_paused(&session, &gid).await;
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reply.status, MediaPreviewReply::READY, "{:?}", reply.reason);
    assert_eq!(listed(&reply, "v"), 3);
    assert_eq!(delivered(&reply, "v"), 3);

    // A restart drops the registry: the plan file still shows the
    // video track as started while the ledger has no rows for it (the
    // track was interrupted before its ledger was written) — the
    // reply names that gap instead of serving an audio-only playlist.
    kill_session(&session).await;
    let session = session_at(&dir).await;
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        reply.status,
        MediaPreviewReply::PENDING,
        "{:?}",
        reply.reason
    );
    assert!(
        reply
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("ledger checkpoint")),
        "{:?}",
        reply.reason
    );
    assert!(reply.playlist.is_none());
    assert_eq!(delivered(&reply, "v"), 0);
    assert_eq!(delivered(&reply, "a"), AUDIO_SEGMENTS);

    // Resumed, the task runs to completion and the reply names the
    // product.
    origin.released.send_replace(VIDEO_SEGMENTS);
    session
        .call(SessionCommand::Unpause { gid: gid.clone() })
        .await
        .unwrap_or_else(|e| panic!("unpause: {e}"));
    wait_complete(&session, &gid).await;
    let reply = preview(&session, &gid)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reply.status, MediaPreviewReply::FINISHED);
    assert!(reply.complete);

    let _ = kill_session(&session).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_non_media_task_is_refused_as_such() {
    let (addr, _origin) = spawn_origin().await;
    let dir = tempdir("not-media");
    let session = session_at(&dir).await;
    let gid = match session
        .call(SessionCommand::AddUri {
            uris: vec![format!("http://{addr}/master.m3u8")],
            options: BTreeMap::from([("dir".to_string(), dir.display().to_string())]),
            position: None,
        })
        .await
    {
        Ok(CommandReply::Gid(g)) => g.to_string(),
        other => panic!("addUri: {other:?}"),
    };
    let err = preview(&session, &gid)
        .await
        .err()
        .unwrap_or_else(|| panic!("a non-media task is refused"));
    assert!(err.contains("is not a media task"), "{err}");

    let _ = kill_session(&session).await;
    let _ = std::fs::remove_dir_all(&dir);
}
