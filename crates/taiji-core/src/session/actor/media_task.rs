//! MediaTask actor glue: the waiting-queue payload
//! ([`MediaJob`]), the driver spawn, and the addMedia option-parse
//! face. The pipeline itself lives in [`crate::session::media`] (the
//! reusable module the CLI also drives); this file is the SessionActor
//! integration — the third task family alongside Job::Torrent/
//! Magnet/TorrentUrl/Http, following the HTTP task's shape (the
//! `TaskBackend` enum's minimal-intrusion third arm; the family's
//! surfaces are stated explicitly in the BackendContract —
//! [`crate::session::backend_contract`]): the
//! media verification position = segment-boundary accounting +
//! synthesis-time final ruling).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::AtomicBool;

use tokio_util::sync::CancellationToken;

use taiji_media::MediaPhase;
use taiji_media::options::{FfmpegPathSpec, MuxerSpec, OutputFormat, SubtitleMode};

use crate::session::media::{
    MediaLive, MediaNote, MediaNoteSink, MediaRequestOptions, MediaRunConfig, media_default_retry,
};
use crate::session::options::{TaskOptionPatch, parse_task_options};

use super::SessionActor;
use super::{http_task, http_task_runtime_options};
use crate::gid::Gid;
use crate::session::command::TaskCookieSpec;
use crate::session::events::{MediaEvent, MediaWarning};

/// The media waiting-queue payload (consumed repeatedly across
/// reorders/restarts — rebuilt from the row at bootstrap).
pub(crate) struct MediaJob {
    /// The pipeline configuration (everything the driver needs; the
    /// `restore` row rides for the phase re-entry).
    pub cfg: MediaRunConfig,
    /// The structured cookie specs (the DirectLink conversion's
    /// HTTP-family payload source; the media pipeline consumes the
    /// converted pairs from `cfg`).
    pub cookie_specs: Vec<TaskCookieSpec>,
}

/// The accepted media option keys (the addMedia options face — the
/// unified registration's per-task parse set; unknown keys fail
/// explicitly through the shared option face). The request keys
/// ([`MEDIA_REQUEST_KEYS`]) ride the same list.
pub(crate) const MEDIA_OPTION_KEYS: &[&str] = &[
    "gid",
    "dir",
    "out",
    "media-selector",
    "media-audio-lang",
    "sub-lang",
    "media-subtitles",
    "media-template",
    "no-meta",
    "media-archive",
    "media-info-json",
    "media-segment-concurrency",
    "media-staging-quota-gib",
    "media-staging-dir",
    "media-allow-private-key-url",
    "media-ffmpeg-path",
    "media-muxer",
    "media-output-format",
    "media-variant-policy",
    "probe-token",
    "pause",
    // The request face (the HTTP task runtime keys that decide how a
    // request is formed, where it is sent and how long it waits).
    "header",
    "user-agent",
    "referer",
    "http-user",
    "http-passwd",
    "all-proxy",
    "https-proxy",
    "check-certificate",
    "ca-certificate",
    "timeout",
    "connect-timeout",
    "max-tries",
    "retry-wait",
];

/// The request keys a media task accepts: the HTTP task runtime face's
/// request-identity, proxy, trust and timing keys — the same names and
/// value domains, parsed by the HTTP table's own drivers. They ride
/// every fetch of the task (manifest, playlists, init sections,
/// segments, keys). The HTTP face's scheduling keys (split, connection
/// counts, the `http-*` scheduler family) are not media options.
pub(crate) const MEDIA_REQUEST_KEYS: &[&str] = &[
    "header",
    "user-agent",
    "referer",
    "http-user",
    "http-passwd",
    "all-proxy",
    "https-proxy",
    "check-certificate",
    "ca-certificate",
    "timeout",
    "connect-timeout",
    "max-tries",
    "retry-wait",
];

/// The retry keys: the budget of the segment, init-section and key
/// fetches (each of them retries every failure up to `max-tries`,
/// waiting `retry-wait` between attempts; `0` = unlimited). The
/// manifest and the track playlists are fetched once, as before.
pub(crate) const MEDIA_RETRY_KEYS: &[&str] = &["max-tries", "retry-wait"];

/// The request keys the probe takes: everything above but the retry
/// keys — the probe's one fetch is a single attempt, and a key without
/// an effect there would be refused rather than accepted.
pub(crate) const MEDIA_PROBE_KEYS: &[&str] = &[
    "header",
    "user-agent",
    "referer",
    "http-user",
    "http-passwd",
    "all-proxy",
    "https-proxy",
    "check-certificate",
    "ca-certificate",
    "timeout",
    "connect-timeout",
];

/// A fresh face's base: the media retry cadence over the session's
/// egress bind.
fn media_request_base(interface: Option<std::net::IpAddr>) -> http_task::HttpTaskOpts {
    http_task::HttpTaskOpts {
        retry: media_default_retry(),
        ..http_task::HttpTaskOpts::default()
    }
    .with_session_interface(interface)
}

/// Parse the request keys of `options` over a base face. A key present
/// replaces its member (the `header` key replaces the whole header set);
/// an absent key keeps the base's value — the merge rule of the HTTP
/// face's changeOption. The HTTP table's drivers own the value domains:
/// a violation is `taiji.option.invalid` with the HTTP wording.
fn media_request_over(
    options: &BTreeMap<String, String>,
    keys: &[&str],
    base: &http_task::HttpTaskOpts,
) -> Result<MediaRequestOptions, crate::session::SessionError> {
    let subset: BTreeMap<String, String> = options
        .iter()
        .filter(|(key, _)| keys.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Ok(MediaRequestOptions::from(&http_task_runtime_options(
        &subset, base,
    )?))
}

/// The addMedia face: the request keys over a fresh base.
pub(super) fn media_request_options(
    options: &BTreeMap<String, String>,
    interface: Option<std::net::IpAddr>,
) -> Result<MediaRequestOptions, crate::session::SessionError> {
    media_request_over(options, MEDIA_REQUEST_KEYS, &media_request_base(interface))
}

/// The probe face (`taiji.probeMedia`): the probe's keys over the same
/// base — its one fetch and the task it precedes must present the same
/// identity to the origin. A probe owns no task-level option, so every
/// other key is unknown here, with the addMedia wording; the retry keys
/// are named for what they are (the probe's one fetch is a single
/// attempt — accepted, they would have no effect).
pub(super) fn media_probe_request(
    options: &BTreeMap<String, String>,
    interface: Option<std::net::IpAddr>,
) -> Result<MediaRequestOptions, crate::session::SessionError> {
    for key in options.keys() {
        if MEDIA_PROBE_KEYS.contains(&key.as_str()) {
            continue;
        }
        let why = if MEDIA_RETRY_KEYS.contains(&key.as_str()) {
            "the probe makes a single attempt"
        } else {
            "the probe accepts the request keys alone"
        };
        return Err(crate::session::SessionError::failed(format!(
            "taiji.option.invalid: unknown media option {key:?} ({why}: {MEDIA_PROBE_KEYS:?})"
        )));
    }
    media_request_over(options, MEDIA_PROBE_KEYS, &media_request_base(interface))
}

/// Whether an options payload carries a request key (the changeOption
/// media arm's trigger).
pub(super) fn has_media_request_key(options: &BTreeMap<String, String>) -> bool {
    options
        .keys()
        .any(|key| MEDIA_REQUEST_KEYS.contains(&key.as_str()))
}

/// The changeOption face: the request keys present in the payload over
/// the task's current face. The result is held in memory only — the
/// request face is never written to the store (the HTTP face's rule:
/// identity items stay out of the store), so this is also how a host
/// restores a task's identity after a restart.
pub(super) fn media_request_patch(
    options: &BTreeMap<String, String>,
    current: &MediaRequestOptions,
) -> Result<MediaRequestOptions, crate::session::SessionError> {
    media_request_over(
        options,
        MEDIA_REQUEST_KEYS,
        &http_task::HttpTaskOpts::from(current),
    )
}

/// The request face as getOption echoes it: the keys that differ from a
/// fresh face (an unset key is omitted, the reference's rule), in the
/// HTTP face's value forms. Headers are the lines the task sends — a
/// manual `Cookie:` line yields to structured cookies here too.
pub(super) fn media_request_option_echo(
    face: &MediaRequestOptions,
    cookies: &[(String, String)],
) -> BTreeMap<String, String> {
    use taiji_segment::traits::AuthScheme;
    let fresh = MediaRequestOptions::default();
    let mut m = BTreeMap::new();
    let identity = &face.identity;
    if identity.user_agent != fresh.identity.user_agent
        && let Some(ua) = &identity.user_agent
    {
        m.insert("user-agent".into(), ua.clone());
    }
    if identity.referer != fresh.identity.referer
        && let Some(referer) = &identity.referer
    {
        m.insert("referer".into(), referer.clone());
    }
    let headers = crate::session::media::media_request_headers(face, cookies);
    if headers != fresh.identity.headers {
        let lines: Vec<String> = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect();
        m.insert("header".into(), lines.join("\n"));
    }
    if let Some(AuthScheme::Basic { user, passwd } | AuthScheme::Digest { user, passwd }) =
        &identity.auth
    {
        m.insert("http-user".into(), user.clone());
        m.insert("http-passwd".into(), passwd.clone());
    }
    if let Some(proxy) = &face.client.proxy {
        m.insert("all-proxy".into(), proxy.clone());
    }
    if let Some(proxy) = &face.client.proxy_https {
        m.insert("https-proxy".into(), proxy.clone());
    }
    if face.client.accept_invalid_certs != fresh.client.accept_invalid_certs {
        m.insert(
            "check-certificate".into(),
            (!face.client.accept_invalid_certs).to_string(),
        );
    }
    if let Some(path) = &face.client.ca_cert_path {
        m.insert("ca-certificate".into(), path.display().to_string());
    }
    if face.client.read_timeout != fresh.client.read_timeout {
        m.insert(
            "timeout".into(),
            face.client.read_timeout.as_secs().to_string(),
        );
    }
    if face.client.connect_timeout != fresh.client.connect_timeout {
        m.insert(
            "connect-timeout".into(),
            face.client.connect_timeout.as_secs().to_string(),
        );
    }
    if face.retry.max_tries != fresh.retry.max_tries {
        m.insert(
            "max-tries".into(),
            if face.retry.max_tries == u32::MAX {
                "0".into()
            } else {
                face.retry.max_tries.to_string()
            },
        );
    }
    if face.retry.base_wait != fresh.retry.base_wait {
        m.insert(
            "retry-wait".into(),
            face.retry.base_wait.as_secs().to_string(),
        );
    }
    m
}

impl From<&http_task::HttpTaskOpts> for MediaRequestOptions {
    fn from(opts: &http_task::HttpTaskOpts) -> Self {
        Self {
            client: opts.to_client_config(),
            identity: taiji_segment::traits::RequestCtx {
                user_agent: opts.user_agent.clone(),
                referer: opts.referer.clone(),
                headers: opts.headers.clone(),
                auth: opts.auth.clone(),
                ..taiji_segment::traits::RequestCtx::default()
            },
            retry: opts.retry.clone(),
        }
    }
}

/// The HTTP task a direct link converts to keeps the media task's
/// request face: the same headers, proxy, trust, timeouts and retry
/// budget (its scheduling face is the HTTP default).
impl From<&MediaRequestOptions> for http_task::HttpTaskOpts {
    fn from(request: &MediaRequestOptions) -> Self {
        Self {
            read_timeout: request.client.read_timeout,
            connect_timeout: request.client.connect_timeout,
            retry: request.retry.clone(),
            proxy: request.client.proxy.clone(),
            proxy_https: request.client.proxy_https.clone(),
            referer: request.identity.referer.clone(),
            auth: request.identity.auth.clone(),
            user_agent: request.identity.user_agent.clone(),
            headers: request.identity.headers.clone(),
            accept_invalid_certs: request.client.accept_invalid_certs,
            ca_cert_path: request.client.ca_cert_path.clone(),
            local_address: request.client.local_address,
            ..Self::default()
        }
    }
}

/// The global-defaults merge: a per-task value present in the payload
/// wins; an absent key falls back to the session global's value; an
/// empty/whitespace value counts as absent on both faces.
fn merge_global_or<'a>(per_task: Option<&'a str>, global_value: &'a str) -> Option<&'a str> {
    let per = per_task.filter(|v| !v.trim().is_empty());
    per.or_else(|| {
        let g = global_value.trim();
        (!g.is_empty()).then_some(g)
    })
}

/// Parse the addMedia options dict into a run configuration skeleton
/// (no gid/persist yet — the caller fills those). An unknown key or a
/// domain violation is `taiji.option.invalid` (the honest face, no
/// silent defaults).
pub(super) fn media_cfg_from_options(
    url: &str,
    options: &BTreeMap<String, String>,
    cookies: &[TaskCookieSpec],
    global: &crate::session::options::GlobalOptions,
) -> Result<MediaRunConfig, crate::session::SessionError> {
    use crate::session::SessionError;
    let invalid = |msg: String| SessionError::failed(format!("taiji.option.invalid: {msg}"));
    for key in options.keys() {
        if !MEDIA_OPTION_KEYS.contains(&key.as_str()) {
            return Err(invalid(format!(
                "unknown media option {key:?} (accepted: {MEDIA_OPTION_KEYS:?})"
            )));
        }
    }
    // The session globals are the **defaults face**: a per-task option
    // present in the payload wins; an absent key falls back to the
    // global value (changeGlobalOption media-* is live for tasks
    // added afterwards — the wired consumption the GLOBAL_PATCH rows
    // declare); the globals themselves default to the taiji-media
    // constants, so a default session is a zero change.
    let global_or = merge_global_or;
    let get = |k: &str| options.get(k).map(|s| s.trim()).filter(|s| !s.is_empty());
    let patch: TaskOptionPatch = parse_task_options(options);
    let output_dir = patch.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let subtitles = match global_or(get("media-subtitles"), &global.media_subtitles) {
        None => SubtitleMode::Sidecar,
        Some(v) => taiji_media::parse_subtitles(v)
            .map_err(|e| invalid(format!("--media-subtitles: {e}")))?,
    };
    let audio_lang = match global_or(
        get("media-audio-lang"),
        global.media_audio_lang.as_deref().unwrap_or(""),
    ) {
        None => None,
        Some(v) => taiji_media::parse_audio_lang(v)
            .map_err(|e| invalid(format!("--media-audio-lang: {e}")))?,
    };
    let subtitle_lang = match get("sub-lang") {
        None => None,
        Some(v) => taiji_media::parse_audio_lang(v).map_err(|e| invalid(format!("--sub: {e}")))?,
    };
    // Selection-source precedence (the exclusivity check is
    // per-task-only: a session-global variant policy never conflicts
    // with a per-task selector — the global is the absent-key
    // default, not a second selection source):
    // per-task media-selector > per-task media-variant-policy >
    // the session global's variant policy.
    let per_task_policy = get("media-variant-policy");
    let policy_source = merge_global_or(per_task_policy, &global.media_variant_policy);
    // The policy rides BOTH faces (the DASH scope item): the parsed
    // value threads to `MediaRunConfig::variant_policy`, where the
    // DASH representations select under it with equivalent effect
    // (highest|resolution=<H>|bandwidth=<B> — the full policy semantics,
    // including the bandwidth cap the selector projection cannot
    // spell); the projection string below keeps serving the HLS
    // tree face (unchanged).
    let variant_policy = match policy_source {
        Some(p) => taiji_media::VariantPolicy::parse(p)
            .map_err(|e| invalid(format!("--media-variant-policy: {e}")))?,
        None => taiji_media::VariantPolicy::Highest,
    };
    let selector = if let Some(s) = get("media-selector") {
        if per_task_policy.is_some() {
            return Err(invalid(
                "media-selector and media-variant-policy are exclusive (one selection source)"
                    .to_string(),
            ));
        }
        Some(s.to_string())
    } else if policy_source.is_some() {
        // The policy flag face projects into the selector's preset/
        // predicate layer: highest → `best`; resolution=H →
        // `res<=H`; bandwidth=B has no predicate form (the
        // selector's layer-3 escape hatch names ids, not caps) —
        // the flag's own parse still validates the value and the
        // full policy rides `variant_policy` above (the DASH line
        // consumes it directly; the HLS face falls to `best` — the
        // honest projection limit for that face, noted for the
        // unified-registration report).
        Some(match variant_policy {
            taiji_media::VariantPolicy::Highest => "best".to_string(),
            taiji_media::VariantPolicy::Resolution { height } => format!("res<={height}"),
            taiji_media::VariantPolicy::Bandwidth { .. } => "best".to_string(),
        })
    } else {
        None
    };
    let segment_concurrency = match global_or(
        get("media-segment-concurrency"),
        &global.media_segment_concurrency.to_string(),
    ) {
        None => taiji_media::DEFAULT_SEGMENT_CONCURRENCY,
        Some(v) => taiji_media::parse_segment_concurrency(v)
            .map_err(|e| invalid(format!("--media-segment-concurrency: {e}")))?,
    };
    let staging_quota_gib = match global_or(
        get("media-staging-quota-gib"),
        &global.media_staging_quota_gib.to_string(),
    ) {
        None => taiji_media::DEFAULT_STAGING_QUOTA_GIB,
        Some(v) => taiji_media::parse_staging_quota_gib(v)
            .map_err(|e| invalid(format!("--media-staging-quota-gib: {e}")))?,
    };
    let staging_dir = match global_or(
        get("media-staging-dir"),
        global.media_staging_dir.as_deref().unwrap_or(""),
    ) {
        None => None,
        Some(v) => Some(
            taiji_media::parse_staging_dir(v)
                .map_err(|e| invalid(format!("--media-staging-dir: {e}")))?,
        ),
    };
    let allow_private_key_url = match global_or(
        get("media-allow-private-key-url"),
        &global.media_allow_private_key_url.to_string(),
    ) {
        None => false,
        Some(v) => taiji_media::parse_allow_private_key_url(v)
            .map_err(|e| invalid(format!("--media-allow-private-key-url: {e}")))?,
    };
    let ffmpeg_path = match global_or(get("media-ffmpeg-path"), &global.media_ffmpeg_path) {
        None => FfmpegPathSpec::Auto,
        Some(v) => taiji_media::parse_ffmpeg_path(v)
            .map_err(|e| invalid(format!("--media-ffmpeg-path: {e}")))?,
    };
    let muxer = match get("media-muxer") {
        None => MuxerSpec::Auto,
        Some(v) => {
            taiji_media::parse_muxer(v).map_err(|e| invalid(format!("--media-muxer: {e}")))?
        }
    };
    let output_format = match get("media-output-format") {
        None => OutputFormat::Mp4,
        Some(v) => taiji_media::parse_output_format(v)
            .map_err(|e| invalid(format!("--media-output-format: {e}")))?,
    };
    let no_metadata = match get("no-meta") {
        None => false,
        Some(v) => v
            .parse::<bool>()
            .map_err(|_| invalid("--no-meta expects true|false".to_string()))?,
    };
    // The product faces' task flags: session-global defaults,
    // per-task values win (the family's merge rule).
    let archive = match global_or(get("media-archive"), &global.media_archive.to_string()) {
        None => false,
        Some(v) => taiji_media::parse_media_archive(v)
            .map_err(|e| invalid(format!("--media-archive: {e}")))?,
    };
    let info_json = match global_or(get("media-info-json"), &global.media_info_json.to_string()) {
        None => false,
        Some(v) => taiji_media::parse_media_info_json(v)
            .map_err(|e| invalid(format!("--media-info-json: {e}")))?,
    };
    Ok(MediaRunConfig {
        gid: String::new(),
        url: url.to_string(),
        output_dir,
        out: get("out").map(str::to_string),
        selector,
        variant_policy,
        audio_lang,
        subtitles,
        subtitle_lang,
        template: get("media-template").map(str::to_string),
        no_metadata,
        archive,
        info_json,
        cookies: cookies
            .iter()
            .map(|c| (c.name.clone(), c.value.clone()))
            .collect(),
        request: Box::new(media_request_options(options, global.interface)?),
        allow_private_key_url,
        segment_concurrency,
        staging_quota_gib,
        staging_dir,
        ffmpeg_path,
        muxer,
        output_format,
        restore: None,
        probe_snapshot: None,
        persist: None,
        ffmpeg: None,
        resolver: None,
        recovered_tree: None,
        // The synthesis gate is a runtime injection (spawn_media_driver
        // pairs it with the actor's permit map); the parse face passes
        // None (the bare-run passthrough shape).
        gate: None,
        // The job's own play-while-downloading registry: every run
        // publishes its plan here, the session's preview and progress
        // faces read it between runs too.
        preview: Some(Arc::new(taiji_media::PreviewFeed::default())),
    })
}

impl SessionActor {
    /// The media task's event sink: publishes phase/warning notes to
    /// the media extension bus (`taiji.media.phaseChanged`, the
    /// bypass face) with the task's gid stamped. A phase tracker cell rides
    /// along so warning payloads carry the task's current phase (an
    /// alarm is not a transition — the payload's `warning` face
    /// distinguishes the two).
    pub(super) fn media_note_sink(
        &self,
        gid: Gid,
        tracker: Arc<StdMutex<MediaPhase>>,
    ) -> MediaNoteSink {
        let bus = self.media_bus.clone();
        Arc::new(move |note: &MediaNote| {
            let event = match note {
                MediaNote::Phase(p) => {
                    if let Ok(mut t) = tracker.lock() {
                        *t = *p;
                    }
                    MediaEvent {
                        gid,
                        phase: *p,
                        phase_detail: None,
                        warning: None,
                    }
                }
                MediaNote::PausedWithMemory(p) => {
                    if let Ok(mut t) = tracker.lock() {
                        *t = MediaPhase::Paused;
                    }
                    MediaEvent {
                        gid,
                        phase: MediaPhase::Paused,
                        phase_detail: Some(p.as_str().to_string()),
                        warning: None,
                    }
                }
                MediaNote::Warning { code, message } => {
                    let phase = tracker.lock().map(|t| *t).unwrap_or(MediaPhase::Queued);
                    MediaEvent {
                        gid,
                        phase,
                        phase_detail: None,
                        warning: Some(MediaWarning {
                            code: code.to_string(),
                            message: message.clone(),
                        }),
                    }
                }
            };
            let _ = bus.send(event);
        })
    }

    /// Spawn the media driver (the `Job::Media` activation face):
    /// runs the pipeline on the task token, publishing notes to the
    /// media bus; the watcher maps the terminal outcome to a
    /// TaskNotice. Returns the live-state handle + the abort handle.
    /// Async: the session's ffmpeg discovery cache resolution awaits
    /// (one discovery per session — the discovery assertion face is
    /// expensive; a miss caches as absent until restart).
    ///
    /// Runtime injections (the cfg is otherwise the job payload's):
    /// the persist handle, the session ffmpeg cache, and — since
    /// the four-pool work — the **synthesis gate**: the actor
    /// pairs a gate here (the wait end rides `cfg.gate` into the
    /// driver; the permit end lands in the actor's gate map, consumed
    /// by pump_all's budget-gated synthesis segment). The gate's
    /// arrival notice enqueues `TaskNotice::SynthesisGate` on the
    /// actor's private notice channel (the pipeline → TaskNotice link
    /// shape the card fixes; zero new channels — the same mpsc the
    /// watcher and the hook relay share).
    pub(super) async fn spawn_media_driver(
        &self,
        gid: Gid,
        mut cfg: MediaRunConfig,
        token: CancellationToken,
        pause: Arc<AtomicBool>,
    ) -> (
        Arc<StdMutex<crate::session::media::MediaLiveState>>,
        tokio::task::AbortHandle,
        crate::session::media::SynthesisGatePermit,
    ) {
        cfg.gid = gid.to_string();
        // Activation supplies the writer shared with this task and its callbacks.
        // The synthesis gate pair: the driver holds the
        // wait end; the caller stores the permit end in the actor's
        // gate map (returned alongside — the map insert needs &mut
        // self, so the caller wires it after this &self spawn).
        let notice_events = self.events.clone();
        let (gate_permit, gate_wait) =
            crate::session::media::SynthesisGate::pair(Arc::new(move || {
                let events = notice_events.clone();
                Box::pin(async move {
                    // The arrival notice (the Downloading → Processing
                    // boundary): the actor releases the download slot
                    // and parks the task into proc_wait, then pumps —
                    // the permit fires from the synthesis segment
                    // within budget. A full channel waits here (the
                    // actor drains promptly; dropping a gate notice
                    // would hang the task, so never try_send).
                    let _ = events.send(super::TaskNotice::SynthesisGate { gid }).await;
                }) as futures::future::BoxFuture<'static, ()>
            }));
        cfg.gate = Some(gate_wait);
        if cfg.ffmpeg.is_none() {
            let cached = {
                let cache = crate::lock(&self.media_ffmpeg);
                cache.clone()
            };
            cfg.ffmpeg = match cached {
                Some(hit) => hit,
                None => {
                    let discovered = crate::session::media::discover_runtime(&cfg.ffmpeg_path)
                        .await
                        .ok();
                    crate::lock(&self.media_ffmpeg).clone_from(&Some(discovered.clone()));
                    discovered
                }
            };
        }
        let live = MediaLive::new();
        let live_state = live.share();
        let tracker = Arc::new(StdMutex::new(MediaPhase::Resolving));
        let notes = self.media_note_sink(gid, tracker);
        let events = self.events.clone();
        // The panic gate: the driver JoinHandle is consumed
        // here — never dropped bare — and the pipeline future runs
        // under catch_unwind. Pre-fix, a panic inside the driver task
        // (e.g. the bmff box-arithmetic wrap) killed the task silently:
        // TaskNotice::Ended never fired, the task zombie'd in the
        // running set with its row stuck mid-phase and only a stderr
        // print. Now the panic maps to the task-level Error terminal
        // (media_panic_terminal) and the Ended notice always fires.
        let cfg_for_panic = cfg.clone();
        let live_for_panic = live.share();
        let join = tokio::spawn(async move {
            let pipeline =
                crate::session::media::run_media_task(cfg, live_state, notes, token, pause);
            let end = match futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(pipeline))
                .await
            {
                Ok(end) => end,
                Err(panic) => {
                    crate::session::media::media_panic_terminal(
                        &cfg_for_panic,
                        &live_for_panic,
                        panic_text(&panic),
                    )
                    .await
                }
            };
            let _ = events
                .send(super::TaskNotice::Ended {
                    gid,
                    outcome: super::TaskOutcome::Media(end),
                })
                .await;
        });
        (live.share(), join.abort_handle(), gate_permit)
    }
}

/// Best-effort panic-payload → text (the driver gate's message face;
/// non-string payloads degrade to a type name).
fn panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = panic.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The global-defaults merge is live (the changeGlobalOption face
    /// is consumed, not just echoed): absent per-task keys fall back
    /// to the session globals; a present per-task key wins; a default
    /// session keeps the taiji-media constants (zero change).
    #[test]
    fn media_options_merge_global_defaults() {
        let global = crate::session::options::GlobalOptions {
            media_variant_policy: "resolution=720".into(),
            media_audio_lang: Some("zh-Hans".into()),
            media_subtitles: "none".into(),
            media_segment_concurrency: 16,
            media_staging_quota_gib: 10,
            media_staging_dir: Some("/tmp/stage".into()),
            media_allow_private_key_url: true,
            media_ffmpeg_path: "path:/opt/ff".into(),
            ..Default::default()
        };
        // Absent per-task keys: every field takes the global.
        let cfg = media_cfg_from_options("https://x.test/m.m3u8", &BTreeMap::new(), &[], &global)
            .unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(cfg.selector.as_deref(), Some("res<=720"));
        assert_eq!(cfg.audio_lang.as_deref(), Some("zh-hans"));
        assert_eq!(cfg.subtitles, SubtitleMode::None);
        assert_eq!(cfg.segment_concurrency, 16);
        assert_eq!(cfg.staging_quota_gib, 10);
        assert_eq!(
            cfg.staging_dir.as_ref().and_then(|p| p.to_str()),
            Some("/tmp/stage")
        );
        assert!(cfg.allow_private_key_url);
        assert_eq!(
            cfg.ffmpeg_path,
            FfmpegPathSpec::PathOptIn(PathBuf::from("/opt/ff"))
        );
        // A present per-task key wins over the global.
        let per_task = BTreeMap::from([
            ("media-subtitles".to_string(), "sidecar".to_string()),
            ("media-segment-concurrency".to_string(), "4".to_string()),
        ]);
        let cfg = media_cfg_from_options("https://x.test/m.m3u8", &per_task, &[], &global)
            .unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(cfg.subtitles, SubtitleMode::Sidecar, "per-task wins");
        assert_eq!(cfg.segment_concurrency, 4, "per-task wins");
        assert_eq!(cfg.audio_lang.as_deref(), Some("zh-hans"), "global fills");
        // A default session: the taiji-media constants (zero change —
        // the default global policy `highest` materializes as the
        // `best` preset, the same selection the absent-selector
        // default always meant).
        let cfg = media_cfg_from_options(
            "https://x.test/m.m3u8",
            &BTreeMap::new(),
            &[],
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(cfg.selector.as_deref(), Some("best"));
        assert_eq!(
            cfg.segment_concurrency,
            taiji_media::DEFAULT_SEGMENT_CONCURRENCY
        );
        assert_eq!(cfg.subtitles, SubtitleMode::Sidecar);
        assert!(!cfg.allow_private_key_url);
    }

    fn parse(options: &[(&str, &str)], cookies: &[TaskCookieSpec]) -> MediaRunConfig {
        let options: BTreeMap<String, String> = options
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        media_cfg_from_options(
            "https://x.test/m.m3u8",
            &options,
            cookies,
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("parse: {e}"))
    }

    fn parse_error(options: &[(&str, &str)]) -> String {
        let options: BTreeMap<String, String> = options
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        media_cfg_from_options("https://x.test/m.m3u8", &options, &[], &Default::default())
            .err()
            .unwrap_or_else(|| panic!("{options:?} must be rejected"))
            .to_string()
    }

    /// The request keys are the HTTP task face's own: same names, same
    /// value domains, parsed by its drivers. Everything given lands on
    /// the task's request face (identity, transport, retry budget).
    #[test]
    fn media_request_keys_parse_through_the_http_face() {
        let cfg = parse(
            &[
                ("header", "Referer: https://x.test/page\nX-Token: abc"),
                ("user-agent", "motrix/1"),
                ("http-user", "u"),
                ("http-passwd", "p"),
                ("all-proxy", "http://127.0.0.1:7890"),
                ("https-proxy", "http://127.0.0.1:7891"),
                ("check-certificate", "false"),
                ("timeout", "30"),
                ("connect-timeout", "7"),
                ("max-tries", "9"),
                ("retry-wait", "3"),
            ],
            &[],
        );
        let request = &cfg.request;
        assert_eq!(request.identity.user_agent.as_deref(), Some("motrix/1"));
        assert_eq!(
            request.identity.headers,
            vec![
                ("Referer".to_string(), "https://x.test/page".to_string()),
                ("X-Token".to_string(), "abc".to_string()),
            ]
        );
        assert!(
            matches!(
                &request.identity.auth,
                Some(taiji_segment::traits::AuthScheme::Basic { user, passwd })
                    if user == "u" && passwd == "p"
            ),
            "{:?}",
            request.identity.auth
        );
        assert_eq!(
            request.client.proxy.as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            request.client.proxy_https.as_deref(),
            Some("http://127.0.0.1:7891")
        );
        assert!(request.client.accept_invalid_certs);
        assert_eq!(request.client.read_timeout, Duration::from_secs(30));
        assert_eq!(request.client.connect_timeout, Duration::from_secs(7));
        assert_eq!(request.retry.max_tries, 9);
        assert_eq!(request.retry.base_wait, Duration::from_secs(3));
        // A task without keys is unchanged: the default transport, no
        // identity, the media retry cadence (not the HTTP face's 0 s).
        let bare = parse(&[], &[]);
        assert!(
            *bare.request == MediaRequestOptions::default(),
            "a task without request keys starts from the default face"
        );
        assert_eq!(bare.request.retry.base_wait, Duration::from_millis(250));
        assert_eq!(bare.request.client.proxy, None);
        assert!(bare.request.identity.headers.is_empty());
    }

    /// `referer` is its own key (the HTTP face's domain-2 knob), and the
    /// session's egress bind lands on the task's transport.
    #[test]
    fn media_request_referer_and_session_egress() {
        let options = BTreeMap::from([("referer".to_string(), "https://x.test/".to_string())]);
        let cfg =
            media_cfg_from_options("https://x.test/m.m3u8", &options, &[], &Default::default())
                .unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(
            cfg.request.identity.referer.as_deref(),
            Some("https://x.test/")
        );
        assert_eq!(cfg.request.client.local_address, None);
        let global = crate::session::options::GlobalOptions {
            interface: Some(
                "192.0.2.10"
                    .parse()
                    .unwrap_or_else(|_| panic!("literal address")),
            ),
            ..Default::default()
        };
        let cfg = media_cfg_from_options("https://x.test/m.m3u8", &options, &[], &global)
            .unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(
            cfg.request.client.local_address,
            Some(
                "192.0.2.10"
                    .parse()
                    .unwrap_or_else(|_| panic!("literal address"))
            )
        );
    }

    /// A value violation is the HTTP face's own rejection
    /// (`taiji.option.invalid`, its wording); the HTTP face's
    /// scheduling keys are not media options.
    #[test]
    fn media_request_keys_reject_out_of_domain_values() {
        for (key, value, needle) in [
            ("all-proxy", "socks5://127.0.0.1:7891", "--all-proxy"),
            ("https-proxy", "not a url", "--https-proxy"),
            ("header", "X-Broken", "--header"),
            ("check-certificate", "maybe", "--check-certificate"),
            ("timeout", "0", "--timeout"),
            ("connect-timeout", "0", "--connect-timeout"),
            ("max-tries", "-1", "--max-tries"),
            ("retry-wait", "1.5", "--retry-wait"),
        ] {
            let error = parse_error(&[(key, value)]);
            assert!(error.contains("taiji.option.invalid"), "{key}: {error}");
            assert!(error.contains(needle), "{key}: {error}");
        }
        for key in [
            "split",
            "min-split-size",
            "max-connection-per-server",
            "http-scheduler",
            "http-block-size",
            "http-accept-gzip",
            "http-protocol",
            "load-cookies",
            "http-resume-context",
            "http-incomplete-suffix",
        ] {
            let error = parse_error(&[(key, "1")]);
            assert!(
                error.contains("unknown media option"),
                "{key}: not a media option: {error}"
            );
        }
    }

    /// changeOption's media arm merges like the HTTP face: a key
    /// present replaces its member (the `header` key, the whole set), an
    /// absent key keeps its value, a blank value counts as absent. The
    /// face stays in memory — the patch returns it, nothing is written.
    #[test]
    fn media_request_patch_merges_like_the_http_face() {
        let current = &parse(
            &[
                ("header", "X-Token: abc\nAccept: */*"),
                ("referer", "https://x.test/"),
                ("user-agent", "motrix/1"),
                ("all-proxy", "http://127.0.0.1:7890"),
                ("timeout", "30"),
            ],
            &[],
        )
        .request;
        let patch = |keys: &[(&str, &str)]| {
            let options: BTreeMap<String, String> = keys
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            media_request_patch(&options, current)
        };
        let next = patch(&[("referer", "https://y.test/"), ("header", "Y: 2")])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(next.identity.referer.as_deref(), Some("https://y.test/"));
        assert_eq!(
            next.identity.headers,
            vec![("Y".to_string(), "2".to_string())]
        );
        // The keys the payload did not name keep their values.
        assert_eq!(next.identity.user_agent.as_deref(), Some("motrix/1"));
        assert_eq!(next.client.proxy.as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(next.client.read_timeout, Duration::from_secs(30));
        // A blank value is an absent key (the HTTP convention: the
        // merge adds and replaces, it does not remove a member).
        let kept = patch(&[("header", "  "), ("referer", "")]).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            kept == **current,
            "a blank value is an absent key: the face is unchanged"
        );
        // The egress bind survives a patch (the patch base is the
        // task's face, not a fresh one).
        let bound = media_request_options(
            &BTreeMap::from([("referer".to_string(), "https://x.test/".to_string())]),
            Some(
                "192.0.2.10"
                    .parse()
                    .unwrap_or_else(|_| panic!("literal address")),
            ),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let next = media_request_patch(
            &BTreeMap::from([("user-agent".to_string(), "motrix/2".to_string())]),
            &bound,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            next.client.local_address,
            Some(
                "192.0.2.10"
                    .parse()
                    .unwrap_or_else(|_| panic!("literal address"))
            )
        );
        // A violation rejects the whole call with the HTTP wording and
        // leaves nothing to apply.
        let error = patch(&[("user-agent", "motrix/2"), ("timeout", "0")])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("taiji.option.invalid"), "{error}");
        assert!(error.contains("--timeout"), "{error}");
    }

    /// getOption echoes the face in the HTTP face's value forms: the
    /// keys that differ from a fresh face, the header lines the task
    /// sends (a manual `Cookie:` line is not among them once the task
    /// carries structured cookies), `max-tries` unlimited as "0".
    #[test]
    fn media_request_echo_shows_the_lines_the_task_sends() {
        assert!(media_request_option_echo(&MediaRequestOptions::default(), &[]).is_empty());
        let face = parse(
            &[
                ("header", "X-Token: abc"),
                ("user-agent", "motrix/1"),
                ("referer", "https://x.test/"),
                ("http-user", "u"),
                ("http-passwd", "p"),
                ("all-proxy", "http://127.0.0.1:7890"),
                ("https-proxy", "http://127.0.0.1:7891"),
                ("check-certificate", "false"),
                ("timeout", "30"),
                ("connect-timeout", "7"),
                ("max-tries", "0"),
                ("retry-wait", "3"),
            ],
            &[],
        )
        .request;
        let echo = media_request_option_echo(&face, &[]);
        let as_map: BTreeMap<&str, &str> =
            echo.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            as_map,
            BTreeMap::from([
                ("header", "X-Token: abc"),
                ("user-agent", "motrix/1"),
                ("referer", "https://x.test/"),
                ("http-user", "u"),
                ("http-passwd", "p"),
                ("all-proxy", "http://127.0.0.1:7890"),
                ("https-proxy", "http://127.0.0.1:7891"),
                ("check-certificate", "false"),
                ("timeout", "30"),
                ("connect-timeout", "7"),
                ("max-tries", "0"),
                ("retry-wait", "3"),
            ])
        );
        // A manual cookie line yields to the structured set at the
        // point of use, so it is not echoed as a line the task sends.
        let face = parse(&[("header", "Cookie: a=1\nX-Keep: yes")], &[]).request;
        let echo = media_request_option_echo(&face, &[]);
        assert_eq!(
            echo.get("header").map(String::as_str),
            Some("Cookie: a=1\nX-Keep: yes")
        );
        let echo = media_request_option_echo(&face, &[("sid".to_string(), "s3".to_string())]);
        assert_eq!(echo.get("header").map(String::as_str), Some("X-Keep: yes"));
    }

    /// The request keys are registered on the option face (the unknown-
    /// key gate lists them) and are exactly the parsed set.
    #[test]
    fn media_request_keys_are_option_keys() {
        for key in MEDIA_REQUEST_KEYS {
            assert!(
                MEDIA_OPTION_KEYS.contains(key),
                "{key}: missing from MEDIA_OPTION_KEYS"
            );
        }
    }

    /// The probe face takes the request keys but the retry pair (its
    /// one fetch is a single attempt) over the same base (the media
    /// retry cadence, the session's egress bind) and nothing else: a
    /// task-level key and a retry key are unknown there, a bad value
    /// keeps the HTTP wording.
    #[test]
    fn probe_takes_the_request_keys_but_the_retry_pair() {
        let interface = Some(
            "192.0.2.10"
                .parse()
                .unwrap_or_else(|_| panic!("literal address")),
        );
        let options = BTreeMap::from([
            ("referer".to_string(), "https://x.test/".to_string()),
            ("header".to_string(), "X-Token: abc".to_string()),
            ("all-proxy".to_string(), "http://127.0.0.1:7890".to_string()),
        ]);
        let request = media_probe_request(&options, interface).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(request.identity.referer.as_deref(), Some("https://x.test/"));
        assert_eq!(request.identity.headers.len(), 1);
        assert_eq!(
            request.client.proxy.as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(request.retry, media_default_retry());
        assert_eq!(request.client.local_address, interface);

        for key in [
            "dir",
            "probe-token",
            "media-selector",
            "split",
            "max-tries",
            "retry-wait",
        ] {
            let error =
                media_probe_request(&BTreeMap::from([(key.to_string(), "3".to_string())]), None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
            assert!(
                error.contains(&format!("unknown media option {key:?}")),
                "{key}: {error}"
            );
        }
        let error = media_probe_request(
            &BTreeMap::from([("max-tries".to_string(), "3".to_string())]),
            None,
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(error.contains("single attempt"), "{error}");
        let error = media_probe_request(
            &BTreeMap::from([("timeout".to_string(), "0".to_string())]),
            None,
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(error.contains("--timeout"), "{error}");
        // The two probe-refused keys are exactly the retry pair, and
        // the task's request keys are the probe's plus that pair.
        let mut union: Vec<&str> = MEDIA_PROBE_KEYS.to_vec();
        union.extend_from_slice(MEDIA_RETRY_KEYS);
        union.sort_unstable();
        let mut task_keys = MEDIA_REQUEST_KEYS.to_vec();
        task_keys.sort_unstable();
        assert_eq!(union, task_keys);
    }

    /// The HTTP task a direct link converts to carries the media task's
    /// request face member for member.
    #[test]
    fn direct_link_keeps_the_media_request_face() {
        let cfg = parse(
            &[
                ("header", "X-Token: abc"),
                ("user-agent", "motrix/1"),
                ("referer", "https://x.test/"),
                ("http-user", "u"),
                ("http-passwd", "p"),
                ("all-proxy", "http://127.0.0.1:7890"),
                ("timeout", "30"),
                ("max-tries", "9"),
                ("retry-wait", "3"),
            ],
            &[],
        );
        let http = http_task::HttpTaskOpts::from(&*cfg.request);
        assert_eq!(http.headers, cfg.request.identity.headers);
        assert_eq!(http.user_agent, cfg.request.identity.user_agent);
        assert_eq!(http.referer, cfg.request.identity.referer);
        assert_eq!(http.auth, cfg.request.identity.auth);
        assert_eq!(http.proxy, cfg.request.client.proxy);
        assert_eq!(http.proxy_https, cfg.request.client.proxy_https);
        assert_eq!(
            http.accept_invalid_certs,
            cfg.request.client.accept_invalid_certs
        );
        assert_eq!(http.read_timeout, cfg.request.client.read_timeout);
        assert_eq!(http.connect_timeout, cfg.request.client.connect_timeout);
        assert_eq!(http.retry, cfg.request.retry);
        // The scheduling face is the HTTP default, not something the
        // media keys could have touched.
        assert_eq!(http.split, http_task::HttpTaskOpts::default().split);
        assert_eq!(
            http.max_conn_per_server,
            http_task::HttpTaskOpts::default().max_conn_per_server
        );
    }

    /// Panic-gate unit: a panicking pipeline future maps
    /// to the task-level Error terminal (inherited
    /// `taiji.media.staging` code, message carrying the panic text)
    /// and flips the live phase to Error — the actor's Ended notice
    /// therefore always lands on a terminal state, never a zombie.
    /// (The end-to-end shape — crafted media bytes reaching the
    /// synthesis fold — is pinned by taiji-core's
    /// `media_negative::crafted_bmff_bytes_error_not_zombie`.)
    #[tokio::test]
    async fn panic_gate_maps_panic_to_error_terminal() {
        use crate::session::media::{MediaLive, media_panic_terminal};
        use taiji_media::MediaPhase;
        let cfg = media_cfg_from_options(
            "https://x.test/m.m3u8",
            &BTreeMap::new(),
            &[],
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("parse: {e}"));
        let live = MediaLive::new();
        let live_state = live.share();
        let panic_payload = Box::new("boom: crafted box arithmetic");
        let payload_ref: &(dyn std::any::Any + Send) = panic_payload.as_ref();
        let end = media_panic_terminal(&cfg, &live_state, panic_text(payload_ref)).await;
        match end {
            crate::session::media::MediaEnd::Failed { code, message } => {
                assert_eq!(code, "taiji.media.staging", "inherited code, no new mint");
                assert!(
                    message.contains("panicked") && message.contains("boom"),
                    "message carries the panic text: {message}"
                );
            }
            other => panic!("unexpected terminal {other:?}"),
        }
        assert_eq!(
            live_state
                .lock()
                .map(|st| st.phase)
                .unwrap_or(MediaPhase::Queued),
            MediaPhase::Error,
            "the live phase flips to Error"
        );
    }
}
