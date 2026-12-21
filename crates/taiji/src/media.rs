//! `taiji media` subcommand: the doctor face + the media
//! download face.
//!
//! `taiji media <url> [--selector] [--sub lang] [--no-meta]` — the
//! one-shot download: the SessionActor is bootstrapped directly (the
//! same shape as `taiji http`: session-store persistence + bootstrap
//! recovery; no RPC server), the task is added via the addMedia
//! session face, and the CLI polls to the terminal state. The flag
//! family rides the `--media-*` require_equals discipline.
//!
//! The request face rides the `taiji http` flag names (`--header`,
//! `--user-agent`, `--referer`, `--http-user`/`--http-passwd`, the
//! proxy slots and their credentials, `--check-certificate`,
//! `--ca-certificate`, `--timeout`, `--connect-timeout`,
//! `--max-tries`, `--retry-wait`): relayed verbatim into the addMedia
//! options, effective on every request the task makes (the manifest,
//! the playlists, the key replies, the segments).
//!
//! Exit codes: 0 = the product is in place; 1 = the task failed or
//! was interrupted; 2 = session/option errors (the
//! `taiji.option.invalid` value-domain rejection included).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use tracing::{error, info, warn};

use taiji_core::session::{
    CommandReply, GlobalOptions, SessionActor, SessionCommand, SessionError, SessionOptions,
    StatusKind, TorrentStatusView,
};

/// Status-polling interval (the http face's cadence).
const STATUS_POLL: Duration = Duration::from_millis(200);
/// Shutdown budget (the http face's 1s).
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(1);

/// `media` subcommand tree.
#[derive(Debug, Args)]
pub struct MediaArgs {
    #[command(subcommand)]
    command: MediaSubcommand,
}

/// `media` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum MediaSubcommand {
    /// ffmpeg/ffprobe health check: discovery + version/license gate +
    /// capability table (human-readable by default, `--json` for
    /// machines).
    Doctor(DoctorArgs),
    /// One-shot media download (the addMedia session face; the
    /// SessionActor runs in-process with session-store persistence).
    #[command(alias = "get")]
    Download(Box<MediaDownloadArgs>),
}

/// `doctor` arguments.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit the machine-readable JSON report instead of the human
    /// rendering.
    #[arg(long)]
    pub json: bool,
}

/// `media download` arguments (`taiji media <url>`'s shape — the URL
/// rides the positional).
#[derive(Debug, Args)]
pub struct MediaDownloadArgs {
    /// The media entry URL (an HLS manifest; a direct media file
    /// routes to the HTTP task family automatically).
    pub url: String,

    /// Download directory.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,

    /// Output base name (pre-template; the expansion + sanitization
    /// red line applies downstream).
    #[arg(long, require_equals = true)]
    pub out: Option<String>,

    /// The three-layer selector (`best`/`best-combined`/`audio-only`
    /// | predicates `res<=`, `codec!=`, `lang=`, `ext=` | escape hatch
    /// `format_id=v0,a1`).
    #[arg(long, require_equals = true)]
    pub selector: Option<String>,

    /// Subtitle language (RFC 5646 prefix; sidecar mode; a preference
    /// that matches no rendition downloads none).
    #[arg(long = "sub", value_name = "LANG", require_equals = true)]
    pub sub_lang: Option<String>,

    /// Skip metadata embedding (the 0.3 value domain is
    /// manifest-available anyway; the flag rides for the bridge era).
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    pub no_meta: bool,

    /// Output template (0.3 fields: {title}{id}{ext}{res}{lang}
    /// {playlist_index}; the expansion result is force-sanitized).
    #[arg(long, require_equals = true)]
    pub template: Option<String>,

    /// Session database path (resume truth).
    #[arg(long, default_value = "taiji.sqlite3")]
    pub sqlite3_db_path: PathBuf,

    // ---- The unified-registration flag family (require_equals
    // discipline; the parse/validation source = taiji-media's
    // option faces, relayed verbatim into the addMedia options) ----
    /// Variant policy: highest|resolution=<H>|bandwidth=<B>.
    #[arg(long, require_equals = true)]
    pub media_variant_policy: Option<String>,

    /// Audio language (RFC 5646 prefix).
    #[arg(long, require_equals = true)]
    pub media_audio_lang: Option<String>,

    /// Subtitles: sidecar|none.
    #[arg(long, require_equals = true)]
    pub media_subtitles: Option<String>,

    /// Per-task segment concurrency (1..=64).
    #[arg(long, require_equals = true)]
    pub media_segment_concurrency: Option<String>,

    /// Staging quota (GiB).
    #[arg(long, require_equals = true)]
    pub media_staging_quota_gib: Option<String>,

    /// Staging root directory.
    #[arg(long, require_equals = true)]
    pub media_staging_dir: Option<String>,

    /// Allow private-network key/segment URLs (SSRF line).
    #[arg(long, require_equals = true)]
    pub media_allow_private_key_url: Option<String>,

    /// ffmpeg discovery input: auto|<dir>|path:<dir>.
    #[arg(long, require_equals = true)]
    pub media_ffmpeg_path: Option<String>,

    /// Record this download in the media archive + refuse duplicate
    /// entries (default false; the archive's sensitivity = browsing
    /// history — clear it with --media-archive-clear or the
    /// taiji.clearMediaArchive RPC).
    #[arg(long, require_equals = true)]
    pub media_archive: Option<String>,

    /// Write the whitelisted, redacted `<product>.info.json` sidecar
    /// at completion (default false; orthogonal to --no-meta).
    #[arg(long, require_equals = true)]
    pub media_info_json: Option<String>,

    /// One-shot full archive clear **before** this download runs (the
    /// taiji.clearMediaArchive RPC's CLI counterpart; after a clear
    /// the same fingerprints re-download).
    #[arg(long, require_equals = true)]
    pub media_archive_clear: Option<String>,

    // ---- The request face (the `taiji http` flag names, the same value
    // domains; relayed verbatim into the addMedia options) ----
    /// Extra request headers (aria2-compatible name `--header`,
    /// repeatable; each `Name: value`).
    #[arg(long = "header", action = clap::ArgAction::Append)]
    pub headers: Vec<String>,
    /// User-Agent (aria2-compatible name `--user-agent`).
    #[arg(long)]
    pub user_agent: Option<String>,
    /// Referer header (aria2-compatible name `--referer`).
    #[arg(long)]
    pub referer: Option<String>,
    /// HTTP auth user (aria2-compatible name `--http-user`).
    #[arg(long)]
    pub http_user: Option<String>,
    /// HTTP auth password (aria2-compatible name `--http-passwd`).
    #[arg(long)]
    pub http_passwd: Option<String>,
    /// Global proxy (aria2-compatible name `--all-proxy`; http/https
    /// proxy URL, credentials via the URL userinfo or
    /// --http-proxy-user/--http-proxy-passwd).
    #[arg(long)]
    pub all_proxy: Option<String>,
    /// The same proxy slot under the aria2-compatible name
    /// `--http-proxy` (mutually exclusive with --all-proxy).
    #[arg(long = "http-proxy")]
    pub http_proxy: Option<String>,
    /// Proxy auth user (aria2-compatible name `--http-proxy-user`;
    /// folded into the all-slot URL's userinfo).
    #[arg(long = "http-proxy-user")]
    pub http_proxy_user: Option<String>,
    /// Proxy auth password (aria2-compatible name
    /// `--http-proxy-passwd`; same folding rule).
    #[arg(long = "http-proxy-passwd")]
    pub http_proxy_passwd: Option<String>,
    /// HTTPS-dedicated proxy (aria2-compatible name `--https-proxy`;
    /// ahead of --all-proxy for https targets).
    #[arg(long = "https-proxy")]
    pub https_proxy: Option<String>,
    /// HTTPS proxy auth user (aria2-compatible name
    /// `--https-proxy-user`).
    #[arg(long = "https-proxy-user")]
    pub https_proxy_user: Option<String>,
    /// HTTPS proxy auth password (aria2-compatible name
    /// `--https-proxy-passwd`).
    #[arg(long = "https-proxy-passwd")]
    pub https_proxy_passwd: Option<String>,
    /// TLS certificate verification switch (aria2-compatible name
    /// `--check-certificate`, default true; false = verification off).
    #[arg(long, action = clap::ArgAction::Set, num_args(0..=1), require_equals(true), default_missing_value = "true")]
    pub check_certificate: Option<bool>,
    /// CA certificate file (aria2-compatible name `--ca-certificate`,
    /// PEM format; replaces the platform trust roots).
    #[arg(long = "ca-certificate", value_name = "FILE")]
    pub ca_certificate: Option<String>,
    /// Read timeout in seconds (aria2-compatible name `--timeout`).
    #[arg(long)]
    pub timeout: Option<u64>,
    /// Connection timeout in seconds (aria2-compatible name
    /// `--connect-timeout`).
    #[arg(long)]
    pub connect_timeout: Option<u64>,
    /// Retry count per request (aria2-compatible name `--max-tries`;
    /// the media default 5, 0 = unlimited).
    #[arg(long = "max-tries")]
    pub max_tries: Option<u32>,
    /// Retry wait in seconds (aria2-compatible name `--retry-wait`;
    /// the media default is a quarter of a second).
    #[arg(long)]
    pub retry_wait: Option<u64>,
}

/// Entry point (`run(cli)` dispatch arm).
pub async fn run(args: MediaArgs) -> i32 {
    match args.command {
        MediaSubcommand::Doctor(doctor) => {
            let report = taiji_media::run_doctor(taiji_media::DoctorOptions {
                strictness: taiji_media::LicenseStrictness::Gate,
                explicit_dir: None,
                // Production shim host: this very executable (the `main`
                // entry routes the marker argv to
                // `taiji_media::exec_shim`).
                shim_program: None,
            })
            .await;
            if doctor.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        error!(target: "taiji::cli", "doctor report serialization: {e}");
                        return 2;
                    }
                }
            } else {
                print!("{}", report.render_human());
            }
            i32::from(report.red != 0)
        }
        MediaSubcommand::Download(args) => run_download(*args).await,
    }
}

/// The addMedia options payload assembled from the CLI flags. Err =
/// ambiguous proxy input or an ambiguous Referer face (`--referer` x a
/// `--header "Referer: ..."` line) — the `taiji http` rules and
/// wording, exit 2.
fn add_media_options(a: &MediaDownloadArgs) -> Result<BTreeMap<String, String>, String> {
    // A single Referer source: the dedicated slot and a manual header
    // line coexisting would send two Referer values.
    if a.referer.as_deref().is_some_and(|r| !r.trim().is_empty())
        && a.headers.iter().any(|h| {
            h.split_once(':')
                .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case("referer"))
        })
    {
        return Err(
            "taiji.option.invalid: --referer conflicts with an explicit \
             `--header \"Referer: ...\"` line (single Referer source)"
                .to_string(),
        );
    }
    let mut m = BTreeMap::new();
    m.insert("dir".into(), a.dir.display().to_string());
    if let Some(out) = &a.out {
        m.insert("out".into(), out.clone());
    }
    if let Some(sel) = &a.selector {
        m.insert("media-selector".into(), sel.clone());
    }
    if let Some(lang) = &a.sub_lang {
        m.insert("sub-lang".into(), lang.clone());
    }
    if a.no_meta {
        m.insert("no-meta".into(), "true".into());
    }
    if let Some(t) = &a.template {
        m.insert("media-template".into(), t.clone());
    }
    for (key, val) in [
        ("media-variant-policy", &a.media_variant_policy),
        ("media-audio-lang", &a.media_audio_lang),
        ("media-subtitles", &a.media_subtitles),
        ("media-segment-concurrency", &a.media_segment_concurrency),
        ("media-staging-quota-gib", &a.media_staging_quota_gib),
        ("media-staging-dir", &a.media_staging_dir),
        (
            "media-allow-private-key-url",
            &a.media_allow_private_key_url,
        ),
        ("media-ffmpeg-path", &a.media_ffmpeg_path),
        ("media-archive", &a.media_archive),
        ("media-info-json", &a.media_info_json),
    ] {
        if let Some(v) = val {
            m.insert(key.to_string(), v.clone());
        }
    }
    // The request face: one option key per flag, the value forms of the
    // `taiji http` payload (seconds for the timeouts and the retry
    // wait, `Name: value` lines joined with "\n").
    for (key, val) in [
        ("timeout", &a.timeout),
        ("connect-timeout", &a.connect_timeout),
        ("retry-wait", &a.retry_wait),
    ] {
        if let Some(v) = val {
            m.insert(key.to_string(), v.to_string());
        }
    }
    if let Some(v) = a.max_tries {
        m.insert("max-tries".to_string(), v.to_string());
    }
    for (key, val) in [
        ("user-agent", &a.user_agent),
        ("http-user", &a.http_user),
        ("http-passwd", &a.http_passwd),
        ("referer", &a.referer),
        ("ca-certificate", &a.ca_certificate),
    ] {
        if let Some(v) = val.as_deref().filter(|v| !v.trim().is_empty()) {
            m.insert(key.to_string(), v.trim().to_string());
        }
    }
    if !a.headers.is_empty() {
        m.insert("header".to_string(), a.headers.join("\n"));
    }
    if let Some(v) = a.check_certificate {
        m.insert("check-certificate".to_string(), v.to_string());
    }
    // The proxy slots resolve through the `taiji http` face's own fold
    // (slot union, credential folding, the ambiguous-input rejections).
    let proxies = resolved_proxies(a)?;
    if let Some(p) = proxies.all_proxy {
        m.insert("all-proxy".to_string(), p);
    }
    if let Some(p) = proxies.https_proxy {
        m.insert("https-proxy".to_string(), p);
    }
    Ok(m)
}

/// The proxy slots of the media face: the `taiji http` resolution run on
/// the same flag values (the ftp family has no media flag, so the fold
/// sees none).
fn resolved_proxies(a: &MediaDownloadArgs) -> Result<crate::http::ProxySlots, String> {
    crate::http::HttpArgs {
        all_proxy: a.all_proxy.clone(),
        http_proxy: a.http_proxy.clone(),
        http_proxy_user: a.http_proxy_user.clone(),
        http_proxy_passwd: a.http_proxy_passwd.clone(),
        https_proxy: a.https_proxy.clone(),
        https_proxy_user: a.https_proxy_user.clone(),
        https_proxy_passwd: a.https_proxy_passwd.clone(),
        ..Default::default()
    }
    .resolved_proxies()
}

/// The one-shot download drive (the http face's session shape).
async fn run_download(args: MediaDownloadArgs) -> i32 {
    // The option errors surface before any session work (exit 2).
    let add_options = match add_media_options(&args) {
        Ok(o) => o,
        Err(e) => {
            error!(target: "taiji::cli", "{e}");
            return 2;
        }
    };
    let _db_lock = match crate::http::acquire_db_lock(&args.sqlite3_db_path).await {
        Ok(l) => l,
        Err(code) => return code,
    };
    let (persist, persist_join) =
        match taiji_core::session::persist::import::open_session_writer_with_metrics(
            args.sqlite3_db_path.clone(),
        )
        .await
        {
            Ok((h, j)) => (Some(h), Some(j)),
            Err(e) => {
                error!(target: "taiji::cli", %e,
                    "cannot open session db; running WITHOUT persistence");
                (None, None)
            }
        };
    let options = SessionOptions {
        global: GlobalOptions {
            dir: args.dir.clone(),
            one_shot: true,
            ..Default::default()
        },
    };
    let (session, actor_join) = SessionActor::spawn_with_persist(options, persist);
    // The one-shot archive pre-clear (`--media-archive-clear`, the
    // taiji.clearMediaArchive RPC's CLI counterpart): validated at
    // flag-parse semantics here, executed through the session's
    // single-writer face BEFORE the task is added — a clear-then-
    // download in one invocation (after a clear the same fingerprints
    // re-download).
    if let Some(v) = &args.media_archive_clear {
        let on = match taiji_media::parse_media_archive_clear(v) {
            Ok(on) => on,
            Err(e) => {
                error!(target: "taiji::cli", "{e}");
                return 2;
            }
        };
        if on {
            match session.call(SessionCommand::ClearMediaArchive).await {
                Ok(CommandReply::ArchiveCleared { removed }) => {
                    info!(target: "taiji::cli", removed,
                        "media archive cleared (one-shot pre-clear)");
                }
                Ok(_) => {
                    error!(target: "taiji::cli", "unexpected clearMediaArchive reply");
                    return 2;
                }
                Err(e) => {
                    error!(target: "taiji::cli", "{e}");
                    return 2;
                }
            }
        }
    }
    // Media phase events (the phaseChanged bypass) log at info while
    // the CLI drives.
    let mut media_rx = session.subscribe_media_events();
    let url = args.url.clone();
    let add = session
        .call(SessionCommand::AddMedia {
            url: url.clone(),
            options: add_options,
            cookies: Vec::new(),
            position: None,
        })
        .await;
    let gid = match add {
        Ok(CommandReply::Gid(g)) => g,
        Ok(_) => {
            error!(target: "taiji::cli", "unexpected addMedia reply");
            return 2;
        }
        Err(SessionError::Failed { message }) => {
            error!(target: "taiji::cli", "{message}");
            return 2;
        }
        Err(e) => {
            error!(target: "taiji::cli", "{e}");
            return 2;
        }
    };
    info!(target: "taiji::cli", gid = %gid, url, "media task added");
    let mut ticks: u32 = 0;
    let code = loop {
        tokio::select! {
            ev = media_rx.recv() => {
                if let Ok(ev) = ev {
                    if let Some(w) = &ev.warning {
                        warn!(target: "taiji::cli", gid = %ev.gid,
                              code = %w.code, "{}", w.message);
                    } else {
                        info!(target: "taiji::cli", gid = %ev.gid,
                              phase = ev.phase.as_str(),
                              detail = ev.phase_detail.as_deref().unwrap_or(""),
                              "media phase");
                    }
                    continue;
                }
            }
            _ = tokio::time::sleep(STATUS_POLL) => {
                ticks += 1;
                match session.call(SessionCommand::TellStatus {
                    gid: gid.to_string(),
                    keys: Vec::new(),
                })
                .await
                {
                    Ok(CommandReply::TorrentStatus(view)) => {
                        let view = *view;
                        if ticks % 25 == 0 {
                            log_progress(&view);
                        }
                        match view.status {
                            StatusKind::Complete => {
                                if let Some(m) = &view.media {
                                    info!(target: "taiji::cli", gid = %gid,
                                          name = m.output_name.as_deref().unwrap_or(""),
                                          bytes = view.completed_length,
                                          "media download complete");
                                }
                                break 0;
                            }
                            StatusKind::Error => {
                                error!(target: "taiji::cli", gid = %gid,
                                       msg = view.error_message.as_deref().unwrap_or(""),
                                       "media download failed");
                                break 1;
                            }
                            StatusKind::Removed => {
                                warn!(target: "taiji::cli", gid = %gid, "media task removed");
                                break 1;
                            }
                            _ => {}
                        }
                    }
                    // The actor exits at shutdown; a closed channel =
                    // interrupted.
                    Err(SessionError::SessionClosed) => break 1,
                    Err(e) => {
                        warn!(target: "taiji::cli", "{e}");
                    }
                    Ok(_) => {}
                }
            }
        }
    };
    let _ = tokio::time::timeout(SHUTDOWN_BUDGET, session.shutdown()).await;
    let _ = tokio::time::timeout(SHUTDOWN_BUDGET, actor_join).await;
    if let Some(join) = persist_join {
        let _ = tokio::time::timeout(SHUTDOWN_BUDGET, join).await;
    }
    code
}

fn log_progress(view: &TorrentStatusView) {
    if let Some(m) = &view.media {
        info!(target: "taiji::cli", phase = %m.phase,
              bytes = view.completed_length,
              "media progress");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// A parser shell around the subcommand tree (the test's entry).
    #[derive(clap::Parser)]
    struct Face {
        #[command(subcommand)]
        media: MediaSubcommand,
    }

    /// The download face parsed from a command line (the clap spelling
    /// the binary runs).
    fn parse(extra: &[&str]) -> MediaDownloadArgs {
        let mut argv = vec!["taiji", "download", "https://example.test/stream.m3u8"];
        argv.extend_from_slice(extra);
        match Face::try_parse_from(argv).unwrap_or_else(|e| panic!("media args: {e}")) {
            Face {
                media: MediaSubcommand::Download(a),
            } => *a,
            other => panic!("not the download face: {:?}", other.media),
        }
    }

    #[test]
    fn request_flags_relay_into_the_add_media_options() {
        let args = parse(&[
            "--header",
            "X-Token: a b",
            "--header",
            "X-Other:1",
            "--user-agent",
            "ua/1",
            "--referer",
            "https://example.test/page",
            "--http-user",
            "u",
            "--http-passwd",
            "p",
            "--timeout",
            "30",
            "--connect-timeout",
            "7",
            "--max-tries",
            "9",
            "--retry-wait",
            "2",
            "--check-certificate=false",
            "--ca-certificate",
            "/etc/ssl/cert.pem",
        ]);
        let m = add_media_options(&args).unwrap_or_else(|e| panic!("{e}"));
        for (key, value) in [
            ("dir", "."),
            ("header", "X-Token: a b\nX-Other:1"),
            ("user-agent", "ua/1"),
            ("referer", "https://example.test/page"),
            ("http-user", "u"),
            ("http-passwd", "p"),
            ("timeout", "30"),
            ("connect-timeout", "7"),
            ("max-tries", "9"),
            ("retry-wait", "2"),
            ("check-certificate", "false"),
            ("ca-certificate", "/etc/ssl/cert.pem"),
        ] {
            assert_eq!(m.get(key).map(String::as_str), Some(value), "{key}");
        }
    }

    /// No request flag = no request key: the task runs on the media
    /// defaults (nothing overrides them implicitly).
    #[test]
    fn absent_request_flags_send_no_request_key() {
        let m = add_media_options(&parse(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.keys().collect::<Vec<_>>(), ["dir"]);
    }

    /// The switch's two spellings: bare `--check-certificate` is an
    /// explicit true (the http face's `--flag[=VALUE]` form), while a
    /// blank `--user-agent` carries no setting and lands nowhere.
    #[test]
    fn the_bare_switch_is_true_and_a_blank_value_sends_nothing() {
        let m = add_media_options(&parse(&["--check-certificate", "--user-agent", " "]))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.get("check-certificate").map(String::as_str), Some("true"));
        assert!(!m.contains_key("user-agent"));
    }

    /// The proxy flags go through the `taiji http` fold: the
    /// `--http-proxy` name lands on the all slot, credentials fold into
    /// the URL userinfo, the dedicated https slot carries its own.
    #[test]
    fn proxy_flags_fold_like_the_http_face() {
        let args = parse(&[
            "--http-proxy",
            "http://proxy.test:8080",
            "--http-proxy-user",
            "u",
            "--http-proxy-passwd",
            "p",
            "--https-proxy",
            "http://hs.test:8443",
            "--https-proxy-user",
            "hu",
        ]);
        let m = add_media_options(&args).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            m.get("all-proxy").map(String::as_str),
            Some("http://u:p@proxy.test:8080")
        );
        assert_eq!(
            m.get("https-proxy").map(String::as_str),
            Some("http://hu@hs.test:8443")
        );
    }

    /// The addMedia options' error for a command line (a panic when
    /// the ambiguous input was accepted instead).
    fn error_of(extra: &[&str]) -> String {
        match add_media_options(&parse(extra)) {
            Err(message) => message,
            Ok(options) => panic!("the ambiguous input was accepted: {options:?}"),
        }
    }

    /// The ambiguous inputs fail with the `taiji http` wording: the
    /// two names of the all slot together, a proxy password without a
    /// user, and two Referer sources.
    #[test]
    fn ambiguous_request_input_fails_explicitly() {
        let both = error_of(&[
            "--all-proxy",
            "http://a.test:1",
            "--http-proxy",
            "http://b.test:2",
        ]);
        assert!(both.contains("mutually exclusive"), "{both}");

        let password = error_of(&["--all-proxy", "http://a.test:1", "--http-proxy-passwd", "p"]);
        assert!(
            password.contains("requires its --*-proxy-user"),
            "{password}"
        );

        let referer = error_of(&[
            "--referer",
            "https://example.test/",
            "--header",
            "referer: https://other.test/",
        ]);
        assert!(
            referer.starts_with("taiji.option.invalid: --referer conflicts"),
            "{referer}"
        );
    }
}
