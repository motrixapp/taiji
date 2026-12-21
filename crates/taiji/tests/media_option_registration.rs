//! Three-face option-registration consistency (extended to the
//! per-task face): the media flag family is registered on the three faces
//! **from one source** —
//!
//! 1. the declaration table (`DECLARED_OPTION_DIFFS`, the core
//!    single source),
//! 2. the runtime name lists (the CLI `--media-*` flag surface +
//!    the getGlobalOption echo / the GLOBAL_PATCH table mirror),
//! 3. the diff declaration document (`docs/rpc-api-diff.md`).
//!
//! The request keys (`header`, `user-agent`, the proxy slots, the
//! timeouts — the HTTP task face's own names) are pinned the same way
//! from one list: the core table declares them, `addMedia` accepts them
//! and `probeMedia` all but the retry pair, the `media download`
//! subcommand carries their flags, and the two API documents list both
//! sets verbatim.
//!
//! A name on one face but missing another turns red here (the drift
//! extension grows the
//! session-global family 8→10 (`media-archive`/`media-info-json`) and
//! pins the **per-task key face** (media-template/no-meta/…): its three
//! faces are the addMedia option acceptance (a live actor parse, the
//! strict `taiji.option.invalid` face), the CLI flags, and the doc.

use std::collections::BTreeMap;
use std::process::Command;

use taiji_core::session::{CommandReply, SessionActor, SessionCommand};

/// The unified-registration flag family (8 names + 2 later product
/// faces): the session-global shape.
const MEDIA_FLAG_FAMILY: &[&str] = &[
    "media-variant-policy",
    "media-audio-lang",
    "media-subtitles",
    "media-segment-concurrency",
    "media-staging-quota-gib",
    "media-staging-dir",
    "media-allow-private-key-url",
    "media-ffmpeg-path",
    "media-archive",
    "media-info-json",
];

/// The per-task addMedia key face (the keys that ride the options dict
/// but not the session globals): the third status check —
/// media-template/no-meta's three faces = the addMedia acceptance (a
/// live actor parse), the CLI flag spelling, and the doc.
const MEDIA_TASK_KEY_FAMILY: &[&str] = &[
    "media-selector",
    "sub-lang",
    "media-template",
    "no-meta",
    "media-muxer",
    "media-output-format",
    "probe-token",
];

/// The request keys: the HTTP task runtime face's request-identity,
/// proxy, trust and timing keys, accepted by `addMedia`.
const MEDIA_REQUEST_KEY_FAMILY: &[&str] = &[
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

/// The retry keys among them — the budget of the segment, init-section
/// and key fetches. The probe's one fetch is a single attempt, so these
/// two are not probe keys.
const MEDIA_RETRY_KEY_FAMILY: &[&str] = &["max-tries", "retry-wait"];

/// The request keys' spellings on the `media download` subcommand
/// (`--http-proxy` is the all slot's second name; the credential flags
/// fold into the slot URLs).
const MEDIA_REQUEST_FLAG_FAMILY: &[&str] = &[
    "--header",
    "--user-agent",
    "--referer",
    "--http-user",
    "--http-passwd",
    "--all-proxy",
    "--http-proxy",
    "--http-proxy-user",
    "--http-proxy-passwd",
    "--https-proxy",
    "--https-proxy-user",
    "--https-proxy-passwd",
    "--check-certificate",
    "--ca-certificate",
    "--timeout",
    "--connect-timeout",
    "--max-tries",
    "--retry-wait",
];

async fn add_media_error(options: BTreeMap<String, String>) -> String {
    let (session, _actor) = SessionActor::spawn();
    let reply = session
        .call(SessionCommand::AddMedia {
            url: "https://example.test/stream.m3u8".into(),
            options,
            cookies: Vec::new(),
            position: None,
        })
        .await;
    let text = match reply {
        Ok(CommandReply::Gid(gid)) => {
            let _ = session
                .call(SessionCommand::Remove {
                    gid: gid.to_string(),
                })
                .await;
            String::new()
        }
        Ok(_) => String::new(),
        Err(e) => format!("{e}"),
    };
    let _ = session.shutdown().await;
    text
}

/// The probe's answer to an options dict, as the error text an empty
/// string when it somehow succeeded. The target is a loopback port
/// nothing listens on, behind the session's allow-private flag: an
/// accepted probe stops at the refused connection (no DNS, no network).
async fn probe_media_error(options: BTreeMap<String, String>) -> String {
    let (session, _actor) = SessionActor::spawn_with(taiji_core::session::SessionOptions {
        global: taiji_core::session::GlobalOptions {
            media_allow_private_key_url: true,
            ..Default::default()
        },
    });
    let reply = session
        .call(SessionCommand::ProbeMedia {
            url: "http://127.0.0.1:9/stream.m3u8".into(),
            options,
        })
        .await;
    let text = match reply {
        Ok(_) => String::new(),
        Err(e) => format!("{e}"),
    };
    let _ = session.shutdown().await;
    text
}

/// The request keys are the HTTP face's own names: every one is
/// declared in the core table (face 1, from the same list).
#[test]
fn media_request_keys_are_declared_in_the_diff_table() {
    for name in MEDIA_REQUEST_KEY_FAMILY {
        assert!(
            taiji_core::session::option_name_declared(name),
            "{name}: missing from DECLARED_OPTION_DIFFS (face 1)"
        );
    }
}

/// Face 2a for the request keys: every flag is on the `media
/// download` subcommand.
#[test]
fn media_request_flags_exist_on_the_cli_media_subcommand() {
    let out = Command::new(env!("CARGO_BIN_EXE_taiji"))
        .args(["media", "download", "--help"])
        .output()
        .unwrap_or_else(|e| panic!("spawn taiji: {e}"));
    assert!(out.status.success(), "help exits 0");
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in MEDIA_REQUEST_FLAG_FAMILY {
        assert!(
            [" ", "[", "<"]
                .iter()
                .any(|tail| help.contains(&format!("{flag}{tail}"))),
            "{flag}: missing from the CLI media face (the request keys' flags)"
        );
    }
}

/// `addMedia` accepts every request key: an accepted key answers a GID
/// or a value-domain error, never the unknown-option face. The probe
/// takes these keys but the retry pair — a task-level key and a retry
/// key are unknown there — and `addMedia` keeps refusing the HTTP
/// face's scheduling keys.
#[tokio::test]
async fn media_request_keys_are_accepted_by_add_media_and_probe_media() {
    for key in MEDIA_REQUEST_KEY_FAMILY {
        let options = BTreeMap::from([
            ("dir".to_string(), ".".to_string()),
            (key.to_string(), "true".to_string()),
        ]);
        let add = add_media_error(options).await;
        assert!(
            !add.contains("unknown media option"),
            "addMedia must accept {key}: {add}"
        );
        // An accepted key parses before the probe's fetch; a refused
        // connection or a rate-limit reply (one probe per origin per
        // second) both come after that.
        let probe_options = BTreeMap::from([(key.to_string(), "true".to_string())]);
        let probe = probe_media_error(probe_options).await;
        if MEDIA_RETRY_KEY_FAMILY.contains(key) {
            assert!(
                probe.contains(&format!("unknown media option {key:?}"))
                    && probe.contains("single attempt"),
                "probeMedia must refuse {key}: {probe}"
            );
        } else {
            assert!(
                !probe.contains("unknown media option"),
                "probeMedia must accept {key}: {probe}"
            );
        }
    }
    for key in ["dir", "probe-token", "media-selector"] {
        let probe =
            probe_media_error(BTreeMap::from([(key.to_string(), "true".to_string())])).await;
        assert!(
            probe.contains(&format!("unknown media option {key:?}")),
            "probeMedia must refuse {key}: {probe}"
        );
    }
    for key in ["split", "max-connection-per-server", "http-accept-gzip"] {
        let mut options = BTreeMap::from([("dir".to_string(), ".".to_string())]);
        options.insert(key.to_string(), "1".to_string());
        let add = add_media_error(options).await;
        assert!(
            add.contains(&format!("unknown media option {key:?}")),
            "addMedia must refuse {key}: {add}"
        );
    }
}

/// Face 3 for the request keys: both API documents list the set
/// verbatim (the same list as the code, in one bracketed form), and the
/// probe's set — the request keys minus the retry pair — the same way.
#[test]
fn media_request_keys_are_listed_in_both_api_documents() {
    let docs = [
        "rpc-api.md",
        "rpc-api.zh-CN.md",
        "rpc-api-diff.md",
        "rpc-api-diff.zh-CN.md",
    ];
    let listed = format!("[{}]", MEDIA_REQUEST_KEY_FAMILY.join(", "));
    let probe_keys: Vec<&str> = MEDIA_REQUEST_KEY_FAMILY
        .iter()
        .copied()
        .filter(|key| !MEDIA_RETRY_KEY_FAMILY.contains(key))
        .collect();
    let probe_listed = format!("[{}]", probe_keys.join(", "));
    for doc in docs {
        let path = format!("{}/../../docs/{doc}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {doc}: {e}"));
        for (what, list) in [
            ("the request key list", &listed),
            ("the probe's key list", &probe_listed),
        ] {
            assert!(text.contains(list), "{doc}: {what} {list} is missing");
        }
    }
}

/// Face 1 ⊇ the family: every flag is declared in the core table.
#[test]
fn media_flags_are_declared_in_the_diff_table() {
    for name in MEDIA_FLAG_FAMILY {
        assert!(
            taiji_core::session::option_name_declared(name),
            "{name}: missing from DECLARED_OPTION_DIFFS (face 1)"
        );
    }
}

/// Face 2a: the CLI surface carries every flag on the `media
/// download` subcommand — asserted against the real binary's `--help`
/// text (the runtime name list). clap renders require_equals flags as
/// `--flag=<VALUE>` in help, so the `=<` form checks both existence
/// and the require_equals discipline in one face.
#[test]
fn media_flags_exist_on_the_cli_media_subcommand() {
    let out = Command::new(env!("CARGO_BIN_EXE_taiji"))
        .args(["media", "download", "--help"])
        .output()
        .unwrap_or_else(|e| panic!("spawn taiji: {e}"));
    assert!(out.status.success(), "help exits 0");
    let help = String::from_utf8_lossy(&out.stdout);
    for name in MEDIA_FLAG_FAMILY {
        assert!(
            help.contains(&format!("--{name}=<")),
            "--{name}=<VALUE>: missing or not require_equals on the CLI face (face 2a)"
        );
    }
    // The declared CLI shape: the positional URL + --selector/--sub/
    // --no-meta. The per-task family's CLI spellings ride the same
    // help face (media-template's flag is `--template`; sub-lang's is
    // `--sub`).
    for long in ["--selector", "--sub", "--no-meta", "--template=<"] {
        assert!(
            help.contains(long),
            "{long}: missing from the CLI media face (the declared shape)"
        );
    }
    // The one-shot archive pre-clear flag (the clearMediaArchive CLI
    // counterpart) is on the same subcommand.
    assert!(
        help.contains("--media-archive-clear=<"),
        "--media-archive-clear=<VALUE>: missing or not require_equals (the one-shot clear)"
    );
    assert!(
        help.contains("<URL>"),
        "the positional URL rides the media download face"
    );
}

/// Face 2b: the getGlobalOption echo carries every flag (the rpc
/// registry face — GlobalOptions echo through the GLOBAL_PATCH rows).
#[tokio::test]
async fn media_flags_echo_on_get_global_option() {
    // The echo face is session-internal but mirrors the GLOBAL_PATCH
    // rows one-for-one (the mirror-const governance test); the public
    // consumer-level check = a live SessionActor's GetGlobalOption.
    let (session, _actor) = taiji_core::session::SessionActor::spawn();
    let echo = match session
        .call(taiji_core::session::SessionCommand::GetGlobalOption)
        .await
    {
        Ok(taiji_core::session::CommandReply::Options(m)) => m,
        other => panic!("getGlobalOption: {other:?}"),
    };
    for name in MEDIA_FLAG_FAMILY {
        assert!(
            echo.contains_key(*name),
            "{name}: missing from the getGlobalOption echo (face 2b)"
        );
    }
}

/// Face 3: the diff declaration document registers every flag (the
/// same-name anchor — a rename on any face without the doc turns red).
#[test]
fn media_flags_are_declared_in_rpc_api_diff() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/rpc-api-diff.md"
    ))
    .unwrap_or_else(|e| panic!("read rpc-api-diff.md: {e}"));
    for name in MEDIA_FLAG_FAMILY {
        assert!(
            doc.contains(name),
            "{name}: missing from docs/rpc-api-diff.md (face 3)"
        );
    }
    // The methods + the extension event are declared too (the media
    // line plus the archive clear).
    for needle in [
        "taiji.addMedia",
        "taiji.probeMedia",
        "taiji.getMediaFormats",
        "taiji.getMediaPreview",
        "taiji.stopRecording",
        "taiji.clearMediaArchive",
        "taiji.media.phaseChanged",
        "media-archive-clear",
    ] {
        assert!(doc.contains(needle), "{needle}: missing from the diff doc");
    }
}

/// The per-task key face (the third check): every task-only option key is
/// **accepted by a live addMedia parse** (an unknown key answers
/// `taiji.option.invalid` naming the key — the strict face; an
/// accepted key answers a GID or a value-domain error, never the
/// unknown-key error), pinning the actor's acceptance list from the
/// runtime side (the const itself is crate-private by design).
#[tokio::test]
async fn media_task_keys_are_accepted_by_add_media() {
    let (session, _actor) = taiji_core::session::SessionActor::spawn();
    let unknown_key = "media-totally-unheard-of";
    for key in MEDIA_TASK_KEY_FAMILY.iter().copied().chain([unknown_key]) {
        let options = std::collections::BTreeMap::from([
            // A syntactically valid URL (the add face's scheme gate
            // passes; nothing is fetched at add time).
            ("dir".to_string(), ".".to_string()),
            (key.to_string(), "true".to_string()),
        ]);
        let reply = session
            .call(taiji_core::session::SessionCommand::AddMedia {
                url: "https://example.test/stream.m3u8".into(),
                options,
                cookies: Vec::new(),
                position: None,
            })
            .await;
        let text = match reply {
            Err(e) => format!("{e}"),
            Ok(_) => String::new(),
        };
        if key == unknown_key {
            assert!(
                text.contains("unknown media option"),
                "the unknown key must be refused with the unknown-option face: {text}"
            );
        } else {
            assert!(
                !text.contains("unknown media option"),
                "{key}: must be an accepted addMedia key (got: {text})"
            );
        }
    }
    let _ = session.shutdown().await;
}
