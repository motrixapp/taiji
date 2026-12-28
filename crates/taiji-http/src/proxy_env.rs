//! Explicit environment-proxy resolution — one step, injectable,
//! validated.
//!
//! Before this module the reqwest builder registered only the explicit
//! proxy slots and never called `ClientBuilder::no_proxy`, so
//! reqwest's implicit system-proxy matcher stayed on and silently
//! honored `http_proxy`/`https_proxy`/`all_proxy`/`no_proxy` from the
//! environment (hyper-util's matcher). Two defects followed: the
//! inheritance had no validation and no option precedence (aria2 reads
//! each variable only when the option is unset, `option_processing.cc`),
//! and a `socks5://` value was dialed as an HTTP CONNECT target instead
//! of being rejected (the reqwest `socks` feature is off; the option
//! face rejects socks explicitly — upsteam aria2 #1719/#1830/#153).
//!
//! The engine now resolves the effective proxies in one explicit step:
//! the option slot first, else the environment variable aria2 uses for
//! that slot, every environment value through the same scheme gate as
//! the option face (a socks or malformed value is ignored with a
//! warning naming the variable — never a silent mis-dial). When nothing
//! applies, the builder calls `ClientBuilder::no_proxy` so the implicit
//! matcher is off: an unset slot means "direct", never "consult the
//! environment implicitly". `no_proxy` is honored through reqwest's
//! `NoProxy`.
//!
//! The lookup is injected (`ProxyEnv`): `std::env::var` is unsafe in
//! edition 2024 and racy across parallel tests, so the resolver never
//! touches the process environment itself — the production adapter is
//! [`RealProxyEnv`], and every table test feeds a pure lookup.
//!
//! Upstream anchor mapping: docs/design/http.md (the client.rs proxy
//! section).

/// One environment lookup (the injection seam; see the module docs).
pub trait ProxyEnv {
    /// The value of `name`, or `None` when the variable is unset or
    /// empty (an empty value is an unset slot).
    fn lookup(&self, name: &str) -> Option<String>;
}

/// The production adapter: the real process environment (the only place
/// that reads it on this face).
pub struct RealProxyEnv;

impl ProxyEnv for RealProxyEnv {
    fn lookup(&self, name: &str) -> Option<String> {
        match std::env::var(name) {
            Ok(v) if !v.is_empty() => Some(v),
            _ => None,
        }
    }
}

/// The resolved environment proxies (the fold's output face; `None` =
/// the variable is unset or its value was rejected — never a silent
/// mis-dial, the rejection warns naming the variable).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvProxies {
    /// `HTTPS_PROXY` / `https_proxy` — the dedicated HTTPS slot.
    pub https_proxy: Option<String>,
    /// `HTTP_PROXY` / `http_proxy` — the http-scheme slot (plain-HTTP
    /// targets; the option face has no http-specific slot, so this is
    /// an environment-only slot).
    pub http_proxy: Option<String>,
    /// `ALL_PROXY` / `all_proxy` — the global slot.
    pub all_proxy: Option<String>,
    /// `NO_PROXY` / `no_proxy` — the exclusion list (raw; parsed by
    /// reqwest's `NoProxy`).
    pub no_proxy: Option<String>,
}

impl EnvProxies {
    /// Whether any environment slot resolved.
    pub fn any(&self) -> bool {
        self.https_proxy.is_some()
            || self.http_proxy.is_some()
            || self.all_proxy.is_some()
            || self.no_proxy.is_some()
    }
}

/// Whether the spelling pair of one variable resolves (upper-case
/// first, like hyper-util's matcher — a shell that exports both keeps
/// behaving the same). aria2 reads only the lower-case names; the
/// upper-case acceptance is a registered deviation (docs/compat/
/// aria2-v1-deviations.yaml, `proxy-env-resolution`).
fn slot(env: &dyn ProxyEnv, upper: &str, lower: &str) -> Option<String> {
    env.lookup(upper).or_else(|| env.lookup(lower))
}

/// Resolves the environment proxies (pure; the lookup is injected).
/// Every candidate value goes through the same scheme gate as the
/// option face: an http/https proxy URL; a socks form or a malformed
/// value is ignored with a warning naming the variable.
pub fn resolve(env: &dyn ProxyEnv) -> EnvProxies {
    EnvProxies {
        https_proxy: validated(slot(env, "HTTPS_PROXY", "https_proxy"), "HTTPS_PROXY"),
        http_proxy: validated(slot(env, "HTTP_PROXY", "http_proxy"), "HTTP_PROXY"),
        all_proxy: validated(slot(env, "ALL_PROXY", "all_proxy"), "ALL_PROXY"),
        no_proxy: slot(env, "NO_PROXY", "no_proxy"),
    }
}

/// The effective resolution for one client build: the run's explicit
/// direct face (`disabled` — the CLI `--no-proxy` bypass / a
/// `direct` proxy value) resolves to nothing; otherwise the
/// environment is resolved through `env` (the production adapter is
/// [`RealProxyEnv`]; tests inject a table).
pub fn resolve_effective(disabled: bool, env: &dyn ProxyEnv) -> EnvProxies {
    if disabled {
        tracing::debug!(
            target: "taiji::http::proxy",
            "proxy bypass active; environment proxies are disabled for this run"
        );
        return EnvProxies::default();
    }
    resolve(env)
}

/// Fills the unset proxy slots of a client config from the resolved
/// plan (the option face wins per slot — aria2 `option_processing.cc`:
/// each variable is consulted only when the option is unset; the
/// http-scheme variable fills the http-specific slot, which the option
/// face has no counterpart for).
pub fn apply_env_proxies(config: &mut crate::client::ClientConfig, resolved: &EnvProxies) {
    if resolved.https_proxy.is_some() && config.proxy_https.is_none() {
        config.proxy_https = resolved.https_proxy.clone();
    }
    if resolved.http_proxy.is_some() && config.proxy_http.is_none() {
        config.proxy_http = resolved.http_proxy.clone();
    }
    if resolved.all_proxy.is_some() && config.proxy.is_none() {
        config.proxy = resolved.all_proxy.clone();
    }
}

/// The option face's scheme gate, mirrored for environment values (the
/// option face lives in taiji-core's `parse_proxy_url` — the same
/// domain, validated at a second point because the dependency direction
/// does not let the option face be shared): an http/https proxy URL.
/// A socks form (the declared transport limitation) or any other
/// scheme/malformed value is rejected with a scheme/shape-only reason —
/// **never the value**: environment values carry credentials in their
/// userinfo, and this reason is logged.
pub(crate) fn validate_proxy_url(value: &str) -> Result<(), String> {
    let proxy = value.trim();
    let lower = proxy.to_ascii_lowercase();
    let socks = ["socks5://", "socks5h://", "socks4://", "socks4a://"]
        .iter()
        .any(|p| lower.starts_with(p));
    if socks {
        return Err(
            "socks proxies are not supported yet (the reqwest socks feature \
             is not enabled; declared limitation)"
                .to_string(),
        );
    }
    let scheme_ok = lower.starts_with("http://") || lower.starts_with("https://");
    if !scheme_ok {
        return Err("want http|https proxy URL".to_string());
    }
    Ok(())
}

/// A validated environment slot value, or `None` with a warning naming
/// the variable (the rejection is never silent — an unvalidated socks
/// value would be dialed as an HTTP CONNECT target).
fn validated(value: Option<String>, variable: &str) -> Option<String> {
    let value = value?;
    match validate_proxy_url(&value) {
        Ok(()) => Some(value),
        Err(reason) => {
            tracing::warn!(
                target: "taiji::http::proxy",
                variable,
                "{reason}; ignoring it (direct connection for this slot)"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A pure table lookup.
    #[derive(Default)]
    struct Table(BTreeMap<String, String>);

    impl Table {
        fn with(mut self, name: &str, value: &str) -> Self {
            self.0.insert(name.to_string(), value.to_string());
            self
        }
    }

    impl ProxyEnv for Table {
        fn lookup(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
    }

    #[test]
    fn slots_resolve_from_both_spellings_upper_first() {
        // Lower-case only (the aria2-compatible shell).
        let env = Table::default().with("https_proxy", "http://p.test:1");
        assert_eq!(
            resolve(&env).https_proxy.as_deref(),
            Some("http://p.test:1")
        );
        // The plain-HTTP slot (the most common shell proxy shape).
        let env = Table::default().with("http_proxy", "http://h.test:1");
        assert_eq!(resolve(&env).http_proxy.as_deref(), Some("http://h.test:1"));
        let env = Table::default()
            .with("HTTP_PROXY", "http://upper-h.test:1")
            .with("http_proxy", "http://lower-h.test:1");
        assert_eq!(
            resolve(&env).http_proxy.as_deref(),
            Some("http://upper-h.test:1")
        );
        // Both exported: the upper-case spelling wins (hyper-util's
        // matcher order — the shell that exports both keeps its
        // behavior).
        let env = Table::default()
            .with("HTTPS_PROXY", "http://upper.test:1")
            .with("https_proxy", "http://lower.test:1");
        assert_eq!(
            resolve(&env).https_proxy.as_deref(),
            Some("http://upper.test:1")
        );
        // An empty value is an unset slot.
        let env = Table::default().with("ALL_PROXY", "");
        assert_eq!(resolve(&env).all_proxy, None);
        assert!(!resolve(&env).any());
    }

    #[test]
    fn socks_and_malformed_values_are_ignored() {
        for (variable, value) in [
            ("HTTPS_PROXY", "socks5://s.test:1080"),
            ("HTTP_PROXY", "socks5://s.test:1080"),
            ("ALL_PROXY", "socks4a://s.test:1080"),
            ("ALL_PROXY", "ftp://not-a-proxy.test:21"),
            ("ALL_PROXY", "p.test:8080"),
        ] {
            let env = Table::default().with(variable, value);
            let resolved = resolve(&env);
            assert!(
                !resolved.any(),
                "{variable}={value} must be ignored, got {resolved:?}"
            );
        }
    }

    #[test]
    fn no_proxy_is_carried_raw() {
        let env = Table::default().with("no_proxy", "a.test, 192.168.1.0/24");
        assert_eq!(
            resolve(&env).no_proxy.as_deref(),
            Some("a.test, 192.168.1.0/24")
        );
        // Upper-case first.
        let env = Table::default().with("NO_PROXY", "*");
        assert_eq!(resolve(&env).no_proxy.as_deref(), Some("*"));
    }

    #[test]
    fn the_fold_fills_only_unset_slots() {
        let resolved = EnvProxies {
            https_proxy: Some("https://env-hs.test:8443".into()),
            http_proxy: Some("http://env-h.test:8080".into()),
            all_proxy: Some("http://env-p.test:8080".into()),
            no_proxy: Some("direct.test".into()),
        };
        // The option face wins per slot; the http-scheme slot is
        // environment-only (the option face has no http-specific slot).
        let mut cfg = crate::client::ClientConfig {
            proxy: Some("http://option-p.test:1".into()),
            ..crate::client::ClientConfig::default()
        };
        apply_env_proxies(&mut cfg, &resolved);
        assert_eq!(cfg.proxy.as_deref(), Some("http://option-p.test:1"));
        assert_eq!(cfg.proxy_https.as_deref(), Some("https://env-hs.test:8443"));
        assert_eq!(cfg.proxy_http.as_deref(), Some("http://env-h.test:8080"));
        // Disabled: the effective resolution is empty (the environment
        // is not consulted at all).
        let resolved = resolve_effective(true, &Table::default());
        assert_eq!(resolved, EnvProxies::default());
        let mut cfg = crate::client::ClientConfig::default();
        apply_env_proxies(&mut cfg, &resolved);
        assert_eq!(cfg.proxy, None);
        assert_eq!(cfg.proxy_https, None);
        assert_eq!(cfg.proxy_http, None);
    }

    #[test]
    fn the_scheme_gate_matches_the_option_face() {
        assert!(validate_proxy_url("http://p.test:8080").is_ok());
        assert!(validate_proxy_url("https://p.test:8443").is_ok());
        for bad in [
            "socks5://s.test:1080",
            "SOCKS5H://s.test:1080",
            "ftp://p.test:21",
            "p.test:8080",
            "",
        ] {
            assert!(validate_proxy_url(bad).is_err(), "{bad}");
        }
    }

    /// The rejection reason is scheme/shape only: environment values
    /// carry credentials in their userinfo, and the reason is logged —
    /// the value (userinfo included) must never reach it.
    #[test]
    fn the_rejection_reason_never_carries_the_value() {
        for value in [
            "socks5://user:secret@host:1080",
            "SOCKS5://user:secret@host:1080",
            "ftp://user:secret@host:21",
            "host:8080",
        ] {
            let reason = validate_proxy_url(value)
                .err()
                .unwrap_or_else(|| panic!("{value} must be rejected"));
            assert!(!reason.contains("secret"), "{reason}");
            assert!(!reason.contains(value), "{reason}");
            assert!(!reason.contains("host:1080"), "{reason}");
        }
    }
}
