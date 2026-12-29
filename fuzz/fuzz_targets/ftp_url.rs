#![no_main]

//! fuzz target for `parse_ftp_url` (the FTP URI grammar: userinfo,
//! bracketed IPv6 literals, ports, percent-encoded paths).
//!
//! Invariant: no text input panics; Ok implies a well-formed URL —
//! the host is non-empty, the file component is non-empty, a bracketed
//! literal parses as an IPv6 address, and the port is a real u16.

use libfuzzer_sys::fuzz_target;

use taiji_http::ftp::parse_ftp_url;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    if let Ok(u) = parse_ftp_url(&s) {
        assert!(!u.host.is_empty(), "a parsed URL carries a host");
        assert!(!u.file.is_empty(), "a parsed URL carries a file component");
        if s.contains('[') && u.host.contains(':') {
            // A bracketed literal is validated at parse time (#2119).
            assert!(
                u.host.parse::<std::net::Ipv6Addr>().is_ok(),
                "a bracketed literal is a valid IPv6 address: {u:?}"
            );
        }
    }
});
