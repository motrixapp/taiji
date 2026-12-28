#![no_main]

//! fuzz target for `parse_filename` (Content-Disposition header
//! parsing).
//!
//! Invariants: total over any byte string under both charset faces
//! (never panics), and a present name is always valid Unicode.

use libfuzzer_sys::fuzz_target;

use taiji_http::content_disposition::{FilenameCharset, parse_filename};

fuzz_target!(|data: &[u8]| {
    for charset in [FilenameCharset::Iso8859_1, FilenameCharset::Utf8] {
        if let Some(name) = parse_filename(data, charset) {
            assert!(!name.is_empty(), "parser never yields an empty name");
        }
    }
});
