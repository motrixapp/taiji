//! Content-Disposition file-name extraction (the `filename` /
//! `filename*` parameters, RFC 6266 shapes as servers actually send
//! them).
//!
//! Pure and total: the input is the raw header value bytes (a quoted
//! string may carry non-UTF-8 bytes), the output is the server-asked
//! file name before any path sanitization, or None (the caller falls
//! back to the URL-derived name). No input byte string can panic the
//! parser (the [`parse_filename`] fuzz target pins totality).
//!
//! Behavior anchors (aria2 1.37.0): `util::parse_content_disposition`
//! (src/util.cc:1227) — the parameter grammar, the RFC 8187 ext-value
//! charset dispatch and the UTF-8 validity gate;
//! `util::getContentDispositionFilename` (src/util.cc:1568) — the
//! ISO-8859-1 default read of a plain `filename` unless
//! `--content-disposition-default-utf8`; `HttpResponse::
//! determineFilename` (src/HttpResponse.cc:115) — an empty or absent
//! name falls back to the URL file; `HttpResponseCommand.cc:264` — the
//! header name applies only when the download has no `--out`.
//!
//! A plain `filename` is taken literally (no percent-decoding — the
//! encoded forms belong to `filename*`), exactly like aria2 and the
//! browsers; `filename*` wins when both parameters are present
//! (RFC 6266 §4.3). Path-bearing names are NOT filtered here: the
//! returned name is pre-sanitization by contract, the caller runs it
//! through the same full sanitization channel as URL-derived names
//! ([`crate::naming::sanitize_generated_name`]).

/// Default read of a plain `filename`'s quoted-string bytes (the
/// `--content-disposition-default-utf8` option face; aria2's rule —
/// ISO-8859-1 by default, UTF-8 when the option is set. The extended
/// `filename*` carries its own charset either way).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilenameCharset {
    /// ISO-8859-1 bytes: each byte maps onto the same-numbered Unicode
    /// scalar (the aria2 default face).
    Iso8859_1,
    /// UTF-8 bytes: an invalid sequence fails the parse (aria2's UTF-8
    /// DFA reject gate).
    Utf8,
}

/// An RFC 8187 ext-value decode outcome.
enum ExtValue {
    /// A decodable name (UTF-8 validated, or latin-1 mapped).
    Name(String),
    /// A well-formed ext-value whose charset taiji does not decode
    /// (RFC 6266 §4.3: the parameter is treated as absent — the plain
    /// `filename` then applies).
    OtherCharset,
}

/// The file name a Content-Disposition header asks for, before any path
/// sanitization.
///
/// `value` is the raw header value bytes (first value if the response
/// carries several). Returns None when the value is not a disposition,
/// the parameters are malformed, or the name is empty — the caller then
/// falls back to the URL-derived name.
///
/// Tolerated malformed forms (aria2 master fails the whole parse and
/// falls back to the URL name; upstream PR#2153 is unmerged): a
/// trailing `;`, empty parameter segments, a parameter without `=`,
/// LWS inside an unquoted value, and non-token bytes in an unquoted
/// value. Registered in docs/compat/aria2-v1-deviations.yaml.
///
/// # Examples
///
/// ```
/// use taiji_http::content_disposition::{FilenameCharset, parse_filename};
///
/// let raw = b"attachment; filename=\"report.pdf\"";
/// assert_eq!(
///     parse_filename(raw, FilenameCharset::Iso8859_1).as_deref(),
///     Some("report.pdf")
/// );
/// ```
pub fn parse_filename(value: &[u8], default_charset: FilenameCharset) -> Option<String> {
    let mut params = split_params(value);
    // The disposition type is a bare token (aria2's
    // CD_BEFORE/DISPOSITION_TYPE states; any token value is accepted —
    // the engine keys on the parameters).
    let disposition_type = params.next()?;
    if !disposition_type.iter().all(|&b| is_token_byte(b)) {
        return None;
    }

    let mut plain: Option<Vec<u8>> = None;
    let mut plain_seen = false;
    let mut ext: Option<String> = None;
    let mut ext_seen = false;
    for param in params {
        let Some((name, value)) = split_param(param) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"filename*") {
            // A second ext parameter is a parse failure (aria2's
            // CD_EXT_FILENAME_FOUND duplicate arm).
            if ext_seen {
                return None;
            }
            ext_seen = true;
            // RFC 6266 §4.3: the ext form wins; an unknown charset
            // leaves it absent (the plain form then applies).
            if let ExtValue::Name(name) = decode_ext_value(value)? {
                ext = Some(name);
            }
        } else if name.eq_ignore_ascii_case(b"filename") {
            // A second plain parameter is a parse failure (aria2's
            // CD_FILENAME_FOUND duplicate arm).
            if plain_seen {
                return None;
            }
            plain_seen = true;
            if let Some(bytes) = plain_value_bytes(value) {
                plain = Some(bytes);
            }
        }
    }

    let name = if let Some(name) = ext {
        name
    } else {
        decode_default_charset(plain.as_deref()?, default_charset)?
    };
    (!name.is_empty()).then_some(name)
}

/// The raw (post-unescape) bytes of a plain `filename` value: a
/// backslash-escaped quoted string, or an unquoted token face (servers
/// send both). None = the parameter carries no name (treated as
/// absent).
fn plain_value_bytes(value: &[u8]) -> Option<Vec<u8>> {
    let Some(after_quote) = value.strip_prefix(b"\"") else {
        // Unquoted token face. Taken literally — no percent-decoding
        // (the encoded forms belong to `filename*`).
        let token = trim_lws(value);
        return (!token.is_empty()).then(|| token.to_vec());
    };
    let mut out = Vec::with_capacity(after_quote.len());
    let mut bytes = after_quote.iter().copied();
    loop {
        match bytes.next() {
            Some(b'"') => {
                // Only LWS may follow the closing quote (aria2's
                // CD_AFTER_VALUE); trailing junk fails the parse.
                if !bytes.all(is_lws) {
                    return None;
                }
                return Some(out);
            }
            Some(b'\\') => {
                // A backslash escapes the next byte (`\"` and `\\` are
                // the shapes real servers send); a dangling escape is
                // an unterminated string and fails the parse.
                out.push(bytes.next()?);
            }
            Some(b) => out.push(b),
            // Unterminated quoted string (aria2 stays in
            // CD_QUOTED_STRING at end of input).
            None => return None,
        }
    }
}

/// Decode an RFC 8187 ext-value `charset'lang'pct-encoded`.
///
/// Charsets: `utf-8` (invalid sequences fail the parse — aria2's DFA
/// gate) and `iso-8859-1` (latin-1 bytes mapped one-to-one onto
/// Unicode). Any other charset → [`ExtValue::OtherCharset`]. Malformed
/// shapes (empty/non-charset charset byte, bad language-tag byte,
/// truncated or non-hex pct-escape, non-attr-char byte) → None (the
/// whole header fails the parse, aria2's -1).
fn decode_ext_value(value: &[u8]) -> Option<ExtValue> {
    let (charset, rest) = split_at_first(value, b'\'')?;
    // An empty charset is not allowed (aria2's CD_BEFORE_EXT_VALUE).
    if charset.is_empty() || !charset.iter().all(|&b| is_mime_charset_byte(b)) {
        return None;
    }
    let (lang, encoded) = split_at_first(rest, b'\'')?;
    // Language tag bytes: alphabetic / digit / `-` (aria2's
    // CD_LANGUAGE); an empty tag is allowed.
    if !lang.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    let decoded = pct_decode(encoded)?;
    if charset.eq_ignore_ascii_case(b"utf-8") {
        String::from_utf8(decoded).ok().map(ExtValue::Name)
    } else if charset.eq_ignore_ascii_case(b"iso-8859-1") {
        Some(ExtValue::Name(decoded.iter().map(|&b| b as char).collect()))
    } else {
        Some(ExtValue::OtherCharset)
    }
}

/// RFC 5987 pct-encoded face: attr-char bytes pass through, `%XX` hex
/// pairs decode; any other byte, a truncated `%` or a non-hex digit
/// fails (aria2's CD_VALUE_CHARS* states).
fn pct_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.iter().copied();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let hi = hex_val(bytes.next()?)?;
                let lo = hex_val(bytes.next()?)?;
                out.push(hi * 16 + lo);
            }
            b if is_attr_char(b) => out.push(b),
            _ => return None,
        }
    }
    Some(out)
}

/// Hex digit value (case-insensitive), None for any other byte.
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Read plain-`filename` bytes with the default charset (the aria2
/// rule: ISO-8859-1 unless `--content-disposition-default-utf8`; under
/// UTF-8 an invalid byte sequence fails the parse — aria2's UTF-8 DFA
/// reject gate, escaped bytes included).
fn decode_default_charset(bytes: &[u8], charset: FilenameCharset) -> Option<String> {
    match charset {
        FilenameCharset::Utf8 => String::from_utf8(bytes.to_vec()).ok(),
        FilenameCharset::Iso8859_1 => Some(bytes.iter().map(|&b| b as char).collect()),
    }
}

/// The `;`-separated parameter segments (LWS-trimmed; empty segments —
/// the tolerated trailing `;` / doubled `;` — yield nothing).
fn split_params(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b';')
        .map(trim_lws)
        .filter(|segment| !segment.is_empty())
}

/// Split a parameter at its first `=` (name left, value right; LWS
/// around `=` tolerated). A parameter without `=` carries no name —
/// skipped (tolerated beyond aria2, which fails the whole parse).
fn split_param(param: &[u8]) -> Option<(&[u8], &[u8])> {
    let (name, value) = split_at_first(param, b'=')?;
    Some((trim_lws(name), trim_lws(value)))
}

fn split_at_first(bytes: &[u8], sep: u8) -> Option<(&[u8], &[u8])> {
    let pos = bytes.iter().position(|&b| b == sep)?;
    Some((&bytes[..pos], &bytes[pos + 1..]))
}

fn trim_lws(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !is_lws(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_lws(b))
        .map_or(start, |p| p + 1);
    &bytes[start..end]
}

/// LWS byte (space / horizontal tab; aria2 `isLws`).
fn is_lws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// RFC 2616 `token` byte (aria2 `inRFC2616HttpToken`).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// RFC 2978 MIME charset byte (aria2 `inRFC2978MIMECharset`).
fn is_mime_charset_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'+'
                | b'-'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

/// RFC 5987 `attr-char` (aria2 `inRFC5987AttrChar`).
fn is_attr_char(b: u8) -> bool {
    is_token_byte(b) && b != b'*' && b != b'\'' && b != b'%'
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table entry shape: (header bytes, expected under the default
    /// ISO-8859-1 face, expected under the UTF-8 face).
    fn both_faces(raw: &[u8]) -> (Option<String>, Option<String>) {
        (
            parse_filename(raw, FilenameCharset::Iso8859_1),
            parse_filename(raw, FilenameCharset::Utf8),
        )
    }

    #[test]
    fn quoted_and_unquoted_names() {
        let (iso, utf8) = both_faces(b"attachment; filename=\"server-chosen-name.bin\"");
        assert_eq!(iso.as_deref(), Some("server-chosen-name.bin"));
        assert_eq!(utf8.as_deref(), Some("server-chosen-name.bin"));

        // Unquoted token face (servers send both shapes).
        let (iso, utf8) = both_faces(b"attachment; filename=plain-name.bin");
        assert_eq!(iso.as_deref(), Some("plain-name.bin"));
        assert_eq!(utf8.as_deref(), Some("plain-name.bin"));

        // Unquoted with a space inside (tolerated; aria2 master fails).
        let (iso, _) = both_faces(b"attachment; filename=my file.txt");
        assert_eq!(iso.as_deref(), Some("my file.txt"));
    }

    #[test]
    fn trailing_semicolon_and_parameter_padding() {
        // Trailing `;` (CloudFront; upstream PR#2153, unmerged).
        let (iso, _) = both_faces(b"attachment; filename=\"x.bin\";");
        assert_eq!(iso.as_deref(), Some("x.bin"));

        // Doubled `;` (empty segment tolerated).
        let (iso, _) = both_faces(b"attachment;;filename=\"x.bin\"");
        assert_eq!(iso.as_deref(), Some("x.bin"));

        // LWS around the parameter and the `=`.
        let (iso, _) = both_faces(b"attachment ; filename = \"x.bin\" ");
        assert_eq!(iso.as_deref(), Some("x.bin"));

        // A parameter without `=` is skipped.
        let (iso, _) = both_faces(b"attachment; junk; filename=\"x.bin\"");
        assert_eq!(iso.as_deref(), Some("x.bin"));
    }

    #[test]
    fn quoted_string_escapes() {
        let (iso, _) = both_faces(b"attachment; filename=\"quote\\\"inside.bin\"");
        assert_eq!(iso.as_deref(), Some("quote\"inside.bin"));

        let (iso, _) = both_faces(b"attachment; filename=\"back\\\\slash.bin\"");
        assert_eq!(iso.as_deref(), Some("back\\slash.bin"));

        // A dangling escape / unterminated string fails the parse.
        assert_eq!(
            parse_filename(
                b"attachment; filename=\"unterminated",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        assert_eq!(
            parse_filename(b"attachment; filename=\"tail\\", FilenameCharset::Iso8859_1),
            None
        );

        // Trailing junk after the closing quote fails the parse.
        assert_eq!(
            parse_filename(
                b"attachment; filename=\"x.bin\" junk",
                FilenameCharset::Iso8859_1
            ),
            None
        );
    }

    #[test]
    fn ext_value_utf8_and_iso8859_1() {
        // UTF-8 pct-encoded (`naïve file.txt`).
        let (iso, utf8) = both_faces(b"attachment; filename*=utf-8''na%C3%AFve%20file.txt");
        assert_eq!(iso.as_deref(), Some("naïve file.txt"));
        assert_eq!(utf8.as_deref(), Some("naïve file.txt"));

        // ISO-8859-1 pct-encoded (`café.txt`; %E9 = é).
        let (iso, utf8) = both_faces(b"attachment; filename*=iso-8859-1'en'caf%E9.txt");
        assert_eq!(iso.as_deref(), Some("caf\u{e9}.txt"));
        assert_eq!(utf8.as_deref(), Some("caf\u{e9}.txt"));

        // Language tag accepted; a dash-carrying tag too.
        let (iso, _) = both_faces(b"attachment; filename*=utf-8'en-US'title%E2%80%94x.txt");
        assert_eq!(iso.as_deref(), Some("title\u{2014}x.txt"));
    }

    /// C1 (U+0080-U+009F) quoted bytes, the per-face aria2 comparison:
    /// under the UTF-8 face the parse keeps the name verbatim — aria2's
    /// UTF-8 DFA accepts U+0080-U+009F and neither `detectDirTraversal`
    /// (0x00-0x1f / 0x7f only) nor the separator check sees them, so
    /// aria2 keeps the name too; the delta lives downstream (taiji's
    /// channel maps C1 to `_`, pinned end-to-end in taiji-core's
    /// header-naming pipeline test). Under the default ISO face the
    /// bytes read per-byte latin-1 — aria2's `isIso8859p1` parse gate
    /// (0x20-0x7e / >= 0xa0) rejects 0x80-0x9f outright there and falls
    /// back to the URL name, the tolerance face registered in the
    /// ledger's cd-naming-sanitize-not-reject row.
    #[test]
    fn c1_quoted_bytes_parse_per_face() {
        let raw = b"attachment; filename=\"caf\xC2\x80.bin\"";
        assert_eq!(
            parse_filename(raw, FilenameCharset::Utf8).as_deref(),
            Some("caf\u{80}.bin")
        );
        assert_eq!(
            parse_filename(raw, FilenameCharset::Iso8859_1).as_deref(),
            Some("caf\u{c2}\u{80}.bin")
        );
    }

    #[test]
    fn ext_value_wins_over_plain_filename() {
        // RFC 6266 §4.3: both present → filename* wins (order-free).
        let (iso, _) = both_faces(b"attachment; filename=\"plain.bin\"; filename*=utf-8''ext.bin");
        assert_eq!(iso.as_deref(), Some("ext.bin"));
        let (iso, _) = both_faces(b"attachment; filename*=utf-8''ext.bin; filename=\"plain.bin\"");
        assert_eq!(iso.as_deref(), Some("ext.bin"));
    }

    #[test]
    fn plain_filename_is_literal_no_percent_decoding() {
        // A plain `filename` is taken literally (the encoded forms
        // belong to `filename*` — aria2 and browser behavior).
        let (iso, _) = both_faces(b"attachment; filename=a%20b.txt");
        assert_eq!(iso.as_deref(), Some("a%20b.txt"));
    }

    #[test]
    fn non_utf8_quoted_bytes_per_default_charset() {
        // Raw latin-1 high byte inside the quoted string.
        let raw = b"attachment; filename=\"caf\xE9.bin\"";
        // Default face: ISO-8859-1 → é.
        assert_eq!(
            parse_filename(raw, FilenameCharset::Iso8859_1).as_deref(),
            Some("caf\u{e9}.bin")
        );
        // `--content-disposition-default-utf8`: invalid UTF-8 → the
        // parse fails (aria2's DFA reject gate) → None.
        assert_eq!(parse_filename(raw, FilenameCharset::Utf8), None);

        // The same bytes valid as UTF-8 succeed under both faces
        // (latin-1 reads each byte separately: Ã then ©).
        let raw = b"attachment; filename=\"caf\xC3\xA9.bin\"";
        assert_eq!(
            parse_filename(raw, FilenameCharset::Iso8859_1).as_deref(),
            Some("caf\u{c3}\u{a9}.bin")
        );
        assert_eq!(
            parse_filename(raw, FilenameCharset::Utf8).as_deref(),
            Some("caf\u{e9}.bin")
        );

        // Escaped bytes are validated too (aria2's DFA covers them).
        let raw = b"attachment; filename=\"caf\\\xE9.bin\"";
        assert_eq!(parse_filename(raw, FilenameCharset::Utf8), None);
    }

    #[test]
    fn path_bearing_values_pre_sanitization() {
        // The parser is pre-sanitization by contract: it never rejects
        // or rewrites a name; the caller's sanitization channel handles
        // separators/traversal (pinned end-to-end in taiji-core's
        // header-naming pipeline tests). A quoted-pair consumes the
        // byte after the backslash (aria2's face), so a Windows-style
        // path arrives separator-free but still a single safe
        // component; a POSIX path arrives verbatim for the channel to
        // flatten.
        let (iso, _) = both_faces(b"attachment; filename=\"..\\..\\x.bin\"");
        assert_eq!(iso.as_deref(), Some("....x.bin"));
        let (iso, _) = both_faces(b"attachment; filename=\"C:\\dir\\f.bin\"");
        assert_eq!(iso.as_deref(), Some("C:dirf.bin"));
        let (iso, _) = both_faces(b"attachment; filename=\"/etc/passwd\"");
        assert_eq!(iso.as_deref(), Some("/etc/passwd"));
    }

    #[test]
    fn empty_and_absent_filename_fall_to_none() {
        // Empty quoted name.
        let (iso, _) = both_faces(b"attachment; filename=\"\"");
        assert_eq!(iso, None);
        // No filename parameter at all.
        let (iso, _) = both_faces(b"attachment");
        assert_eq!(iso, None);
        // Empty unquoted value (treated as absent).
        let (iso, _) = both_faces(b"attachment; filename=");
        assert_eq!(iso, None);
        let (iso, _) = both_faces(b"attachment; filename=  ");
        assert_eq!(iso, None);
        // An unknown-charset ext value is treated as absent; with no
        // plain filename left the whole parse is None.
        let (iso, _) = both_faces(b"attachment; filename*=shift_jis''%93%96.bin");
        assert_eq!(iso, None);
    }

    #[test]
    fn unknown_charset_ext_falls_back_to_plain_filename() {
        let (iso, _) =
            both_faces(b"attachment; filename*=shift_jis''%93%96.bin; filename=\"plain.bin\"");
        assert_eq!(iso.as_deref(), Some("plain.bin"));
    }

    #[test]
    fn truncated_garbage_fails_the_parse() {
        // Truncated pct-escape.
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8''%E4%BD",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        // Non-hex pct digit.
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8''%G4.bin",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        // Missing the second quote of the ext-value.
        assert_eq!(
            parse_filename(b"attachment; filename*=utf-8", FilenameCharset::Iso8859_1),
            None
        );
        // Empty charset.
        assert_eq!(
            parse_filename(b"attachment; filename*=''x.bin", FilenameCharset::Iso8859_1),
            None
        );
        // Invalid UTF-8 pct payload under a utf-8 charset.
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8''%FF.bin",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        // Non-attr-char byte in the ext value.
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8''a,b.bin",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        // Bad language-tag byte.
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8'en_*'x.bin",
                FilenameCharset::Iso8859_1
            ),
            None
        );
    }

    #[test]
    fn non_disposition_values_fail_the_parse() {
        // Empty value.
        let (iso, _) = both_faces(b"");
        assert_eq!(iso, None);
        // A parameter line with no disposition type (aria2 requires the
        // leading type token).
        let (iso, _) = both_faces(b"filename=\"x\"");
        assert_eq!(iso, None);
        // Free text with non-token bytes.
        let (iso, _) = both_faces(b"some random text");
        assert_eq!(iso, None);
        // Junk type token (a space inside).
        let (iso, _) = both_faces(b"attach ment; filename=\"x.bin\"");
        assert_eq!(iso, None);
    }

    #[test]
    fn duplicate_parameters_fail_the_parse() {
        assert_eq!(
            parse_filename(
                b"attachment; filename=\"a.bin\"; filename=\"b.bin\"",
                FilenameCharset::Iso8859_1
            ),
            None
        );
        assert_eq!(
            parse_filename(
                b"attachment; filename*=utf-8''a.bin; filename*=utf-8''b.bin",
                FilenameCharset::Iso8859_1
            ),
            None
        );
    }

    #[test]
    fn parameter_names_are_case_insensitive() {
        let (iso, _) = both_faces(b"ATTACHMENT; FILENAME=\"X.bin\"");
        assert_eq!(iso.as_deref(), Some("X.bin"));
        let (iso, _) = both_faces(b"attachment; FileName*=UTF-8''a.txt");
        assert_eq!(iso.as_deref(), Some("a.txt"));
    }

    /// Totality over adversarial byte strings: no panic, and a present
    /// name is always valid Unicode (the structured invariant the fuzz
    /// target asserts over arbitrary inputs).
    #[test]
    fn total_over_adversarial_inputs() {
        let samples: Vec<Vec<u8>> = vec![
            vec![],
            vec![b';'],
            vec![b'"'],
            vec![0xff, 0xfe, 0xfd],
            b"attachment;".to_vec(),
            b"attachment; filename".to_vec(),
            b"attachment; filename=".to_vec(),
            b"attachment; filename=\"".to_vec(),
            b"attachment; filename=\"\\".to_vec(),
            b"attachment; filename*=utf-8''".to_vec(),
            b"attachment; filename*=''".to_vec(),
            b"attachment; filename*=a'".to_vec(),
            b"attachment; filename=\"x\";".to_vec(),
            b"attachment; filename*=utf-8''%%%".to_vec(),
            vec![b'a'; 4096],
            b"attachment; filename=\""
                .to_vec()
                .into_iter()
                .chain(std::iter::repeat_n(b'\n', 256))
                .chain(std::iter::once(b'"'))
                .collect(),
        ];
        for raw in &samples {
            for charset in [FilenameCharset::Iso8859_1, FilenameCharset::Utf8] {
                if let Some(name) = parse_filename(raw, charset) {
                    assert!(
                        !name.is_empty(),
                        "parser never yields an empty name: {raw:?}"
                    );
                }
            }
        }
    }
}
