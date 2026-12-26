// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// WHATWG URL Standard state machine parser, relative resolution, and zero-copy UrlView scanner.
namespace url;

import std;
import url.bytes_internal;

namespace bi = url_internal;

// ---- Internal WHATWG URL parser implementation -----------------------------

fn is_special_scheme(scheme_str: const u8[:]) -> bool {
    let len = scheme_str.len;
    if len == 4 {
        return bi::eq_ascii_fold(scheme_str, "http") || bi::eq_ascii_fold(scheme_str, "file");
    }
    if len == 5 {
        return bi::eq_ascii_fold(scheme_str, "https");
    }
    if len == 2 {
        return bi::eq_ascii_fold(scheme_str, "ws");
    }
    if len == 3 {
        return bi::eq_ascii_fold(scheme_str, "wss") || bi::eq_ascii_fold(scheme_str, "ftp");
    }
    return false;
}

// Fast-path pre-cleaner: trims C0 controls and spaces (<= 0x20) and strips 0x09, 0x0A, 0x0D
fn clean_input_string<B>(raw: const u8[:], out: B&) -> bool {
    out.clear();
    var start_idx: i64 = raw.len;
    for b, i in raw {
        if b > 0x20 {
            start_idx = i;
            break;
        }
    }
    let tail = raw[start_idx..];
    var idx = tail.len;
    while idx > 0 {
        idx--;
        if tail[idx] > 0x20 {
            idx++;
            break;
        }
    }
    let trimmed = tail[..idx];
    guard trimmed.len <= out.cap else { return false; }
    if !has_tab_crlf(trimmed) {
        return bi::try_set(out, trimmed);
    }
    for char_byte in trimmed {
        guard char_byte != 0x09 && char_byte != 0x0A && char_byte != 0x0D else { continue; }
        guard bi::try_push(out, char_byte) else {
            out.clear();
            return false;
        }
    }
    return true;
}

// Combined WHATWG URL byte-class LUT:
// bit0(0x01): C0/SP/DEL (<=0x20, 0x7F) | bit1(0x02): TAB/CR/LF | bit2(0x04): '/', '?', '#'
// bit3(0x08): '\\'                     | bit4(0x10): '?', '#'  | bit5(0x20): '.', '%', '\\'
// bit6(0x40): forbidden host code point| bit7(0x80): lowercase ASCII domain byte (a-z, 0-9, '-', '.')
const URL_CHAR_CLS: const u8[256] = [
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x43, 0x43, 0x41, 0x41, 0x43, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x00, 0x00, 0x54, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xA0, 0x44,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40, 0x00, 0x40, 0x00, 0x40, 0x54,
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x68, 0x40, 0x40, 0x00,
    0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x40, 0x00, 0x00, 0x41,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const URL_HTTPS_PREFIX_LE: u64 = 0x2F2F3A7370747468; // "https://"
const URL_HTTP_WORD_LE:    u32 = 0x70747468;         // "http"

checkfree inline fn has_tab_crlf(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        if bi::swar_has_ctl_or_del(bi::read_le_u64(s, i)) { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        if (URL_CHAR_CLS[s[i]] & 0x02) != 0 { return true; }
        i += 1;
    }
    return false;
}

checkfree inline fn scan_scheme_delim(s: const u8[:]) -> i64 {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i < n {
        let b = s[i];
        if b == ':' || (URL_CHAR_CLS[b] & 0x0C) != 0 {
            return i;
        }
        i += 1;
    }
    return -1;
}

checkfree inline fn scan_auth_end(s: const u8[:], is_spec: bool) -> i64 {
    let mask: u8 = if is_spec { 0x0C } else { 0x04 };
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i < n {
        if (URL_CHAR_CLS[s[i]] & mask) != 0 { return i; }
        i += 1;
    }
    return n;
}

checkfree inline fn host_ends_with_digit_label(host: const u8[:]) -> bool {
    var end = host.len;
    if end > 0 && host[end - 1] == '.' { end -= 1; }
    guard end > 0 && host[end - 1] != '.' else { return false; }
    var pos = end - 1;
    while pos > 0 && host[pos - 1] != '.' { pos -= 1; }
    let b = host[pos];
    return b >= '0' && b <= '9';
}

// Returns 8 for "https://<non-slash>", 7 for "http://<non-slash>", or 0 otherwise.
checkfree inline fn match_http_fast_prefix(s: const u8[:]) -> i64 {
    let n = s.len;
    if n > 8 && bi::read_le_u64(s, 0) == URL_HTTPS_PREFIX_LE && s[8] != '/' && s[8] != '\\' {
        return 8;
    }
    if n > 7 && bi::read_le_u32(s, 0) == URL_HTTP_WORD_LE &&
       s[4] == ':' && s[5] == '/' && s[6] == '/' && s[7] != '/' && s[7] != '\\' {
        return 7;
    }
    return 0;
}

checkfree inline fn step_plain_domain_byte(b: u8, label_len: i64&, prev_b: u8&) -> bool {
    guard (URL_CHAR_CLS[b] & 0x80) != 0 else { return false; }
    if b == '.' {
        guard label_len > 0 && label_len <= 63 && prev_b != '-' else { return false; }
        label_len = 0;
        prev_b = b;
        return true;
    }
    guard !(label_len == 0 && b == '-') && !(label_len == 3 && b == '-' && prev_b == '-') else {
        return false;
    }
    label_len += 1;
    prev_b = b;
    return true;
}

// Single-pass fast validator for already-lowercase plain ASCII domains (no IPv4/punycode/upper/non-ASCII).
checkfree fn is_plain_lower_ascii_domain(host: const u8[:]) -> bool {
    var end = host.len;
    if end > 0 && host[end - 1] == '.' { end -= 1; }
    guard end > 0 && end <= 253 else { return false; }
    var label_len:  i64 = 0;
    var prev_b:     u8  = 0;
    var last_start: i64 = 0;
    for i in end {
        let b = host[i];
        guard step_plain_domain_byte(b, label_len, prev_b) else { return false; }
        if b == '.' { last_start = i + 1; }
    }
    guard label_len > 0 && label_len <= 63 && prev_b != '-' && last_start >= 0 && last_start < end else {
        return false;
    }
    let lb = host[last_start];
    return !(lb >= '0' && lb <= '9');
}

fn has_forbidden_host_code_point(host_str: const u8[:]) -> bool {
    for b in host_str {
        if (URL_CHAR_CLS[b] & 0x40) != 0 { return true; }
    }
    return false;
}

struct PathSplit {
    path:  const u8[:] = "",
    query: const u8[:] = "",
    hash:  const u8[:] = "",
}

fn split_path_query_hash(s: const u8[:]) -> PathSplit {
    let n = s.len;
    var first: i64 = -1;
    for i in n {
        if (URL_CHAR_CLS[s[i]] & 0x10) != 0 {
            first = i;
            break;
        }
    }
    guard first >= 0 && first < n else {
        return PathSplit { path: s, .. };
    }
    if s[first] == '#' {
        return PathSplit { path: s[..first], hash: s[first..], .. };
    }
    let tail = s[first + 1..];
    let frag = bi::index_of_byte(tail, '#');
    guard frag >= 0 && frag < tail.len else {
        return PathSplit { path: s[..first], query: s[first..], .. };
    }
    let h_pos = first + 1 + frag;
    guard h_pos > first && h_pos < n else {
        return PathSplit { path: s[..first], query: s[first..], .. };
    }
    return PathSplit { path: s[..first], query: s[first..h_pos], hash: s[h_pos..], .. };
}

fn copy_base_no_hash(out_url: Url&, base_url: const Url&) -> bool {
    let base_href = href(base_url);
    let hs = base_url.hash_start;
    let base_no_hash = if hs >= 0 && hs <= base_href.len { base_href[..hs] } else { base_href };
    guard bi::try_append(out_url.href, base_no_hash) else { return false; }
    copy_base_authority_offsets(out_url, base_url);
    out_url.pathname_start = base_url.pathname_start;
    out_url.pathname_end = base_url.pathname_end;
    out_url.search_start = base_url.search_start;
    out_url.search_end = base_url.search_end;
    out_url.is_special = base_url.is_special;
    return true;
}

inline fn append_query_and_hash(out_url: Url&, query: const u8[:], hash: const u8[:]) -> ParseError {
    if query.len > 0 {
        out_url.search_start = out_url.href.len as i32;
        guard bi::try_append(out_url.href, query) else {
            out_url.valid = false;
            return ParseError.InputTooLong;
        }
        out_url.search_end = out_url.href.len as i32;
    }
    if hash.len > 0 {
        out_url.hash_start = out_url.href.len as i32;
        guard bi::try_append(out_url.href, hash) else {
            out_url.valid = false;
            return ParseError.InputTooLong;
        }
        out_url.hash_end = out_url.href.len as i32;
    }
    return ParseError.None;
}

// Parses an opaque path URL (such as mailto:user@example.com).
fn parse_opaque_path(
    out_url:    Url&,
    scheme_str: const u8[:],
    remainder:  const u8[:],
) -> ParseError {
    guard !has_unencoded_control_byte(remainder) else {
        return ParseError.ForbiddenHostCodePoint;
    }
    out_url.has_opaque_path = true;
    guard bi::try_append(out_url.href, scheme_str) && bi::try_push(out_url.href, ':' as u8) else {
        return ParseError.InputTooLong;
    }
    out_url.scheme_end = scheme_str.len as i32;

    let parts = split_path_query_hash(remainder);
    out_url.pathname_start = out_url.href.len as i32;
    guard bi::try_append(out_url.href, parts.path) else {
        return ParseError.InputTooLong;
    }
    out_url.pathname_end = out_url.href.len as i32;

    let qh_err = append_query_and_hash(out_url, parts.query, parts.hash);
    guard qh_err == ParseError.None else { return qh_err; }
    out_url.valid = true;
    return ParseError.None;
}

fn resolve_fragment_on_opaque_base(
    out_url:    Url&,
    base_url:   const Url&,
    frag_input: const u8[:],
) -> ParseError {
    guard !has_unencoded_control_byte(frag_input) else {
        return ParseError.ForbiddenHostCodePoint;
    }
    guard copy_base_no_hash(out_url, base_url) else {
        return ParseError.InputTooLong;
    }
    out_url.has_opaque_path = true;

    out_url.hash_start = out_url.href.len as i32;
    guard bi::try_append(out_url.href, frag_input) else {
        out_url.valid = false;
        return ParseError.InputTooLong;
    }
    out_url.hash_end = out_url.href.len as i32;

    out_url.valid = true;
    return ParseError.None;
}

// Scans for a valid URL scheme terminating colon (RFC 3986 Section 3.1).
fn parse_scheme_delimiter(input_bytes: const u8[:]) -> i64, bool {
    let delim_pos = scan_scheme_delim(input_bytes);
    guard delim_pos > 0 && delim_pos < input_bytes.len && input_bytes[delim_pos] == ':' else {
        return -1, true;
    }
    let scheme_cand = input_bytes[..delim_pos];
    guard is_valid_scheme_slice(scheme_cand) else {
        return -1, false;
    }
    return delim_pos, true;
}

inline fn count_scheme_trailing_slashes(remainder: const u8[:], is_spec: bool) -> i64 {
    var slash_count = 0;
    for b in remainder {
        if b != '/' && !(is_spec && b == '\\') { break; }
        slash_count++;
    }
    return slash_count;
}

inline fn is_precleaned(raw: const u8[:]) -> bool {
    guard raw.len > 0 else {
        return false;
    }
    return raw[0] > 0x20 && raw[raw.len - 1] > 0x20 && !has_tab_crlf(raw);
}

// Parses the `file:` special scheme per WHATWG URL Standard (authority only after `//`).
fn parse_file_scheme_trimmed(
    out_url:     Url&,
    slash_count: i64,
    remainder:   const u8[:],
    base_url:    const Url&,
    has_base:    bool,
) -> ParseError {
    if slash_count >= 2 && remainder.len >= 2 {
        return parse_absolute_authority(out_url, "file", true, remainder[2..]);
    }
    if has_base && scheme(base_url) == "file" {
        return resolve_relative_path_against_base(out_url, base_url, remainder);
    }
    guard bi::try_append(out_url.href, "file://") else { return ParseError.InputTooLong; }
    out_url.scheme_end = 4;
    out_url.host_start = 7;
    out_url.host_end = 7;
    out_url.port = -1;
    let path_err = append_canonical_path_and_query(out_url, true, remainder);
    if path_err == ParseError.None {
        out_url.valid = true;
    }
    return path_err;
}

// Parses the scheme-specific body of a special-scheme trimmed URL.
fn parse_special_trimmed(
    out_url:      Url&,
    scheme_slice: const u8[:],
    colon_idx:    i64,
    slash_count:  i64,
    remainder:    const u8[:],
    base_url:     const Url&,
    has_base:     bool,
) -> ParseError {
    if scheme_slice == "file" {
        return parse_file_scheme_trimmed(out_url, slash_count, remainder, base_url, has_base);
    }
    if slash_count >= 3 {
        // 3+ slashes in special scheme denote an empty authority.
        return ParseError.MissingHost;
    }
    if slash_count == 2 && remainder.len >= 2 {
        return parse_absolute_authority(out_url, scheme_slice, true, remainder[2..]);
    }
    if colon_idx > 0 {
        if has_base && scheme_slice == scheme(base_url) {
            return resolve_relative_path_against_base(out_url, base_url, remainder);
        }
        if slash_count >= 0 && slash_count < remainder.len {
            return parse_absolute_authority(out_url, scheme_slice, true, remainder[slash_count..]);
        }
        return ParseError.MissingHost;
    }
    guard has_base else {
        return ParseError.RelativeWithoutBase;
    }
    return resolve_relative_path_against_base(out_url, base_url, remainder);
}

// Parses the scheme-specific body of a non-special-scheme trimmed URL.
fn parse_nonspecial_trimmed(
    out_url:      Url&,
    scheme_slice: const u8[:],
    colon_idx:    i64,
    slash_count:  i64,
    remainder:    const u8[:],
    base_url:     const Url&,
    has_base:     bool,
) -> ParseError {
    if slash_count >= 2 && remainder.len >= 2 {
        return parse_absolute_authority(out_url, scheme_slice, false, remainder[2..]);
    }
    if colon_idx > 0 && slash_count == 1 {
        guard bi::try_append(out_url.href, scheme_slice) && bi::try_push(out_url.href, ':' as u8) else {
            return ParseError.InputTooLong;
        }
        out_url.scheme_end = scheme_slice.len as i32;
        let path_err = append_canonical_path_and_query(out_url, false, remainder);
        guard path_err == ParseError.None else {
            return path_err;
        }
        out_url.valid = true;
        return ParseError.None;
    }
    guard has_base else {
        return ParseError.RelativeWithoutBase;
    }
    return resolve_relative_path_against_base(out_url, base_url, remainder);
}

fn extract_explicit_scheme(
    input_bytes: const u8[:],
    colon_idx:   i64,
    scheme_str:  u8[..64]&,
) -> const u8[:], ParseError {
    let next = colon_idx + 1;
    guard colon_idx < input_bytes.len && next > 0 && next <= input_bytes.len else {
        return "", ParseError.InvalidScheme;
    }
    guard bi::try_set(scheme_str, input_bytes[..colon_idx]) else {
        return "", ParseError.InvalidScheme;
    }
    bi::make_ascii_lowercase(scheme_str[..]);
    return input_bytes[next..], ParseError.None;
}

// Parses trimmed and tab/newline-free input bytes into a URL struct relative to an optional base URL.
fn parse_trimmed(
    input_bytes: const u8[:],
    base_url:    const Url&,
    has_base:    bool,
    out_url:     Url&,
) -> ParseError {
    let colon_idx, ok_scheme = parse_scheme_delimiter(input_bytes);
    guard ok_scheme else {
        return ParseError.InvalidScheme;
    }

    var scheme_str: u8[..64] = [];
    var remainder = input_bytes;

    if colon_idx > 0 {
        let rem, sch_err = extract_explicit_scheme(input_bytes, colon_idx, scheme_str);
        guard sch_err == ParseError.None else { return sch_err; }
        remainder = rem;
    } else {
        guard has_base else {
            return ParseError.RelativeWithoutBase;
        }
        if base_url.has_opaque_path {
            guard input_bytes.len > 0 && input_bytes[0] == '#' else {
                return ParseError.OpaqueBaseCannotResolveRelative;
            }
            return resolve_fragment_on_opaque_base(out_url, base_url, input_bytes);
        }
        guard bi::try_append(scheme_str, scheme(base_url)) else {
            return ParseError.InvalidScheme;
        }
    }

    let is_spec = is_special_scheme(scheme_str[..]);
    out_url.is_special = is_spec;

    if !is_spec && (colon_idx > 0) && (remainder.len == 0 || remainder[0] != '/') {
        return parse_opaque_path(out_url, scheme_str[..], remainder);
    }

    let slash_count = count_scheme_trailing_slashes(remainder, is_spec);

    if is_spec {
        return parse_special_trimmed(
            out_url,
            scheme_str[..],
            colon_idx,
            slash_count,
            remainder,
            base_url,
            has_base,
        );
    }
    return parse_nonspecial_trimmed(
        out_url,
        scheme_str[..],
        colon_idx,
        slash_count,
        remainder,
        base_url,
        has_base,
    );
}

// Cleans leading/trailing C0 controls and internal tabs/newlines before parsing `raw_input`.
fn parse_dirty_fallback(
    raw_input: const u8[:],
    base_url:  const Url&,
    has_base:  bool,
    out_url:   Url&,
) -> ParseError {
    var cleaned: u8[..2048] = [];
    guard clean_input_string(raw_input, cleaned) else {
        return ParseError.InputTooLong;
    }
    guard cleaned.len > 0 else {
        if has_base {
            return resolve_relative_path_against_base(out_url, base_url, "");
        }
        return ParseError.EmptyInput;
    }
    return parse_trimmed(cleaned[..], base_url, has_base, out_url);
}

// Fast-paths pre-cleaned `https://` and `http://` URLs directly into authority parsing.
inline fn parse_trimmed_fast(
    input_bytes: const u8[:],
    base_url:    const Url&,
    has_base:    bool,
    out_url:     Url&,
) -> ParseError {
    let fast_off = match_http_fast_prefix(input_bytes);
    if fast_off > 0 && fast_off <= input_bytes.len {
        out_url.is_special = true;
        let sch: const u8[:] = if fast_off == 8 { "https" } else { "http" };
        return parse_absolute_authority(out_url, sch, true, input_bytes[fast_off..]);
    }
    return parse_trimmed(input_bytes, base_url, has_base, out_url);
}

// Parses input string into `out_url` relative to an optional base URL.
// Rolls back `out_url` to a clean invalid state on any parse error.
fn parse_internal(
    raw_input: const u8[:],
    base_url:  const Url&,
    has_base:  bool,
    out_url:   Url&,
) -> ParseError {
    var committed = false;
    defer if !committed { out_url = Url { .. }; };

    var err = ParseError.None;
    let is_clean_ctl = raw_input.len > 0 && !has_unencoded_control_byte(raw_input);
    if is_clean_ctl {
        if raw_input.len > 2048 {
            err = ParseError.InputTooLong;
        } else {
            err = parse_trimmed_fast(raw_input, base_url, has_base, out_url);
        }
    } else if is_precleaned(raw_input) {
        if raw_input.len > 2048 {
            err = ParseError.InputTooLong;
        } else {
            err = parse_trimmed_fast(raw_input, base_url, has_base, out_url);
        }
    } else {
        err = parse_dirty_fallback(raw_input, base_url, has_base, out_url);
    }
    if err == ParseError.None && !is_clean_ctl && has_unencoded_control_byte(out_url.href[..]) {
        err = ParseError.ForbiddenHostCodePoint;
    }
    committed = err == ParseError.None;
    return err;
}

fn append_userinfo_component(out_url: Url&, part: const u8[:]) -> bool {
    if !bi::contains_byte(part, '@') {
        return bi::try_append(out_url.href, part);
    }
    for char_byte in part {
        if char_byte == '@' {
            guard bi::try_append(out_url.href, "%40") else { return false; }
        } else {
            guard bi::try_push(out_url.href, char_byte) else { return false; }
        }
    }
    return true;
}

fn append_userinfo(out_url: Url&, userinfo: const u8[:]) -> bool {
    let raw_user, raw_pass, _ = bi::split_once_byte(userinfo, ':');

    // If both username and password are empty (e.g. :@), omit userinfo completely per WHATWG URL
    guard raw_user.len > 0 || raw_pass.len > 0 else {
        return true;
    }

    out_url.username_start = out_url.href.len as i32;
    guard append_userinfo_component(out_url, raw_user) else { return false; }
    out_url.username_end = out_url.href.len as i32;

    if raw_pass.len > 0 {
        guard bi::try_push(out_url.href, ':' as u8) else { return false; }
        out_url.password_start = out_url.href.len as i32;
        guard append_userinfo_component(out_url, raw_pass) else { return false; }
        out_url.password_end = out_url.href.len as i32;
    }

    return bi::try_push(out_url.href, '@' as u8);
}

fn is_numeric_ipv4_label(label: const u8[:]) -> bool {
    guard label.len > 0 else { return false; }
    let hex_tail, is_hex = bi::strip_prefix_fold(label, "0x");
    if is_hex {
        for b in hex_tail {
            guard bi::is_ascii_hexdigit(b) else { return false; }
        }
        return true;
    }
    for b in label {
        guard bi::is_ascii_digit(b) else { return false; }
    }
    return true;
}

fn canonicalize_whatwg_ipv4_host(raw_host: u8[..256]&) -> ParseError {
    guard raw_host.len > 0 && raw_host[0] != '[' else { return ParseError.None; }
    let trimmed, _ = bi::strip_suffix(raw_host[..], ".");
    guard trimmed.len > 0 else { return ParseError.None; }

    let last_dot = bi::last_index_of_byte(trimmed, '.');
    let last_label = if last_dot >= 0 && last_dot < trimmed.len { trimmed[last_dot + 1..] } else { trimmed };
    let _, ends_in_num = parse_whatwg_ipv4_number(last_label);
    if !ends_in_num {
        // WHATWG URL Section 3.5: an all-digit or 0x-hex final label that overflowed 32 bits still ends in a number.
        guard !is_numeric_ipv4_label(last_label) else { return ParseError.InvalidHost; }
        return ParseError.None;
    }

    let ipv4, ok_ip = parse_whatwg_ipv4_u32(trimmed);
    guard ok_ip else { return ParseError.InvalidHost; }
    raw_host.clear();
    bi::format_u32_dec((ipv4 >> 24) & 0xFF, raw_host);
    raw_host.push('.');
    bi::format_u32_dec((ipv4 >> 16) & 0xFF, raw_host);
    raw_host.push('.');
    bi::format_u32_dec((ipv4 >> 8) & 0xFF, raw_host);
    raw_host.push('.');
    bi::format_u32_dec(ipv4 & 0xFF, raw_host);
    return ParseError.None;
}

fn try_apply_plain_ascii_host(
    out_url:        Url&,
    scheme_str:     const u8[:],
    host_port_part: const u8[:],
) -> bool, ParseError {
    guard host_port_part.len > 0 && host_port_part[0] != '[' else {
        return false, ParseError.None;
    }
    let colon_idx = bi::index_of_byte(host_port_part, ':');
    let h_slice = if colon_idx >= 0 && colon_idx < host_port_part.len {
        host_port_part[..colon_idx]
    } else {
        host_port_part
    };
    guard is_plain_lower_ascii_domain(h_slice) else { return false, ParseError.None; }
    var port_val: i32 = -1;
    if colon_idx >= 0 && colon_idx < host_port_part.len {
        let p_err = parse_optional_port(host_port_part[colon_idx + 1..], port_val);
        guard p_err == ParseError.None else { return true, p_err; }
    }
    out_url.host_start = out_url.href.len as i32;
    guard bi::try_append(out_url.href, h_slice) else { return true, ParseError.InputTooLong; }
    out_url.host_end = out_url.href.len as i32;
    return true, apply_canonical_port_suffix(out_url, scheme_str, false, port_val);
}

inline fn has_file_scheme_colon(host_port_part: const u8[:]) -> bool {
    if host_port_part[0] == '[' {
        return bi::ends_with(host_port_part, "]:");
    }
    return bi::contains_byte(host_port_part, ':');
}

inline fn canonicalize_extracted_host(
    raw_host: u8[..256]&,
    is_spec:  bool,
    is_file:  bool,
) -> ParseError {
    if is_spec && !is_file && host_ends_with_digit_label(raw_host[..]) {
        let ipv4_err = canonicalize_whatwg_ipv4_host(raw_host);
        guard ipv4_err == ParseError.None else { return ipv4_err; }
    }
    bi::make_ascii_lowercase(raw_host[..]);
    // In WHATWG URL, "localhost" on a file: URL normalizes to an empty host ("")
    if is_file && raw_host == "localhost" {
        raw_host.clear();
    }
    guard raw_host.len > 0 || is_file || !is_spec else {
        return ParseError.MissingHost;
    }
    return ParseError.None;
}

// Defense(file-url-norm): Rejects any port or colon on file: URLs and lowercases before
// collapsing localhost to empty host so file://LOCALHOST normalizes cleanly.
fn apply_canonical_host_and_port(
    out_url:        Url&,
    scheme_str:     const u8[:],
    host_port_part: const u8[:],
) -> ParseError {
    let is_file = scheme_str == "file";
    let is_spec = is_special_scheme(scheme_str);

    if host_port_part.len == 0 {
        if is_spec && !is_file { return ParseError.MissingHost; }
        out_url.host_start = out_url.href.len as i32;
        out_url.host_end = out_url.href.len as i32;
        out_url.port = -1;
        return ParseError.None;
    }

    if !is_file {
        let handled, fast_err = try_apply_plain_ascii_host(out_url, scheme_str, host_port_part);
        if handled { return fast_err; }
    }

    var port_val: i32       = -1;
    var raw_host: u8[..256] = [];
    let extract_err = extract_host_and_port_canonical(host_port_part, raw_host, port_val);
    guard extract_err == ParseError.None else { return extract_err; }

    if is_file && (port_val >= 0 || has_file_scheme_colon(host_port_part)) {
        return ParseError.InvalidPort;
    }

    let host_err = canonicalize_extracted_host(raw_host, is_spec, is_file);
    guard host_err == ParseError.None else { return host_err; }

    out_url.host_start = out_url.href.len as i32;
    guard bi::try_append(out_url.href, raw_host[..]) else {
        return ParseError.InputTooLong;
    }
    out_url.host_end = out_url.href.len as i32;
    return apply_canonical_port_suffix(out_url, scheme_str, is_file, port_val);
}

inline fn apply_canonical_port_suffix(
    out_url:    Url&,
    scheme_str: const u8[:],
    is_file:    bool,
    port_val:   i32,
) -> ParseError {
    let def_port = default_port_for_scheme(scheme_str);
    if !is_file && port_val >= 0 && port_val != def_port {
        guard out_url.href.len + 6 <= out_url.href.cap else {
            return ParseError.InputTooLong;
        }
        out_url.port_start = out_url.href.len as i32;
        out_url.href.push(':');
        bi::format_u32_dec(port_val as u32, out_url.href);
        out_url.port_end = out_url.href.len as i32;
        out_url.port = port_val;
    } else {
        out_url.port = -1;
    }
    return ParseError.None;
}

// Parses an absolute authority URL into out_url.
fn parse_absolute_authority(
    out_url:       Url&,
    scheme_str:    const u8[:],
    is_spec:       bool,
    auth_and_path: const u8[:],
) -> ParseError {
    guard bi::try_append(out_url.href, scheme_str) && bi::try_append(out_url.href, "://") else {
        return ParseError.InputTooLong;
    }
    out_url.scheme_end = scheme_str.len as i32;

    let end_of_auth = scan_auth_end(auth_and_path, is_spec);
    guard end_of_auth >= 0 && end_of_auth <= auth_and_path.len else {
        return ParseError.InvalidHost;
    }

    let auth_str = auth_and_path[..end_of_auth];
    let path_and_beyond = auth_and_path[end_of_auth..];

    // Check for userinfo (username:password@)
    let at_pos = bi::last_index_of_byte(auth_str, '@');

    var host_port_part = auth_str;
    if at_pos >= 0 && at_pos < auth_str.len {
        guard scheme_str != "file" else {
            return ParseError.ForbiddenHostCodePoint;
        }
        let userinfo = auth_str[..at_pos];
        guard !has_unencoded_control_byte(userinfo) else {
            return ParseError.ForbiddenHostCodePoint;
        }
        host_port_part = auth_str[at_pos + 1..];
        guard append_userinfo(out_url, userinfo) else {
            return ParseError.InputTooLong;
        }
    }

    // Host and port parsing
    let host_err = apply_canonical_host_and_port(out_url, scheme_str, host_port_part);
    guard host_err == ParseError.None else {
        return host_err;
    }

    // Pathname, search, and hash
    let path_err = append_canonical_path_and_query(out_url, is_spec, path_and_beyond);
    guard path_err == ParseError.None else {
        return path_err;
    }

    out_url.valid = true;
    return ParseError.None;
}

// Parses a decimal port number string up to 65535.
fn parse_port_number(port_str: const u8[:]) -> i32, bool {
    guard port_str.len > 0 else { return -1, false; }
    var val: i64 = 0;
    for char_byte in port_str {
        guard char_byte >= '0' && char_byte <= '9' else { return -1, false; }
        val = val * 10 + (char_byte - '0');
        if val > 65535 {
            return -1, false;
        }
    }
    return val as i32, true;
}

// Validates and parses an optional URL port slice into `port_out` (-1 if empty).
fn parse_optional_port(port_str: const u8[:], port_out: i32&) -> ParseError {
    if port_str.len == 0 {
        port_out = -1;
        return ParseError.None;
    }
    let port_num, port_ok = parse_port_number(port_str);
    guard port_ok else { return ParseError.InvalidPort; }
    port_out = port_num;
    return ParseError.None;
}

struct BracketedIpv6 {
    err:           ParseError  = ParseError.None,
    bracket_slice: const u8[:] = "",
    after_bracket: const u8[:] = "",
    zone_id:       const u8[:] = "",
    has_pct:       bool        = false,
}

// Parses and validates a bracketed IPv6 host literal with optional `%25` zone ID.
inline fn parse_bracketed_ipv6_checked(
    host_port:       const u8[:],
    compressed_ipv6: u8[..64]&,
) -> BracketedIpv6 {
    let close_bracket = bi::index_of_byte(host_port, ']');
    guard close_bracket > 0 && close_bracket < host_port.len else {
        return BracketedIpv6 { err: ParseError.InvalidIpv6, .. };
    }
    let addr_to_parse, z, pct = bi::split_once(host_port[1..close_bracket], "%25");
    guard parse_and_compress_ipv6(addr_to_parse, compressed_ipv6) else {
        return BracketedIpv6 { err: ParseError.InvalidIpv6, .. };
    }
    if pct {
        guard validate_zone_id(z) && is_scoped_ipv6_for_zone_id(compressed_ipv6[..]) else {
            return BracketedIpv6 { err: ParseError.InvalidIpv6, .. };
        }
    }
    return BracketedIpv6 {
        err:           ParseError.None,
        bracket_slice: host_port[..close_bracket + 1],
        after_bracket: host_port[close_bracket + 1..],
        zone_id:       z,
        has_pct:       pct,
    };
}

fn resolve_bracketed_ipv6_host(view: UrlView&, host_port_slice: const u8[:]) -> ParseError {
    var dummy_comp: u8[..64] = [];
    let parsed = parse_bracketed_ipv6_checked(host_port_slice, dummy_comp);
    guard parsed.err == ParseError.None else { return parsed.err; }

    view.host = parsed.bracket_slice;
    guard parsed.after_bracket.len > 0 else { return ParseError.None; }
    let port_str, has_colon = bi::strip_prefix(parsed.after_bracket, ":");
    guard has_colon else { return ParseError.InvalidHost; }
    guard !bi::eq_ascii_fold(view.scheme, "file") else { return ParseError.InvalidPort; }
    return parse_optional_port(port_str, view.port);
}

inline fn normalize_domain_host<B>(host_str: const u8[:], host_out: B&, write_out: bool) -> ParseError {
    guard !has_forbidden_host_code_point(host_str) else { return ParseError.ForbiddenHostCodePoint; }
    if !bi::is_pure_ascii(host_str) {
        let trimmed_host, had_dot = bi::strip_suffix(host_str, ".");
        var ace_buf: u8[..256] = [];
        guard to_ascii_domain(trimmed_host, ace_buf) else { return ParseError.InvalidHost; }
        if had_dot {
            guard bi::try_push(ace_buf, '.' as u8) else { return ParseError.InvalidHost; }
        }
        if write_out && !bi::try_set(host_out, ace_buf[..]) { return ParseError.InvalidHost; }
        return ParseError.None;
    }
    guard validate_host_punycode_labels(host_str) else { return ParseError.InvalidHost; }
    if write_out && !bi::try_set(host_out, host_str) { return ParseError.InvalidHost; }
    return ParseError.None;
}

fn resolve_regular_host_port(view: UrlView&, host_port_slice: const u8[:]) -> ParseError {
    let host_colon = bi::index_of_byte(host_port_slice, ':');
    if host_colon >= 0 && host_colon < host_port_slice.len {
        guard !bi::eq_ascii_fold(view.scheme, "file") else {
            return ParseError.InvalidPort;
        }
        view.host = host_port_slice[..host_colon];
        let port_err = parse_optional_port(host_port_slice[host_colon + 1..], view.port);
        guard port_err == ParseError.None else { return port_err; }
    } else {
        view.host = host_port_slice;
    }
    if view.is_special && !bi::eq_ascii_fold(view.scheme, "file") && view.host.len == 0 {
        return ParseError.MissingHost;
    }
    if is_plain_lower_ascii_domain(view.host) {
        return ParseError.None;
    }
    var dummy_host: u8[..1] = [];
    let host_err = normalize_domain_host(view.host, dummy_host, false);
    guard host_err == ParseError.None else { return host_err; }
    if view.is_special && !bi::eq_ascii_fold(view.scheme, "file") && host_ends_with_digit_label(view.host) {
        var canon_host: u8[..256] = [];
        guard bi::try_set(canon_host, view.host) else {
            return ParseError.InvalidHost;
        }
        let ipv4_err = canonicalize_whatwg_ipv4_host(canon_host);
        guard ipv4_err == ParseError.None && canon_host[..] == view.host else {
            return ParseError.InvalidHost;
        }
    }
    return ParseError.None;
}

fn resolve_view_authority(view: UrlView&, authority: const u8[:]) -> ParseError {
    let at_idx = bi::last_index_of_byte(authority, '@');
    var host_port_slice = authority;
    if at_idx >= 0 && at_idx < authority.len {
        guard !bi::eq_ascii_fold(view.scheme, "file") else {
            return ParseError.ForbiddenHostCodePoint;
        }
        let userinfo = authority[..at_idx];
        host_port_slice = authority[at_idx + 1..];
        let u_part, p_part, has_colon = bi::split_once_byte(userinfo, ':');
        view.username = if has_colon { u_part } else { userinfo };
        if has_colon {
            view.password = p_part;
        }
    }

    if host_port_slice.len > 0 && host_port_slice[0] == '[' {
        return resolve_bracketed_ipv6_host(view, host_port_slice);
    }
    return resolve_regular_host_port(view, host_port_slice);
}

inline fn split_view_path_query_hash(view: UrlView&, rest: const u8[:]) {
    let parts = split_path_query_hash(rest);
    view.pathname = parts.path;
    view.search = parts.query;
    view.hash = parts.hash;
}

checkfree inline fn has_unencoded_control_byte(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        let w = bi::read_le_u64(s, i);
        let x20 = w ^ 0x2020202020202020;
        let has_sp = ((x20 - 0x0101010101010101) & (~x20) & 0x8080808080808080) != 0;
        if bi::swar_has_ctl_or_del(w) || has_sp { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        if (URL_CHAR_CLS[s[i]] & 0x01) != 0 { return true; }
        i += 1;
    }
    return false;
}

checkfree inline fn has_ctl_or_backslash(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        let w = bi::read_le_u64(s, i);
        let x20 = w ^ 0x2020202020202020;
        let xbs = w ^ 0x5C5C5C5C5C5C5C5C;
        let m20 = (x20 - 0x0101010101010101) & (~x20);
        let mbs = (xbs - 0x0101010101010101) & (~xbs);
        if bi::swar_has_ctl_or_del(w) || (((m20 | mbs) & 0x8080808080808080) != 0) { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        if (URL_CHAR_CLS[s[i]] & 0x09) != 0 { return true; }
        i += 1;
    }
    return false;
}

inline fn is_valid_scheme_slice(scheme_slice: const u8[:]) -> bool {
    guard scheme_slice.len > 0 && bi::is_ascii_alpha(scheme_slice[0]) else { return false; }
    for char_byte in scheme_slice[1..] {
        guard bi::is_ascii_alphanumeric(char_byte) || char_byte == '+' || char_byte == '-' || char_byte == '.' else {
            return false;
        }
    }
    return true;
}

// Consumes leading authority slashes and resolves `view` authority fields.
inline fn consume_view_authority(
    view:      UrlView&,
    raw_input: const u8[:],
    cursor:    i64&,
) -> ParseError {
    let pos = cursor;
    guard pos >= 0 && pos <= raw_input.len else { return ParseError.InvalidScheme; }
    let slash_count = count_scheme_trailing_slashes(raw_input[pos..], false);
    let is_file = bi::eq_ascii_fold(view.scheme, "file");
    var auth_skip: i64 = -1;

    if view.is_special && !is_file {
        guard slash_count == 2 else { return ParseError.MissingHost; }
        auth_skip = 2;
    } else if slash_count >= 2 {
        auth_skip = 2;
    }

    guard auth_skip >= 0 else { return ParseError.None; }

    let auth_start = pos + auth_skip;
    guard auth_start >= 0 && auth_start <= raw_input.len else { return ParseError.MissingHost; }
    let auth_slice = raw_input[auth_start..];
    let rel_delim = scan_auth_end(auth_slice, view.is_special);
    var auth_view_slice = auth_slice;
    var next_cursor = raw_input.len;
    if rel_delim >= 0 && rel_delim < auth_slice.len {
        auth_view_slice = auth_slice[..rel_delim];
        next_cursor = auth_start + rel_delim;
    }
    let auth_err = resolve_view_authority(view, auth_view_slice);
    guard auth_err == ParseError.None else { return auth_err; }
    cursor = next_cursor;
    return ParseError.None;
}

// Parses a pre-matched `https://` or `http://` URL directly into `view`.
inline fn parse_view_fast_http(
    view:            UrlView&,
    raw_input:       const u8[:],
    fast_auth_start: i64,
) -> ParseError {
    guard fast_auth_start >= 7 && fast_auth_start <= raw_input.len else {
        return ParseError.InvalidScheme;
    }
    view.scheme = raw_input[..fast_auth_start - 3];
    view.is_special = true;
    guard !has_ctl_or_backslash(raw_input[fast_auth_start..]) else {
        return ParseError.ForbiddenHostCodePoint;
    }
    let auth_slice = raw_input[fast_auth_start..];
    let rel_delim = scan_auth_end(auth_slice, true);
    guard rel_delim >= 0 && rel_delim <= auth_slice.len else {
        return ParseError.InvalidHost;
    }
    let auth_err = resolve_view_authority(view, auth_slice[..rel_delim]);
    guard auth_err == ParseError.None else { return auth_err; }
    split_view_path_query_hash(view, auth_slice[rel_delim..]);
    view.valid = true;
    return ParseError.None;
}

// Parses a URL of arbitrary length into a non-owning UrlView with zero heap allocations.
// Defense(url-syntax-strict): Rejects malformed IPv6 (double ::, non-hex, unclosed bracket),
// CTLs, spaces, and file:port in URL views.
fn parse_view(raw_input: const u8[:]) -> UrlView, ParseError {
    var view = UrlView { valid: false, .. };
    guard raw_input.len > 0 else { return view, ParseError.EmptyInput; }
    view.raw = raw_input;

    let fast_auth_start = match_http_fast_prefix(raw_input);
    if fast_auth_start > 0 {
        let fast_err = parse_view_fast_http(view, raw_input, fast_auth_start);
        return view, fast_err;
    }

    // RFC 3986 Section 2 and CVE-2023-26159: Reject unencoded CRLF or NUL control characters
    guard !has_unencoded_control_byte(raw_input) else {
        return view, ParseError.ForbiddenHostCodePoint;
    }

    let first_delim = scan_scheme_delim(raw_input);
    guard first_delim > 0 && first_delim < raw_input.len && raw_input[first_delim] == ':' else {
        return view, ParseError.InvalidScheme;
    }

    let scheme_slice = raw_input[..first_delim];
    guard is_valid_scheme_slice(scheme_slice) else {
        return view, ParseError.InvalidScheme;
    }
    view.scheme = scheme_slice;
    view.is_special = is_special_scheme(scheme_slice);

    // Reject unnormalized backslashes in zero-copy special-scheme views
    guard !view.is_special || !bi::contains_byte(raw_input, '\\') else {
        return view, ParseError.ForbiddenHostCodePoint;
    }

    var cursor = first_delim + 1;
    let auth_err = consume_view_authority(view, raw_input, cursor);
    guard auth_err == ParseError.None else { return view, auth_err; }
    guard cursor >= 0 && cursor <= raw_input.len else { return view, ParseError.InvalidScheme; }

    split_view_path_query_hash(view, raw_input[cursor..]);
    view.valid = true;
    return view, ParseError.None;
}

fn resolve_bracketed_ipv6<B>(
    host_port: const u8[:],
    host_out:  B&,
    port_out:  i32&,
) -> ParseError {
    var compressed_ipv6: u8[..64] = [];
    let parsed = parse_bracketed_ipv6_checked(host_port, compressed_ipv6);
    guard parsed.err == ParseError.None else { return parsed.err; }

    let wrote_ok = bi::try_push(host_out, '[' as u8) &&
        bi::try_append(host_out, compressed_ipv6[..]) &&
        (!parsed.has_pct || (bi::try_append(host_out, "%25") && bi::try_append(host_out, parsed.zone_id))) &&
        bi::try_push(host_out, ']' as u8);
    guard wrote_ok else {
        host_out.clear();
        return ParseError.InvalidHost;
    }

    guard parsed.after_bracket.len > 0 else { return ParseError.None; }
    let port_str, has_colon = bi::strip_prefix(parsed.after_bracket, ":");
    let port_err = if has_colon {
        parse_optional_port(port_str, port_out)
    } else {
        ParseError.InvalidPort
    };
    if port_err != ParseError.None {
        host_out.clear();
    }
    return port_err;
}

// Extracts host and optional port from authority host_port token.
fn extract_host_and_port_canonical<B>(
    host_port: const u8[:],
    host_out:  B&,
    port_out:  i32&,
) -> ParseError {
    host_out.clear();
    port_out = -1;
    guard host_port.len > 0 else { return ParseError.MissingHost; }

    if host_port[0] == '[' {
        return resolve_bracketed_ipv6(host_port, host_out, port_out);
    }

    let colon_idx = bi::index_of_byte(host_port, ':');
    let host_str = if colon_idx >= 0 && colon_idx < host_port.len {
        host_port[..colon_idx]
    } else {
        host_port
    };
    guard host_str.len > 0 else { return ParseError.MissingHost; }
    let host_err = normalize_domain_host(host_str, host_out, true);
    guard host_err == ParseError.None else {
        host_out.clear();
        return host_err;
    }

    if colon_idx >= 0 && colon_idx < host_port.len {
        let port_err = parse_optional_port(host_port[colon_idx + 1..], port_out);
        if port_err != ParseError.None {
            host_out.clear();
            return port_err;
        }
    }

    return ParseError.None;
}

// Dot segment normalization (. and .., %2e and %2E)
fn is_dot_segment(seg: const u8[:]) -> bool {
    return seg == "." || bi::eq_ascii_fold(seg, "%2e");
}

fn is_double_dot_segment(seg: const u8[:]) -> bool {
    return seg == ".." ||
           bi::eq_ascii_fold(seg, ".%2e") ||
           bi::eq_ascii_fold(seg, "%2e.") ||
           bi::eq_ascii_fold(seg, "%2e%2e");
}

fn is_windows_drive_segment(seg: const u8[:]) -> bool {
    return seg.len == 2 && bi::is_ascii_alpha(seg[0]) && (seg[1] == ':' || seg[1] == '|');
}

fn can_pop_double_dot_segment(
    is_file:    bool,
    out_url:    const Url&,
    seg_starts: const u16[..1024]&,
) -> bool {
    guard seg_starts.len > 0 else { return false; }
    if is_file && seg_starts.len == 1 {
        let prev_start = seg_starts[0] as i64;
        return prev_start >= 0 && prev_start <= out_url.href.len &&
               !is_windows_drive_segment(out_url.href[prev_start..]);
    }
    return true;
}

fn handle_path_segment(
    seg:          const u8[:],
    is_file:      bool,
    out_url:      Url&,
    seg_starts:   u16[..1024]&,
    last_was_dot: bool&,
) -> ParseError {
    if is_dot_segment(seg) {
        last_was_dot = true;
        return ParseError.None;
    }
    if is_double_dot_segment(seg) {
        last_was_dot = true;
        guard seg_starts.len > 0 && can_pop_double_dot_segment(is_file, out_url, seg_starts) else {
            return ParseError.None;
        }
        let pop_to = (seg_starts[seg_starts.len - 1] as i64) - 1;
        guard pop_to >= 0 && pop_to <= out_url.href.len else { return ParseError.InputTooLong; }
        out_url.href.resize(pop_to);
        seg_starts.pop();
        return ParseError.None;
    }
    last_was_dot = false;
    guard bi::try_push(out_url.href, '/' as u8) else { return ParseError.InputTooLong; }
    let cur_start = out_url.href.len as u16;
    if is_file && seg_starts.len == 0 && seg.len == 2 && is_windows_drive_segment(seg) && seg[1] == '|' {
        guard bi::try_push(out_url.href, seg[0]) && bi::try_push(out_url.href, ':' as u8) else {
            return ParseError.InputTooLong;
        }
    } else {
        guard bi::try_append(out_url.href, seg) else { return ParseError.InputTooLong; }
    }
    guard bi::try_push(seg_starts, cur_start) else { return ParseError.PathTooDeep; }
    return ParseError.None;
}

inline fn is_path_sep_byte(b: u8, is_spec: bool) -> bool {
    return b == '/' || (is_spec && b == '\\');
}

inline fn is_path_delimiter_at(raw_path: const u8[:], scan_idx: i64, is_spec: bool) -> bool {
    if scan_idx == raw_path.len { return true; }
    return is_path_sep_byte(raw_path[scan_idx], is_spec);
}

fn is_single_file_drive_segment(seg_starts: const u16[..1024]&, href_slice: const u8[:]) -> bool {
    guard seg_starts.len == 1 else { return false; }
    let first_start = seg_starts[0] as i64;
    guard first_start >= 0 && first_start <= href_slice.len else { return false; }
    return is_windows_drive_segment(href_slice[first_start..]);
}

// Defense(authority-less-double-slash): Prepends '/.' to authority-less paths starting with '//'
// so re-parsing href cannot promote the first path segment into a host.
fn ensure_trailing_slash_if_needed(
    out_url:           Url&,
    path_start_offset: i64,
    needs_slash:       bool,
) -> ParseError {
    guard path_start_offset >= 0 && path_start_offset <= out_url.href.len else {
        return ParseError.InputTooLong;
    }
    if needs_slash && (out_url.href.len == 0 || out_url.href.len == path_start_offset ||
       out_url.href[out_url.href.len - 1] != '/') {
        guard bi::try_push(out_url.href, '/' as u8) else { return ParseError.InputTooLong; }
    }
    if out_url.host_start < 0 && path_start_offset + 1 < out_url.href.len &&
       out_url.href[path_start_offset] == '/' && out_url.href[path_start_offset + 1] == '/' {
        let old_len = out_url.href.len;
        guard old_len + 2 <= out_url.href.cap else { return ParseError.InputTooLong; }
        out_url.href.push(0);
        out_url.href.push(0);
        var move_idx = old_len - 1;
        while move_idx >= path_start_offset {
            out_url.href[move_idx + 2] = out_url.href[move_idx];
            move_idx--;
        }
        out_url.href[path_start_offset] = '/';
        out_url.href[path_start_offset + 1] = '.';
    }
    return ParseError.None;
}

fn path_needs_trailing_slash(
    raw_path:          const u8[:],
    is_spec:           bool,
    path_start_offset: i64,
    is_file:           bool,
    seg_starts:        const u16[..1024]&,
    last_was_dot:      bool,
    href_slice:        const u8[:],
) -> bool {
    if href_slice.len == path_start_offset && is_spec { return true; }
    guard raw_path.len > 0 else { return false; }
    if last_was_dot || is_path_delimiter_at(raw_path, raw_path.len - 1, is_spec) { return true; }
    return is_file && is_single_file_drive_segment(seg_starts, href_slice);
}

fn collapse_path_with_segments(
    out_url:           Url&,
    is_spec:           bool,
    path_start_offset: i64,
    raw_path:          const u8[:],
    is_file:           bool,
) -> ParseError {
    guard raw_path.len > 0 else {
        let empty_needs_slash = if is_spec { out_url.href.len == path_start_offset } else { false };
        return ensure_trailing_slash_if_needed(out_url, path_start_offset, empty_needs_slash);
    }
    var seg_starts: u16[..1024] = [];
    let lead = if is_path_delimiter_at(raw_path, 0, is_spec) { 1 } else { 0 };
    let tail = raw_path[lead..];
    var cur: i64 = 0;
    var last_was_dot = false;

    for b, idx in tail {
        if !is_path_sep_byte(b, is_spec) { continue; }
        guard cur <= idx else { out_url.valid = false; return ParseError.InputTooLong; }
        let seg_err = handle_path_segment(
            tail[cur..idx], is_file, out_url, seg_starts, last_was_dot,
        );
        guard seg_err == ParseError.None else { out_url.valid = false; return seg_err; }
        cur = idx + 1;
    }
    guard cur <= tail.len else { out_url.valid = false; return ParseError.InputTooLong; }
    let tail_err = handle_path_segment(tail[cur..], is_file, out_url, seg_starts, last_was_dot);
    guard tail_err == ParseError.None else { out_url.valid = false; return tail_err; }

    let needs_slash = path_needs_trailing_slash(
        raw_path,
        is_spec,
        path_start_offset,
        is_file,
        seg_starts,
        last_was_dot,
        out_url.href[..],
    );
    return ensure_trailing_slash_if_needed(out_url, path_start_offset, needs_slash);
}

checkfree inline fn is_plain_path(raw_path: const u8[:]) -> bool {
    for b in raw_path {
        if (URL_CHAR_CLS[b] & 0x20) != 0 { return false; }
    }
    return true;
}

fn collapse_path_directly(out_url: Url&, is_spec: bool, raw_path: const u8[:]) -> ParseError {
    let path_start_offset: i64 = out_url.href.len;
    guard raw_path.len > 0 else {
        if is_spec {
            guard bi::try_push(out_url.href, '/' as u8) else { return ParseError.InputTooLong; }
        }
        return ParseError.None;
    }

    let is_file = out_url.scheme_end == 4 && out_url.href.len >= 4 && out_url.href[..4] == "file";
    let no_double_lead = out_url.host_start >= 0 || raw_path.len < 2 || raw_path[1] != '/';
    if !is_file && raw_path[0] == '/' && no_double_lead && raw_path.len <= 1024 &&
       is_plain_path(raw_path) {
        guard bi::try_append(out_url.href, raw_path) else {
            out_url.valid = false;
            return ParseError.InputTooLong;
        }
        return ParseError.None;
    }

    return collapse_path_with_segments(out_url, is_spec, path_start_offset, raw_path, is_file);
}

fn append_canonical_path_and_query(out_url: Url&, is_spec: bool, path_and_beyond: const u8[:]) -> ParseError {
    guard !has_unencoded_control_byte(path_and_beyond) else {
        out_url.valid = false;
        return ParseError.ForbiddenHostCodePoint;
    }
    let parts = split_path_query_hash(path_and_beyond);

    out_url.pathname_start = out_url.href.len as i32;
    let path_err = collapse_path_directly(out_url, is_spec, parts.path);
    guard path_err == ParseError.None else {
        out_url.valid = false;
        return path_err;
    }
    out_url.pathname_end = out_url.href.len as i32;
    return append_query_and_hash(out_url, parts.query, parts.hash);
}

fn copy_base_authority_offsets(out_url: Url&, base_url: const Url&) {
    out_url.scheme_end = base_url.scheme_end;
    out_url.username_start = base_url.username_start;
    out_url.username_end = base_url.username_end;
    out_url.password_start = base_url.password_start;
    out_url.password_end = base_url.password_end;
    out_url.host_start = base_url.host_start;
    out_url.host_end = base_url.host_end;
    out_url.port_start = base_url.port_start;
    out_url.port_end = base_url.port_end;
    out_url.port = base_url.port;
}

fn resolve_relative_query_and_hash(
    out_url:   Url&,
    base_url:  const Url&,
    rel_input: const u8[:],
) -> ParseError {
    guard !has_unencoded_control_byte(rel_input) else {
        return ParseError.ForbiddenHostCodePoint;
    }
    let base_href = href(base_url);
    let base_path_end = if base_url.pathname_end >= 0 {
        base_url.pathname_end
    } else if base_url.host_end >= 0 {
        base_url.host_end
    } else {
        base_url.scheme_end + 1
    };
    guard base_path_end >= 0 && base_path_end <= base_href.len &&
          bi::try_append(out_url.href, base_href[..base_path_end]) else {
        return ParseError.InputTooLong;
    }
    copy_base_authority_offsets(out_url, base_url);
    out_url.pathname_start = base_url.pathname_start;
    out_url.pathname_end = base_url.pathname_end;

    let hash_pos = bi::index_of_byte(rel_input, '#');
    var q_part: const u8[:] = rel_input;
    var h_part: const u8[:] = rel_input[..0];
    if hash_pos >= 0 && hash_pos < rel_input.len {
        q_part = rel_input[..hash_pos];
        h_part = rel_input[hash_pos..];
    }
    let qh_err = append_query_and_hash(out_url, q_part, h_part);
    guard qh_err == ParseError.None else { return qh_err; }

    out_url.valid = true;
    return ParseError.None;
}

inline fn build_file_root_relative_path(
    combined_path: u8[..2048]&,
    base_url:      const Url&,
    rel_input:     const u8[:],
) -> bool {
    let base_path = pathname(base_url);
    let has_base_drive = base_path.len >= 3 && base_path[0] == '/' && is_windows_drive_segment(base_path[1..3]);
    var rel_has_drive = false;
    let rel_start = if rel_input.len > 1 && (rel_input[1] == '/' || rel_input[1] == '\\') { 2 } else { 1 };
    if rel_input.len >= rel_start + 2 && is_windows_drive_segment(rel_input[rel_start..rel_start + 2]) {
        rel_has_drive = true;
    }
    if has_base_drive && !rel_has_drive && base_path.len >= 2 {
        guard bi::try_push(combined_path, '/' as u8) &&
              bi::try_push(combined_path, base_path[1]) &&
              bi::try_push(combined_path, ':' as u8) else {
            return false;
        }
    }
    return bi::try_append(combined_path, rel_input);
}

inline fn build_dir_relative_path(
    combined_path: u8[..2048]&,
    base_url:      const Url&,
    rel_input:     const u8[:],
) -> bool {
    let base_path = pathname(base_url);
    let last_slash = bi::last_index_of_byte(base_path, '/');
    if last_slash >= 0 && last_slash < base_path.len {
        guard bi::try_append(combined_path, base_path[..last_slash + 1]) else { return false; }
    } else {
        guard bi::try_push(combined_path, '/' as u8) else { return false; }
    }
    return bi::try_append(combined_path, rel_input);
}

fn resolve_relative_hash_only(
    out_url:   Url&,
    base_url:  const Url&,
    rel_input: const u8[:],
) -> ParseError {
    guard !has_unencoded_control_byte(rel_input) else {
        return ParseError.ForbiddenHostCodePoint;
    }
    guard copy_base_no_hash(out_url, base_url) else {
        return ParseError.InputTooLong;
    }
    out_url.hash_start = out_url.href.len as i32;
    guard bi::try_append(out_url.href, rel_input) else {
        out_url.valid = false;
        return ParseError.InputTooLong;
    }
    out_url.hash_end = out_url.href.len as i32;
    out_url.valid = true;
    return ParseError.None;
}

inline fn build_relative_combined_path(
    combined_path: u8[..2048]&,
    base_url:      const Url&,
    rel_input:     const u8[:],
    is_spec:       bool,
) -> bool {
    if rel_input[0] == '/' || (is_spec && rel_input[0] == '\\') {
        if is_file(base_url) {
            return build_file_root_relative_path(combined_path, base_url, rel_input);
        }
        return bi::try_append(combined_path, rel_input);
    }
    return build_dir_relative_path(combined_path, base_url, rel_input);
}

fn resolve_relative_path_against_base(
    out_url:   Url&,
    base_url:  const Url&,
    rel_input: const u8[:],
) -> ParseError {
    guard rel_input.len > 0 else {
        guard copy_base_no_hash(out_url, base_url) else { return ParseError.InputTooLong; }
        out_url.hash_start = -1;
        out_url.hash_end = -1;
        out_url.has_opaque_path = base_url.has_opaque_path;
        out_url.valid = true;
        return ParseError.None;
    }

    let is_spec = base_url.is_special;
    out_url.is_special = is_spec;

    if rel_input[0] == '#' {
        return resolve_relative_hash_only(out_url, base_url, rel_input);
    }
    if rel_input[0] == '?' {
        return resolve_relative_query_and_hash(out_url, base_url, rel_input);
    }

    let base_href = href(base_url);
    var auth_end = max(base_url.port_end, base_url.host_end);
    if auth_end < 0 { auth_end = base_url.scheme_end + 1; }
    guard auth_end >= 0 && auth_end <= base_href.len &&
          bi::try_append(out_url.href, base_href[..auth_end]) else {
        return ParseError.InputTooLong;
    }
    copy_base_authority_offsets(out_url, base_url);

    var combined_path: u8[..2048] = [];
    guard build_relative_combined_path(combined_path, base_url, rel_input, is_spec) else {
        return ParseError.InputTooLong;
    }

    let path_err = append_canonical_path_and_query(out_url, is_spec, combined_path[..]);
    guard path_err == ParseError.None else {
        out_url.valid = false;
        return path_err;
    }
    out_url.valid = true;
    return ParseError.None;
}
