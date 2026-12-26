// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// URL percent-decoding, path dot-segment normalization, and API endpoint resolution.
namespace url;

import std;
import url.bytes_internal;

namespace bi = url_internal;

// Decodes two ASCII hex characters (`b1`, `b2`) from a `%XX` escape into 0..255, or -1 if invalid.
inline fn decode_pct_byte(b1: u8, b2: u8) -> i32 {
    let hi = bi::hex_digit_to_val(b1);
    let lo = bi::hex_digit_to_val(b2);
    return if hi >= 0 && lo >= 0 { (hi << 4) | lo } else { -1 };
}

// Defense(pct-decode-cap): Checks capacity against decoded output bytes per push and clears out
// on overflow instead of rejecting raw inputs whose decoded length fits.
fn percent_decode<B>(input_bytes: const u8[:], out: B&) -> bool {
    out.clear();
    guard input_bytes.len > 0 else { return true; }
    if bi::index_of_byte(input_bytes, '%') < 0 {
        return bi::try_set(out, input_bytes);
    }
    var scan_idx: i64 = 0;
    let total = input_bytes.len;
    while scan_idx >= 0 && scan_idx < total {
        var decoded_char = input_bytes[scan_idx];
        var step: i64 = 1;
        if decoded_char == '%' && scan_idx + 2 < total {
            let dec = decode_pct_byte(input_bytes[scan_idx + 1], input_bytes[scan_idx + 2]);
            if dec >= 0 {
                decoded_char = dec as! u8;
                step = 3;
            }
        }
        guard bi::try_push(out, decoded_char) else {
            out.clear();
            return false;
        }
        scan_idx += step;
    }
    return true;
}

// Strips ASCII control bytes (<= 0x1F, 0x7F) and converts `\` to `/` into `cleaned`.
inline fn sanitize_url_path_bytes(raw_path: const u8[:], cleaned: u8[..2048]&) -> bool {
    for b in raw_path {
        if b <= 0x1F || b == 0x7F { continue; }
        let ch: u8 = if b == '\\' { '/' } else { b };
        guard bi::try_push(cleaned, ch) else { return false; }
    }
    return true;
}

// Applies one URL path segment (`.`, `..`, `%2e` variants, or literal) to `out`.
inline fn apply_normalized_path_segment<B>(
    seg:          const u8[:],
    seg_starts:   u16[..512]&,
    out:          B&,
    last_was_dot: bool&,
) -> bool {
    if is_dot_segment(seg) {
        last_was_dot = true;
        return true;
    }
    if is_double_dot_segment(seg) {
        last_was_dot = true;
        if seg_starts.len > 0 {
            let pop_to = (seg_starts[seg_starts.len - 1] as i64) - 1;
            guard pop_to >= 0 && pop_to <= out.len else { return false; }
            out.resize(pop_to);
            seg_starts.pop();
        }
        return true;
    }
    last_was_dot = false;
    guard bi::try_push(out, '/' as u8) else { return false; }
    let cur_start = out.len as u16;
    return bi::try_append(out, seg) && bi::try_push(seg_starts, cur_start);
}

inline fn needs_trailing_path_slash(
    clean_slice:  const u8[:],
    out_slice:    const u8[:],
    saved_len:    i64,
    last_was_dot: bool,
) -> bool {
    guard out_slice.len > saved_len && out_slice.len > 0 else { return true; }
    let ended_slash = clean_slice.len > 0 && clean_slice[clean_slice.len - 1] == '/';
    guard last_was_dot || ended_slash else { return false; }
    return out_slice[out_slice.len - 1] != '/';
}

checkfree inline fn has_path_ctl_or_backslash(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        let w = bi::read_le_u64(s, i);
        if bi::swar_has_ctl_or_del(w) || bi::swar_has_byte(w, '\\') { return true; }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = s[i];
        if b <= 0x1F || b == 0x7F || b == '\\' { return true; }
        i += 1;
    }
    return false;
}

inline fn collapse_clean_path<B>(clean_slice: const u8[:], out: B&, saved_len: i64) -> bool {
    var seg_starts:   u16[..512]  = [];
    var last_was_dot: bool        = false;
    var rem:          const u8[:] = clean_slice;
    if rem.len > 0 && rem[0] == '/' { rem = rem[1..]; }
    loop {
        let seg, tail, has_slash = bi::split_once_byte(rem, '/');
        guard apply_normalized_path_segment(seg, seg_starts, out, last_was_dot) else {
            return false;
        }
        guard has_slash else { break; }
        rem = tail;
    }
    if needs_trailing_path_slash(clean_slice, out[..], saved_len, last_was_dot) {
        return bi::try_push(out, '/' as u8);
    }
    return true;
}

// Strips ASCII control bytes (<= 0x1F, 0x7F), treats '\' as '/' (WHATWG special-scheme path),
// and collapses `.`, `..`, and `%2e`-encoded dot segments into `out` (RFC 3986 Section 5.2.4).
// Always produces a path starting with `/`. Rolls back `out` on capacity overflow.
fn normalize_path<B>(raw_path: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var cleaned: u8[..2048] = [];
    let needs_clean = has_path_ctl_or_backslash(raw_path);
    if needs_clean {
        guard sanitize_url_path_bytes(raw_path, cleaned) else { return false; }
    } else {
        guard raw_path.len <= 2048 else { return false; }
    }

    let clean_slice: const u8[:] = if needs_clean { cleaned[..] } else { raw_path };
    if clean_slice.len > 0 && clean_slice[0] == '/' && is_plain_path(clean_slice) {
        guard bi::try_append(out, clean_slice) else { return false; }
        committed = true;
        return true;
    }

    guard collapse_clean_path(clean_slice, out, saved_len) else { return false; }
    committed = true;
    return true;
}

// Determines if this URL represents a file-system URL (scheme == "file").
fn is_file(url_val: const Url&) -> bool {
    return url_val.valid && scheme(url_val) == "file";
}

// Resolves an API endpoint against a base URL using service mount-prefix semantics.
// Unlike RFC 3986 reference resolution, the base URL's pathname is preserved as a prefix.
fn resolve_endpoint(base_url: const Url&, endpoint: const u8[:]) -> Url {
    let res_url, _ = parse_endpoint(base_url, endpoint);
    return res_url;
}

inline fn find_scheme_colon(s: const u8[:]) -> i64 {
    for scan_idx in s.len {
        let char_byte = s[scan_idx];
        if char_byte == ':' { return scan_idx; }
        if char_byte == '/' || char_byte == '\\' || char_byte == '?' || char_byte == '#' { break; }
    }
    return -1;
}

inline fn find_query_or_hash_start(s: const u8[:]) -> i64 {
    let before_q, _, _ = bi::partition_byte(s, '?');
    let before_h, _, _ = bi::partition_byte(before_q, '#');
    return before_h.len;
}

inline fn strip_leading_slashes(s: const u8[:]) -> const u8[:] {
    for b, i in s {
        if b != '/' && b != '\\' { return s[i..]; }
    }
    return "";
}

inline fn append_endpoint_combined_path(
    base_url: const Url&,
    ep_str:   const u8[:],
    combined: u8[..2048]&,
) -> bool {
    let path_end = find_query_or_hash_start(ep_str);
    guard path_end >= 0 && path_end <= ep_str.len else { return false; }
    guard bi::try_append(combined, pathname(base_url)) else { return false; }
    if !bi::ends_with(combined[..], "/") {
        guard bi::try_push(combined, '/' as u8) else { return false; }
    }
    let prefix_len = bi::collapse_repeats_in_place(combined[..], '/');
    combined.resize(prefix_len);
    return bi::try_append(combined, strip_leading_slashes(ep_str[..path_end])) &&
        bi::try_append(combined, ep_str[path_end..]);
}

// Resolves an API endpoint against base_url preserving base_url's path as a mount prefix.
// Defense(url-scheme-fallback): Rejects malformed explicit-scheme URLs instead of joining them as
// relative paths and blocks CTL/space/file:port.
fn parse_endpoint(base_url: const Url&, endpoint: const u8[:]) -> Url, ParseError {
    guard base_url.valid else {
        return Url { valid: false, .. }, ParseError.RelativeWithoutBase;
    }

    guard endpoint.len <= 2048 else {
        return Url { valid: false, .. }, ParseError.InputTooLong;
    }

    var cleaned_endpoint: u8[..2048] = [];
    clean_input_string(endpoint, cleaned_endpoint);
    guard cleaned_endpoint.len > 0 else {
        return copy(base_url), ParseError.None;
    }

    let ep_str = cleaned_endpoint[..];

    // Delegate explicit-scheme endpoints through base resolution so same-scheme relative forms
    // (e.g. "https:evil.com/path") match WHATWG URL semantics instead of switching authorities.
    let colon_pos = find_scheme_colon(ep_str);
    if colon_pos > 0 && colon_pos <= ep_str.len && is_valid_scheme_slice(ep_str[..colon_pos]) {
        return parse_with_base(ep_str, base_url);
    }

    // Protocol-relative (//...) inherits scheme from base
    if ep_str.len >= 2 && ep_str[0] == '/' && ep_str[1] == '/' {
        return parse_with_base(ep_str, base_url);
    }

    // Hash-only (#frag) or Query-only (?query) delegates to reference resolution
    if ep_str[0] == '#' || ep_str[0] == '?' {
        return parse_with_base(ep_str, base_url);
    }

    var combined: u8[..2048] = [];
    guard append_endpoint_combined_path(base_url, ep_str, combined) else {
        return Url { valid: false, .. }, ParseError.InputTooLong;
    }
    return parse_with_base(combined[..], base_url);
}
