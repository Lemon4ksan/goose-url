// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Fast query parameter scanner, percent decoding, and form URL-encoding.
namespace url;

import std;
import url.bytes_internal;

namespace bi = url_internal;

fn percent_decode_query<B>(input_bytes: const u8[:], out: B&) -> bool {
    out.clear();
    guard input_bytes.len > 0 else { return true; }
    if input_bytes.len >= 24 && bi::index_of_byte(input_bytes, '%') < 0 {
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

// Sanitizes query input by stripping leading '?' and truncating at fragment '#'.
fn sanitize_query_input(raw: const u8[:]) -> const u8[:], i64 {
    guard raw.len > 0 else { return "", 0; }
    let input_no_q, had_q = bi::strip_prefix(raw, "?");
    var input = input_no_q;
    let base: i64 = if had_q { 1 } else { 0 };
    let hash_idx = bi::index_of_byte(input, '#');
    if hash_idx >= 0 && hash_idx <= input.len { input = input[..hash_idx]; }
    return input, base;
}

// ---- Fast zero-allocation query parameter lookup ---------------------------

enum QueryParamMatch {
    Missing,
    Valueless,
    Value,
}

inline fn query_key_matches(raw_stmt_key: const u8[:], key: const u8[:]) -> bool {
    if raw_stmt_key == key { return true; }
    guard bi::contains_byte(raw_stmt_key, '%') else { return false; }
    var dec_key: u8[..64] = [];
    return percent_decode_query(raw_stmt_key, dec_key) && dec_key[..] == key;
}

fn match_query_statement(statement: const u8[:], key: const u8[:]) -> const u8[:], QueryParamMatch {
    let raw_key, raw_val, has_eq = bi::split_once_byte(statement, '=');
    let stmt_key = if has_eq { raw_key } else { statement };
    guard query_key_matches(stmt_key, key) else { return "", QueryParamMatch.Missing; }
    if has_eq { return raw_val, QueryParamMatch.Value; }
    return "", QueryParamMatch.Valueless;
}

fn find_raw_query_param(raw_query: const u8[:], key: const u8[:]) -> const u8[:], QueryParamMatch {
    guard key.len > 0 && raw_query.len > 0 else { return "", QueryParamMatch.Missing; }
    let q, _ = sanitize_query_input(raw_query);
    var rem = q;
    while rem.len > 0 {
        let statement, tail, has_amp = bi::split_once_byte(rem, '&');
        rem = if has_amp { tail } else { "" };
        guard statement.len > 0 else { continue; }
        let val, kind = match_query_statement(statement, key);
        if kind != QueryParamMatch.Missing { return val, kind; }
    }
    return "", QueryParamMatch.Missing;
}

// Fast zero-allocation query parameter lookup directly from raw query slice.
// Returns QueryParamMatch.Value (writing decoded value into out), QueryParamMatch.Valueless
// (clearing out), or QueryParamMatch.Missing (not found or buffer overflow).
// Defense(query-frag-iso): Stops query scan at '#' and fails closed on undersized output buffers
// to stop fragment parameter injection (RFC 3986 Section 3.4).
fn get_query_param<B>(raw_query: const u8[:], key: const u8[:], out: B&) -> QueryParamMatch {
    let raw_val, match_kind = find_raw_query_param(raw_query, key);
    if match_kind == QueryParamMatch.Valueless {
        out.clear();
        return QueryParamMatch.Valueless;
    }
    guard match_kind == QueryParamMatch.Value else { return QueryParamMatch.Missing; }
    guard percent_decode_query(raw_val, out) else {
        out.clear();
        return QueryParamMatch.Missing;
    }
    return QueryParamMatch.Value;
}

// Fast zero-allocation query parameter existence check.
fn has_query_param(raw_query: const u8[:], key: const u8[:]) -> bool {
    let _, match_kind = find_raw_query_param(raw_query, key);
    return match_kind != QueryParamMatch.Missing;
}

// ---- Form URL-encoding (WHATWG / RFC 6749 / RFC 7009 / RFC 7662) -----------

const UPPER_HEX_DIGITS: const u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
];

inline fn is_form_urlencode_safe(b: u8) -> bool {
    return bi::is_ascii_alphanumeric(b) || b == '-' || b == '.' || b == '_' || b == '*';
}

inline fn append_form_urlencoded(src: const u8[:], dst: u8[..1024]&) -> bool {
    var temp: u8[..1024] = [];
    let rem = bi::sub_sat_i64(dst.cap, dst.len);
    for b in src {
        if b == ' ' || is_form_urlencode_safe(b) {
            guard temp.len < rem else { return false; }
            temp.push(if b == ' ' { '+' } else { b });
        } else {
            guard temp.len + 3 <= rem else { return false; }
            temp.push('%');
            temp.push(UPPER_HEX_DIGITS[(b >> 4) & 0x0F]);
            temp.push(UPPER_HEX_DIGITS[b & 0x0F]);
        }
    }
    dst.append(temp[..]);
    return true;
}

// Decodes an `application/x-www-form-urlencoded` slice into `out`.
fn decode_form_urlencoded(src: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    var temp: u8[..256] = [];
    defer bi::zeroize_bytes(temp[..]);
    var i: i64 = 0;
    let total = src.len;
    while i < total {
        let b = src[i];
        if b == '+' {
            guard bi::try_push(temp, ' ' as u8) else { return false; }
            i += 1;
        } else if b == '%' {
            guard i + 2 < total else { return false; }
            let dec = decode_pct_byte(src[i + 1], src[i + 2]);
            guard dec > 0 && bi::try_push(temp, dec as! u8) else { return false; }
            i += 3;
        } else {
            guard b != 0 && bi::try_push(temp, b) else { return false; }
            i += 1;
        }
    }
    out.append(temp[..]);
    return true;
}

inline fn needs_query_component_escape(b: u8) -> bool {
    if b <= 0x20 || b >= 0x7F { return true; }
    return b == '&' || b == '=' || b == '#' || b == '+' || b == '%';
}

// Escapes special delimiters and control characters in a query parameter component (RFC 3986 Section 3.4).
// Rolls back `out` to its original length if buffer capacity is exceeded.
fn append_query_component<B>(raw: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for b in raw {
        if needs_query_component_escape(b) {
            guard bi::try_push(out, '%' as u8) else { return false; }
            guard bi::try_push(out, UPPER_HEX_DIGITS[((b >> 4) & 0x0F) as i64]) else { return false; }
            guard bi::try_push(out, UPPER_HEX_DIGITS[(b & 0x0F) as i64]) else { return false; }
        } else {
            guard bi::try_push(out, b) else { return false; }
        }
    }
    committed = true;
    return true;
}
