// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// URL types, accessors, error codes, and public factory functions.
namespace url;

import std;
import url.bytes_internal;

namespace bi = url_internal;

// ---- URL parse errors and enumerations -------------------------------------

enum ParseError {
    None,
    EmptyInput,
    InputTooLong,
    PathTooDeep,
    InvalidScheme,
    MissingHost,
    InvalidHost,
    InvalidIpv6,
    InvalidPort,
    ForbiddenHostCodePoint,
    RelativeWithoutBase,
    OpaqueBaseCannotResolveRelative,
}

fn is_ok(err: ParseError) -> bool {
    return err == ParseError.None;
}

// ---- Canonical URL model with single buffer and index offsets --------------

// Url represents a canonical WHATWG URL with a single normalized contiguous buffer
// (href) and compact index offsets, eliminating substring heap allocations.
struct Url {
    href:            u8[..2048] = [],
    scheme_end:      i32        = -1, // Index of ':' separating scheme
    username_start:  i32        = -1,
    username_end:    i32        = -1,
    password_start:  i32        = -1,
    password_end:    i32        = -1,
    host_start:      i32        = -1,
    host_end:        i32        = -1,
    port_start:      i32        = -1,
    port_end:        i32        = -1,
    pathname_start:  i32        = -1,
    pathname_end:    i32        = -1,
    search_start:    i32        = -1,
    search_end:      i32        = -1,
    hash_start:      i32        = -1,
    hash_end:        i32        = -1,
    port:            i32        = -1, // -1 if omitted or default
    is_special:      bool       = false,
    has_opaque_path: bool       = false,
    valid:           bool       = false,
}

// UrlView represents a zero-copy, non-owning view of a URL of arbitrary length.
// It holds slices directly pointing into the original input without buffer capacity limits,
// making it suitable for streaming inspection and arbitrarily long URLs.
struct UrlView {
    raw:        const u8[:] = "",
    scheme:     const u8[:] = "",
    username:   const u8[:] = "",
    password:   const u8[:] = "",
    host:       const u8[:] = "",
    port:       i32         = -1,
    pathname:   const u8[:] = "",
    search:     const u8[:] = "",
    hash:       const u8[:] = "",
    is_special: bool        = false,
    valid:      bool        = false,
}

fn href(view: const UrlView&) -> const u8[:] { return view.raw; }
fn scheme(view: const UrlView&) -> const u8[:] { return view.scheme; }
fn host(view: const UrlView&) -> const u8[:] { return view.host; }
fn hostname(view: const UrlView&) -> const u8[:] { return view.host; }
fn pathname(view: const UrlView&) -> const u8[:] { return view.pathname; }
fn search(view: const UrlView&) -> const u8[:] { return view.search; }
fn hash(view: const UrlView&) -> const u8[:] { return view.hash; }
fn port(view: const UrlView&) -> i32 { return view.port; }
fn is_valid(view: const UrlView&) -> bool { return view.valid; }

// ---- Origin and registrable site models ------------------------------------

enum OriginKind {
    Tuple,
    Opaque,
}

struct Origin {
    kind:   OriginKind = OriginKind.Tuple,
    scheme: u8[..64]   = [],
    host:   u8[..256]  = [],
    port:   i32        = -1,
    nonce:  u64        = 0,
}

struct RegistrableSite {
    scheme:             u8[..64]  = [],
    registrable_domain: u8[..256] = [],
}

// Global monotonic nonce generator for opaque origins
var g_opaque_nonce_counter = 1 as u64;

fn new_opaque_origin() -> Origin {
    var orig = Origin { kind: OriginKind.Opaque, nonce: g_opaque_nonce_counter, .. };
    g_opaque_nonce_counter += 1;
    if g_opaque_nonce_counter == 0 { g_opaque_nonce_counter = 1; }
    return orig;
}

fn default_port_for_scheme(scheme_str: const u8[:]) -> i32 {
    if bi::eq_ascii_fold(scheme_str, "http") || bi::eq_ascii_fold(scheme_str, "ws") { return 80; }
    if bi::eq_ascii_fold(scheme_str, "https") || bi::eq_ascii_fold(scheme_str, "wss") { return 443; }
    if bi::eq_ascii_fold(scheme_str, "ftp") { return 21; }
    return -1;
}

inline fn format_bracketed_ipv6_no_zone<B>(host: const u8[:], out: B&) -> bool {
    let inner = strip_ipv6_brackets(host);
    let addr_part, _, _ = bi::split_once_byte(inner, '%');
    var comp_ipv6: u8[..64] = [];
    guard parse_and_compress_ipv6(addr_part, comp_ipv6) &&
          bi::try_push(out, '[' as u8) &&
          bi::try_append(out, comp_ipv6[..]) &&
          bi::try_push(out, ']' as u8) else {
        out.clear();
        return false;
    }
    return true;
}

fn new_origin_tuple(scheme: const u8[:], host: const u8[:], port: i32) -> Origin {
    guard scheme.len > 0 && scheme.len <= 64 else { return new_opaque_origin(); }
    var eff_port = port;
    if eff_port < 0 {
        eff_port = default_port_for_scheme(scheme);
    }
    var orig = Origin { kind: OriginKind.Tuple, port: eff_port, .. };
    guard bi::try_append(orig.scheme, scheme) else { return new_opaque_origin(); }
    bi::make_ascii_lowercase(orig.scheme[..]);

    if bi::contains_byte(host, ':') {
        guard format_bracketed_ipv6_no_zone(host, orig.host) else {
            return new_opaque_origin();
        }
        return orig;
    }

    if !bi::is_pure_ascii(host) {
        let trimmed_host, had_dot = bi::strip_suffix(host, ".");
        guard to_ascii_domain(trimmed_host, orig.host) else { return new_opaque_origin(); }
        if had_dot {
            guard bi::try_push(orig.host, '.' as u8) else { return new_opaque_origin(); }
        }
        return orig;
    }
    guard bi::try_set(orig.host, host) else { return new_opaque_origin(); }
    bi::make_ascii_lowercase(orig.host[..]);
    return orig;
}

// ---- Parsing factories and API ---------------------------------------------

const EMPTY_URL_BASE: Url = Url { valid: false, .. };

// Parses an absolute URL into a normalized Url. Schemes and hosts are
// lowercased, default ports are omitted, IPv6 literals use canonical
// compression (RFC 5952), and path dot-segments are normalized in place.
fn parse(raw_input: const u8[:]) -> Url, ParseError {
    var out_url = Url { valid: false, .. };
    let err = parse_internal(raw_input, EMPTY_URL_BASE, false, out_url);
    return out_url, err;
}

// Parses raw_input relative to base_url according to WHATWG URL resolution.
// If raw_input is absolute, base_url is ignored. If raw_input is relative and
// base_url.valid is false, returns ParseError.RelativeWithoutBase.
// Defense(url-resolve-cap): Returns InputTooLong when base+relative exceeds 2048-byte URL buffer
// instead of truncating or aborting (RFC 3986 Section 5.2).
fn parse_with_base(raw_input: const u8[:], base_url: const Url&) -> Url, ParseError {
    var out_url = Url { valid: false, .. };
    let err = parse_internal(raw_input, base_url, base_url.valid, out_url);
    return out_url, err;
}

// Returns the canonical serialized URL string (empty slice if invalid).
fn serialize(url_val: const Url&) -> const u8[:] {
    guard url_val.valid else { return ""; }
    return url_val.href[..];
}

// Writes the canonical serialized URL string into `out`. Fails closed on invalid URL or overflow.
fn serialize<B>(url_val: const Url&, out: B&) -> bool {
    guard url_val.valid else {
        out.clear();
        return false;
    }
    return bi::try_set(out, url_val.href[..]);
}

// ---- URL component accessors (UFCS friendly) -------------------------------

checkfree inline fn slice_href(url_val: const Url&, start_i: i32, end_i: i32) -> const u8[:] {
    let s = start_i as i64;
    let e = end_i as i64;
    guard url_val.valid && s >= 0 && e >= s && e <= url_val.href.len else { return ""; }
    return url_val.href[s..e];
}

fn href(url_val: const Url&) -> const u8[:] {
    guard url_val.valid else { return ""; }
    return url_val.href[..];
}

fn scheme(url_val: const Url&) -> const u8[:] {
    guard url_val.scheme_end > 0 else { return ""; }
    return slice_href(url_val, 0, url_val.scheme_end);
}

fn username(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.username_start, url_val.username_end);
}

fn password(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.password_start, url_val.password_end);
}

fn has_credentials(url_val: const Url&) -> bool {
    return username(url_val).len > 0 || password(url_val).len > 0;
}

fn hostname(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.host_start, url_val.host_end);
}

fn host(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.host_start, max(url_val.port_end, url_val.host_end));
}

fn port_str(url_val: const Url&) -> const u8[:] {
    guard url_val.port_start >= 0 && url_val.port_end > url_val.port_start else { return ""; }
    return slice_href(url_val, url_val.port_start + 1, url_val.port_end);
}

fn effective_port(url_val: const Url&) -> i32 {
    guard url_val.valid else { return -1; }
    if url_val.port >= 0 { return url_val.port; }
    let scheme_str = scheme(url_val);
    if scheme_str == "http" || scheme_str == "ws" { return 80; }
    if scheme_str == "https" || scheme_str == "wss" { return 443; }
    if scheme_str == "ftp" { return 21; }
    return -1;
}

fn pathname(url_val: const Url&) -> const u8[:] {
    guard url_val.valid && url_val.pathname_start >= 0 && url_val.pathname_end >= url_val.pathname_start else {
        return if url_val.is_special { "/" } else { "" };
    }
    return slice_href(url_val, url_val.pathname_start, url_val.pathname_end);
}

fn search(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.search_start, url_val.search_end);
}

fn hash(url_val: const Url&) -> const u8[:] {
    return slice_href(url_val, url_val.hash_start, url_val.hash_end);
}

fn is_special(url_val: const Url&) -> bool {
    return url_val.valid && url_val.is_special;
}

fn is_http_or_https(url_val: const Url&) -> bool {
    guard url_val.valid else { return false; }
    let scheme_str = scheme(url_val);
    return scheme_str == "http" || scheme_str == "https";
}

fn is_secure_scheme(url_val: const Url&) -> bool {
    guard url_val.valid else { return false; }
    let scheme_str = scheme(url_val);
    return scheme_str == "https" || scheme_str == "wss";
}

// Returns true when all bytes are ASCII VCHAR excluding `\` and `"`.
fn is_valid_http_target_uri_chars(s: const u8[:]) -> bool {
    for b in s {
        guard b != '\\' && b != '"' && bi::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

// Normalizes an HTTP target URI host: RFC 5952-compresses IPv6 literals and strips ZoneIDs (RFC 6874 Section 4).
fn normalize_target_uri_host(raw_host: const u8[:], host_out: u8[..256]&) -> bool {
    host_out.clear();
    if raw_host.len >= 2 && raw_host[0] == '[' && raw_host[raw_host.len - 1] == ']' {
        return format_bracketed_ipv6_no_zone(raw_host, host_out);
    }
    if !bi::is_pure_ascii(raw_host) {
        return to_ascii_domain(raw_host, host_out);
    }
    guard raw_host.len <= host_out.cap else { return false; }
    bi::to_lower_ascii(raw_host, host_out);
    return true;
}

inline fn format_target_uri_port(is_https: bool, port_num: i32, port_buf: u8[..8]&) -> bool {
    let default_port: i32 = if is_https { 443 } else { 80 };
    if port_num >= 0 && port_num != default_port {
        guard port_num <= 65535 else { return false; }
        port_buf.push(':');
        bi::format_u32_dec(port_num as u32, port_buf);
    }
    return true;
}

inline fn append_target_uri_parts<B>(
    scheme_str: const u8[:],
    host_lower: const u8[:],
    port_slice: const u8[:],
    path_slice: const u8[:],
    out:        B&,
) -> bool {
    let total_len = bi::add_sat_i64(
        bi::add_sat_i64(scheme_str.len, host_lower.len),
        bi::add_sat_i64(port_slice.len, path_slice.len),
    );
    guard out.len <= out.cap && total_len <= out.cap - out.len else { return false; }
    return bi::try_append(out, scheme_str) &&
        bi::try_append(out, host_lower) &&
        bi::try_append(out, port_slice) &&
        bi::try_append(out, path_slice);
}

// Formats a validated HTTP/HTTPS UrlView into `out` with lowercase scheme/host, normalized dot-segments,
// and default port stripped.
fn format_http_target_uri<B>(is_https: bool, view: const UrlView&, out: B&) -> bool {
    let raw_path: const u8[:] = if view.pathname.len > 0 { view.pathname } else { "/" };
    guard is_valid_http_target_uri_chars(view.host) && is_valid_http_target_uri_chars(raw_path) else {
        return false;
    }

    var norm_path: u8[..2048] = [];
    guard normalize_path(raw_path, norm_path) else { return false; }

    var host_lower: u8[..256] = [];
    guard normalize_target_uri_host(view.host, host_lower) else { return false; }
    var port_buf: u8[..8] = [];
    guard format_target_uri_port(is_https, view.port, port_buf) else { return false; }

    // Defense(target-uri-tx): Check remaining capacity (cap - len) and roll back to saved_len on failure.
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let scheme_str: const u8[:] = if is_https { "https://" } else { "http://" };
    guard append_target_uri_parts(scheme_str, host_lower[..], port_buf[..], norm_path[..], out) else {
        return false;
    }
    committed = true;
    return true;
}

// Normalizes an HTTP/HTTPS target URI by lowercasing scheme and host, removing default ports
// (:80 for http, :443 for https), and stripping query and fragment components (RFC 9449 Section 4.2).
// Rejects userinfo (`@`), malformed authorities/ports, backslashes, double quotes, spaces, and controls.
fn normalize_http_target_uri<B>(raw_uri: const u8[:], out: B&) -> bool {
    out.clear();
    let is_https = bi::starts_with_fold(raw_uri, "https://");
    guard is_https || bi::starts_with_fold(raw_uri, "http://") else { return false; }
    let scheme_len: i64 = if is_https { 8 } else { 7 };
    guard raw_uri.len > scheme_len && raw_uri[scheme_len] != '/' else { return false; }

    let after_scheme = raw_uri[scheme_len..];
    let auth_end = scan_auth_end(after_scheme, true);
    let auth_slice = if auth_end >= 0 && auth_end <= after_scheme.len {
        after_scheme[..auth_end]
    } else {
        after_scheme
    };
    guard !bi::contains_byte(auth_slice, '@') else { return false; }

    let view, err = parse_view(raw_uri);
    guard err == ParseError.None && view.host.len > 0 && view.host.len <= 253 else {
        return false;
    }
    return format_http_target_uri(is_https, view, out);
}
