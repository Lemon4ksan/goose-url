// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Origin model, Public Suffix List (PSL) matching, and eTLD+1 extraction.
namespace url;

import std;
import url.bytes_internal;

namespace bi = url_internal;

// ---- Origin and site derivations -------------------------------------------

inline fn is_tuple_origin_scheme(s: const u8[:]) -> bool {
    return s == "http" || s == "https" || s == "ws" || s == "wss" || s == "ftp";
}

// Formats an outgoing Host header wire string from a URL, stripping any IPv6 ZoneID (RFC 6874 Section 4).
fn format_outgoing_host<B>(url_val: const Url&, out: B&) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    guard url_val.valid else { return; }
    let raw_h = hostname(url_val);
    strip_ipv6_zone_id(raw_h, out);
    guard raw_h.len == 0 || out.len > 0 else { return; }
    let p_str = port_str(url_val);
    if p_str.len > 0 {
        guard bi::try_push(out, ':' as u8) && bi::try_append(out, p_str) else { return; }
    }
    committed = true;
}

// Defense(origin-zone-strip): Strips IPv6 ZoneIDs on tuple and blob: origins so link-local zone
// labels cannot split same-origin checks.
fn origin(url_val: const Url&) -> Origin {
    guard url_val.valid else { return new_opaque_origin(); }
    let scheme_str = scheme(url_val);

    if is_tuple_origin_scheme(scheme_str) {
        let eff_port = effective_port(url_val);
        var clean_h: u8[..256] = [];
        strip_ipv6_zone_id(hostname(url_val), clean_h);
        return new_origin_tuple(scheme_str, clean_h[..], eff_port);
    }

    if scheme_str == "blob" {
        // WHATWG URL Section 7.1: blob: URLs inherit the origin of the embedded URL in their path
        let inner_path = pathname(url_val);
        let inner_url, _ = parse(inner_path);
        guard inner_url.valid else { return new_opaque_origin(); }
        let inner_scheme = scheme(inner_url);
        if is_tuple_origin_scheme(inner_scheme) {
            let eff_port = effective_port(inner_url);
            var clean_inner_h: u8[..256] = [];
            strip_ipv6_zone_id(hostname(inner_url), clean_inner_h);
            return new_origin_tuple(inner_scheme, clean_inner_h[..], eff_port);
        }
        return new_opaque_origin();
    }

    if scheme_str == "file" {
        return new_opaque_origin();
    }

    // data:, about:, and unknown schemes produce opaque origins
    return new_opaque_origin();
}

// ---- Public suffix and eTLD+1 extraction -----------------------------------

// Extracts the eTLD+1 label slice for `domain` given a matched suffix of length `base_len`.
fn extract_plus_one_label(domain: const u8[:], base_len: i64) -> const u8[:], bool {
    let sep = domain.len - base_len - 1;
    guard base_len >= 0 && sep >= 0 && sep < domain.len && domain[sep] == '.' else {
        return domain, false;
    }
    let dot_before = bi::last_index_of_byte(domain[..sep], '.');
    let start = if dot_before >= 0 && dot_before < sep { dot_before + 1 } else { 0 };
    return domain[start..], true;
}

fn is_known_two_level_suffix(domain_suffix: const u8[:]) -> bool {
    guard domain_suffix.len >= 3 && domain_suffix.len <= 253 else { return false; }
    guard bi::count_byte(domain_suffix, '.') == 1 else { return false; }
    var lower_buf: u8[..256] = [];
    guard bi::try_set(lower_buf, domain_suffix) else { return false; }
    bi::make_ascii_lowercase(lower_buf[..]);
    if lower_buf[..] == "state.us" { return true; }
    // Defense(psl-flag-resolution): Evaluate wildcard (*.) and exception (!) rules via
    // dafsa_find_public_suffix so '!www.ck' returns false and 'foo.ck' under '*.ck' returns true.
    let suf, matched, _, _ = dafsa_find_public_suffix(lower_buf[..]);
    return matched && suf.len == lower_buf.len;
}

fn is_known_one_level_suffix(domain_suffix: const u8[:]) -> bool {
    guard domain_suffix.len >= 2 && domain_suffix.len <= 63 else { return false; }
    guard !bi::contains_byte(domain_suffix, '.') else { return false; }
    var lower_buf: u8[..64] = [];
    guard bi::try_set(lower_buf, domain_suffix) else { return false; }
    bi::make_ascii_lowercase(lower_buf[..]);
    if lower_buf[..] == "local" { return true; }
    let flags, matched = dafsa_lookup_string(lower_buf[..]);
    return matched && (flags & PSL_DAFSA_FLAG_EXCEPTION) == 0;
}

// Returns true if `host` is a public suffix under the full Mozilla PSL DAFSA (ICANN + Private,
// honoring wildcard `*.` and exception `!` rules) or a bare single-label TLD other than "localhost".
fn is_public_suffix(host: const u8[:]) -> bool {
    let trimmed = bi::trim_byte(host, '.');
    guard trimmed.len > 0 && trimmed.len <= 253 && !bi::contains(trimmed, "..") else {
        return false;
    }
    var lower: u8[..256] = [];
    if !bi::is_pure_ascii(trimmed) {
        guard to_ascii_domain(trimmed, lower) else { return false; }
    } else {
        guard bi::try_append(lower, trimmed) else { return false; }
        bi::make_ascii_lowercase(lower[..]);
    }
    let norm = lower[..];
    if bi::index_of_byte(norm, '.') < 0 {
        return norm != "localhost";
    }
    let suf, matched, _, _ = dafsa_find_public_suffix(norm);
    return matched && suf.len == norm.len;
}

// Computes the public suffix of `clean_domain` using the full Mozilla PSL DAFSA.
// Returns `true` when an explicit PSL rule matched, or `false` on unlisted fallback or overflow.
fn compute_public_suffix<B>(clean_domain: const u8[:], out: B&) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    guard clean_domain.len > 0 && clean_domain.len <= 256 else { return false; }

    var lower_buf: u8[..256] = [];
    if !bi::is_pure_ascii(clean_domain) {
        guard to_ascii_domain(clean_domain, lower_buf) else { return false; }
    } else {
        guard bi::try_append(lower_buf, clean_domain) else { return false; }
        bi::make_ascii_lowercase(lower_buf[..]);
    }
    let norm_domain = lower_buf[..];

    let dafsa_suf, matched, _, _ = dafsa_find_public_suffix(norm_domain);
    if matched {
        guard bi::try_append(out, dafsa_suf) else { return false; }
        committed = true;
        return true;
    }

    let last_dot_idx = bi::last_index_of_byte(norm_domain, '.');
    let fallback = if last_dot_idx >= 0 && last_dot_idx < norm_domain.len {
        norm_domain[last_dot_idx + 1..]
    } else {
        norm_domain
    };
    guard bi::try_append(out, fallback) else { return false; }
    committed = true;
    return false;
}

inline fn public_suffix_slice_for_norm(norm: const u8[:]) -> const u8[:] {
    let dafsa_suf, matched, _, _ = dafsa_find_public_suffix(norm);
    if matched { return dafsa_suf; }
    let last_dot_idx = bi::last_index_of_byte(norm, '.');
    if last_dot_idx >= 0 && last_dot_idx < norm.len {
        return norm[last_dot_idx + 1..];
    }
    return norm;
}

inline fn normalize_domain_for_psl(clean_host: const u8[:], norm_buf: u8[..256]&) -> bool {
    if !bi::is_pure_ascii(clean_host) {
        return to_ascii_domain(clean_host, norm_buf);
    }
    guard bi::try_append(norm_buf, clean_host) else { return false; }
    bi::make_ascii_lowercase(norm_buf[..]);
    return true;
}

// RFC 6265 Section 5.3: Storage Model - Reject bare public suffixes as registrable domains.
fn extract_etld_plus_one<B>(host: const u8[:], out: B&) {
    out.clear();
    let trimmed = bi::trim_byte(host, '.');
    guard trimmed.len > 0 && trimmed.len <= 256 && !bi::contains(trimmed, "..") else { return; }

    var no_zone: u8[..256] = [];
    let has_colon = bi::contains_byte(trimmed, ':');
    let clean_host = if has_colon {
        strip_ipv6_zone_id(trimmed, no_zone);
        no_zone[..]
    } else {
        trimmed
    };

    if (has_colon || maybe_ip_address_literal(clean_host)) && is_ip_address_literal(clean_host) {
        let _ = bi::try_append(out, clean_host);
        bi::make_ascii_lowercase(out[..]);
        return;
    }

    var norm_buf: u8[..256] = [];
    guard normalize_domain_for_psl(clean_host, norm_buf) else { return; }
    let norm = norm_buf[..];

    if bi::index_of_byte(norm, '.') < 0 {
        if !is_known_one_level_suffix(norm) {
            let _ = bi::try_append(out, norm);
        }
        return;
    }

    let suffix = public_suffix_slice_for_norm(norm);
    guard suffix.len > 0 && suffix.len < norm.len else { return; }

    let label, ok_lbl = extract_plus_one_label(norm, suffix.len);
    if ok_lbl {
        let _ = bi::try_append(out, label);
    }
}

fn effective_origin_port(scheme_str: const u8[:], port: i32) -> i32 {
    if port >= 0 { return port; }
    return default_port_for_scheme(scheme_str);
}

fn is_same_origin(origin_a: Origin, origin_b: Origin) -> bool {
    if origin_a.kind == OriginKind.Opaque || origin_b.kind == OriginKind.Opaque {
        return origin_a.nonce != 0 && origin_a.nonce == origin_b.nonce;
    }
    let port_a = effective_origin_port(origin_a.scheme[..], origin_a.port);
    let port_b = effective_origin_port(origin_b.scheme[..], origin_b.port);
    return bi::eq_ascii_fold(origin_a.scheme[..], origin_b.scheme[..]) &&
           bi::eq_ascii_fold(origin_a.host[..], origin_b.host[..]) &&
           port_a == port_b;
}

fn is_same_origin(url_a: const Url&, url_b: const Url&) -> bool {
    let orig_a = origin(url_a);
    let orig_b = origin(url_b);
    return is_same_origin(orig_a, orig_b);
}

inline fn append_origin_host_bracketed<B>(raw_host: const u8[:], out: B&) -> bool {
    var clean_host: u8[..256] = [];
    strip_ipv6_zone_id(raw_host, clean_host);
    let host_str = clean_host[..];
    let needs_brackets = bi::contains_byte(host_str, ':')
        && (host_str.len < 2 || host_str[0] != '[' || host_str[host_str.len - 1] != ']');
    if needs_brackets {
        return bi::try_push(out, '[' as u8) &&
               bi::try_append(out, host_str) &&
               bi::try_push(out, ']' as u8);
    }
    return bi::try_append(out, host_str);
}

fn serialize_origin<B>(origin_val: Origin, out: B&) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    if origin_val.kind == OriginKind.Opaque {
        guard bi::try_append(out, "null") else { return; }
        committed = true;
        return;
    }
    guard bi::try_append(out, origin_val.scheme[..]) &&
          bi::try_append(out, "://") &&
          append_origin_host_bracketed(origin_val.host[..], out) else {
        return;
    }

    let def_port = default_port_for_scheme(origin_val.scheme[..]);
    let has_non_default_port = origin_val.port >= 0 && (def_port < 0 || origin_val.port != def_port);
    if has_non_default_port {
        var port_buf: u8[..16] = [];
        bi::format_i64_dec(origin_val.port as i64, port_buf);
        guard bi::try_push(out, ':' as u8) && bi::try_append(out, port_buf[..]) else { return; }
    }
    committed = true;
}
