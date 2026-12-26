// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// 3-tier SSRF (Server-Side Request Forgery) protection policy, host/IP/tunnel classifiers,
// and port guards. Pure Goose, zero C shims, zero socket or DNS I/O.
namespace url;

import std;
import url.bytes_internal;
import url.ssrf_internal;

namespace bi = url_internal;

// ---- SSRF policy and 3-tier checks -----------------------------------------

enum SsrfVerdict {
    Allowed,
    InvalidUrl,
    SchemeNotHttps,
    BlockedPort,
    BlockedHost,
    BlockedIp,
}

struct SsrfPolicy {
    enabled:            bool      = true,
    https_only:         bool      = false,
    deny_local_network: bool      = true,
    allowed_ports:      i32[..16] = [],
    denied_ports:       i32[..16] = [],
}

fn default_ssrf_policy() -> SsrfPolicy {
    return SsrfPolicy {
        enabled:            true,
        https_only:         false,
        deny_local_network: true,
        allowed_ports:      [],
        denied_ports:       [],
    };
}

checkfree inline fn port_list_contains(ports: const i32[:], target: i32) -> bool {
    for p in ports {
        if p == target { return true; }
    }
    return false;
}

// Evaluates a hostname or IP literal against `policy` across cloud metadata domains,
// RFC 6761 localhost, internal host suffixes, private/reserved IPs, and non-canonical IPv4.
fn ssrf_check_host(host_str: const u8[:], policy: const SsrfPolicy&) -> SsrfVerdict {
    guard policy.enabled else { return SsrfVerdict.Allowed; }
    guard host_str.len > 0 else { return SsrfVerdict.Allowed; }
    if is_cloud_metadata_domain(host_str) {
        return SsrfVerdict.BlockedHost;
    }
    // Plain domain starting with ASCII letter and containing no ':' cannot be an IP literal.
    if bi::is_ascii_alpha(host_str[0]) && !bi::contains_byte(host_str, ':') {
        if policy.deny_local_network && bi::is_forbidden_internal_domain(host_str) {
            return SsrfVerdict.BlockedHost;
        }
        return SsrfVerdict.Allowed;
    }
    if policy.deny_local_network {
        if is_localhost_name(host_str) || bi::is_forbidden_internal_domain(host_str) {
            return SsrfVerdict.BlockedHost;
        }
        return ssrf_check_ip(host_str, policy);
    }
    if is_cloud_metadata_or_reserved_ip(host_str) || is_non_canonical_ipv4(host_str) {
        return SsrfVerdict.BlockedIp;
    }
    return SsrfVerdict.Allowed;
}

fn ssrf_check_host(host_str: const u8[:]) -> SsrfVerdict {
    let pol = default_ssrf_policy();
    return ssrf_check_host(host_str, pol);
}

fn try_fast_canonical_ipv4_ssrf(ip_str: const u8[:], deny_local: bool) -> bool, bool {
    guard ip_str.len >= 7 && ip_str.len <= 15 && ip_str[0] >= '1' && ip_str[0] <= '9' else {
        return false, false;
    }
    let octs, ok = parse_ipv4_octets(ip_str);
    guard ok else { return false, false; }
    let blocked = if deny_local {
        bi::is_private_ipv4_4octets(octs[0], octs[1], octs[2], octs[3])
    } else {
        bi::is_cloud_metadata_or_reserved_ipv4_4octets(octs[0], octs[1], octs[2], octs[3])
    };
    return true, blocked;
}

// Evaluates a resolved IP literal string against `policy`.
fn ssrf_check_ip(ip_str: const u8[:], policy: const SsrfPolicy&) -> SsrfVerdict {
    guard policy.enabled else { return SsrfVerdict.Allowed; }
    let fast_hit, fast_blocked = try_fast_canonical_ipv4_ssrf(ip_str, policy.deny_local_network);
    if fast_hit {
        return if fast_blocked { SsrfVerdict.BlockedIp } else { SsrfVerdict.Allowed };
    }
    if policy.deny_local_network {
        if is_private_or_reserved_ip(ip_str) ||
           is_cloud_metadata_domain(ip_str) ||
           is_non_canonical_ipv4(ip_str) {
            return SsrfVerdict.BlockedIp;
        }
    } else if is_cloud_metadata_or_reserved_ip(ip_str) || is_non_canonical_ipv4(ip_str) {
        return SsrfVerdict.BlockedIp;
    }
    return SsrfVerdict.Allowed;
}

fn ssrf_check_ip(ip_str: const u8[:]) -> SsrfVerdict {
    let pol = default_ssrf_policy();
    return ssrf_check_ip(ip_str, pol);
}

// Evaluates a parsed binary IpAddr against reserved, local, tunnel, and mapped-v4 ranges.
fn ssrf_check_ip(ip: const IpAddr&) -> SsrfVerdict {
    if is_reserved_ip_addr(ip) { return SsrfVerdict.BlockedIp; }
    return SsrfVerdict.Allowed;
}

// Evaluates a parsed Url against `policy` across scheme, port, host, and IP tiers.
fn ssrf_check(url_val: const Url&, policy: const SsrfPolicy&) -> SsrfVerdict {
    guard url_val.valid else { return SsrfVerdict.InvalidUrl; }
    guard policy.enabled else { return SsrfVerdict.Allowed; }

    let sch = scheme(url_val);
    if policy.https_only && sch != "https" && sch != "wss" {
        return SsrfVerdict.SchemeNotHttps;
    }

    // Explicit `:0` maps to 0; non-special schemes with omitted port (-1) fail closed
    // under `is_dangerous_service_port` (blocking `file://` and unknown portless schemes).
    let raw_port = url_val.port;
    let port_val = if raw_port == 0 { 0 } else { effective_port(url_val) };
    if port_list_contains(policy.denied_ports[..], port_val) {
        return SsrfVerdict.BlockedPort;
    }
    if policy.allowed_ports.len > 0 {
        if !port_list_contains(policy.allowed_ports[..], port_val) {
            return SsrfVerdict.BlockedPort;
        }
    } else if policy.deny_local_network && is_dangerous_service_port(port_val) {
        return SsrfVerdict.BlockedPort;
    }

    return ssrf_check_host(hostname(url_val), policy);
}

// Whether host is localhost or a subdomain of localhost (RFC 6761 Section 6.3).
fn is_localhost_name(host: const u8[:]) -> bool {
    let h = bi::trim_end_byte(host, '.');
    guard h.len >= 9 && (h[h.len - 1] | 0x20) == 't' else { return false; }
    return bi::eq_ascii_fold(h, "localhost") || bi::ends_with_fold(h, ".localhost");
}

// Whether an IP address is a private, loopback, link-local, or multicast address.
// Strips IPv6 zone identifiers before testing.
// Defense(ssrf-ipv6-len-siit): Fails closed past 256 bytes, lowercases before matching, and
// checks SIIT/NAT64 prefixes in both parsers; removing lets uppercase or compressed IPv6 bypass
// SSRF checks.
fn is_private_or_reserved_ip(ip_str: const u8[:]) -> bool {
    guard ip_str.len > 0 else { return false; }
    let fast_hit, fast_blocked = try_fast_canonical_ipv4_ssrf(ip_str, true);
    if fast_hit { return fast_blocked; }
    if is_localhost_name(ip_str) { return true; }
    if ip_str == "::1" || ip_str == "[::1]" || ip_str == "::" || ip_str == "[::]" {
        return true;
    }

    let clean_ip = bi::trim_end_byte(bi::strip_ssrf_ip_brackets_and_zone(bi::trim_end_byte(ip_str, '.')), '.');
    guard clean_ip.len <= 256 else { return true; }

    if bi::contains_byte(clean_ip, ':') {
        let octs, ipv6_ok = parse_ipv6_octets(clean_ip);
        if ipv6_ok {
            return bi::is_private_or_reserved_ipv6_octets(octs);
        }
        var lower_v6: u8[..256] = [];
        let norm_v6, has_v6 = bi::normalize_ssrf_ip_chars(clean_ip, lower_v6);
        guard has_v6 else { return false; }
        return bi::is_private_or_reserved_ipv6_fallback(norm_v6);
    }

    var lower_buf: u8[..256] = [];
    let norm_ip, has_ip = bi::normalize_ssrf_ip_chars(clean_ip, lower_buf);
    guard has_ip else { return false; }
    if is_localhost_name(norm_ip) { return true; }
    return bi::is_private_ipv4(norm_ip);
}

inline fn step_non_canonical_digit(
    b:          u8,
    octet_len:  i64&,
    octet_val:  i64&,
    first_zero: bool&,
) -> bool {
    guard octet_len < 3 else { return false; }
    if octet_len == 0 && b == '0' {
        first_zero = true;
    }
    octet_val = octet_val * 10 + (b - '0');
    octet_len++;
    return true;
}

inline fn is_non_canonical_ipv4(host: const u8[:]) -> bool {
    if bi::has_hex_prefix(host) { return true; }
    guard bi::is_all_digits_or_dots(host) else { return false; }

    var dot_cnt:    i64  = 0;
    var octet_len:  i64  = 0;
    var octet_val:  i64  = 0;
    var first_zero: bool = false;

    for b in host {
        if b == '.' {
            if bi::is_invalid_ipv4_octet_state(octet_len, first_zero, octet_val) || dot_cnt >= 3 {
                return true;
            }
            dot_cnt++;
            octet_len = 0;
            octet_val = 0;
            first_zero = false;
        } else if !step_non_canonical_digit(b, octet_len, octet_val, first_zero) {
            return true;
        }
    }
    if bi::is_invalid_ipv4_octet_state(octet_len, first_zero, octet_val) {
        return true;
    }
    return dot_cnt != 3;
}

inline fn is_cloud_metadata_domain(host: const u8[:]) -> bool {
    let h = bi::trim_end_byte(host, '.');
    guard h.len >= 13 else { return false; }
    let last = h[h.len - 1] | 0x20;
    if last == 'l' {
        return bi::eq_ascii_fold(h, "metadata.google.internal") ||
            bi::ends_with_fold(h, ".metadata.google.internal") ||
            bi::eq_ascii_fold(h, "metadata.azure.internal") ||
            bi::ends_with_fold(h, ".metadata.azure.internal");
    }
    if last == 'g' {
        return bi::eq_ascii_fold(h, "metadata.goog") || bi::ends_with_fold(h, ".metadata.goog");
    }
    if last == 'a' {
        return bi::eq_ascii_fold(h, "instance-data");
    }
    return false;
}

inline fn is_forbidden_internal_host(host: const u8[:]) -> bool {
    if bi::is_forbidden_internal_domain(host) { return true; }
    if is_private_or_reserved_ip(host) { return true; }
    if bi::is_forbidden_ipv6(host) { return true; }
    return is_non_canonical_ipv4(host);
}

const DANGEROUS_SERVICE_PORTS: i32[25] = [
    21,    // FTP
    22,    // SSH
    23,    // Telnet
    25,    // SMTP
    53,    // DNS
    69,    // TFTP
    110,   // POP3
    111,   // RPCbind / portmapper
    143,   // IMAP
    445,   // SMB
    1433,  // MSSQL
    1521,  // Oracle DB
    2375,  // Docker
    2376,  // Docker TLS
    2379,  // etcd client
    2380,  // etcd peer
    3306,  // MySQL
    5432,  // PostgreSQL
    6379,  // Redis
    6443,  // Kubernetes API
    9200,  // Elasticsearch
    10250, // Kubelet API
    11211, // Memcached
    27017, // MongoDB
    28017, // MongoDB Web Status
];

fn is_dangerous_service_port(port_num: i32) -> bool {
    if port_num == 443 || port_num == 80 { return false; }
    if port_num <= 0 { return true; } // Port 0 (reserved / loopback alias)
    if port_num > 28017 { return false; }
    return match port_num {
        21, 22, 23, 25, 53, 69, 110, 111, 143, 445, 1433, 1521,
        2375, 2376, 2379, 2380, 3306, 5432, 6379, 6443, 9200, 10250,
        11211, 27017, 28017 => true,
        _ => false,
    };
}

fn is_cloud_metadata_or_reserved_ip(ip_str: const u8[:]) -> bool {
    guard ip_str.len > 0 else { return false; }
    if is_cloud_metadata_domain(ip_str) {
        return true;
    }
    let clean_ip = bi::trim_end_byte(bi::strip_ssrf_ip_brackets_and_zone(bi::trim_end_byte(ip_str, '.')), '.');
    guard clean_ip.len <= 256 else { return true; }
    var lower_buf: u8[..256] = [];
    let norm_ip, ok = bi::normalize_ssrf_ip_chars(clean_ip, lower_buf);
    guard ok else { return true; }

    var octets: u8[4] = [0, 0, 0, 0];
    if bi::parse_flexible_ipv4(norm_ip, octets) {
        return bi::is_cloud_metadata_or_reserved_ipv4_4octets(
            octets[0], octets[1], octets[2], octets[3],
        );
    }
    if bi::contains_byte(norm_ip, ':') {
        let octs, ipv6_ok = parse_ipv6_octets(norm_ip);
        if ipv6_ok {
            return bi::is_cloud_metadata_or_reserved_ipv6_octets(octs);
        }
        return bi::is_cloud_metadata_or_reserved_ipv6_fallback(norm_ip);
    }
    return false;
}

inline fn is_valid_resolved_ip_literal(ip_str: const u8[:]) -> bool {
    guard ip_str.len > 0 && ip_str.len <= 256 else { return false; }
    let clean_ip = bi::strip_ssrf_ip_brackets_and_zone(ip_str);
    guard clean_ip.len > 0 else { return false; }
    if bi::contains_byte(clean_ip, ':') {
        var comp_buf: u8[..64] = [];
        return parse_and_compress_ipv6(clean_ip, comp_buf);
    }
    var octets: u8[4] = [0, 0, 0, 0];
    return bi::parse_flexible_ipv4(clean_ip, octets);
}

// ---- Binary octet SSRF checks and proxy port policies ----------------------

inline fn is_reserved_ipv4_special(b0: u8, b1: u8, b2: u8) -> bool {
    if b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2) { return true; }
    if b0 == 192 && b1 == 88 && b2 == 99 { return true; }
    if b0 == 198 && (b1 == 18 || b1 == 19) { return true; }
    if b0 == 198 && b1 == 51 && b2 == 100 { return true; }
    return b0 == 203 && b1 == 0 && b2 == 113;
}

// Returns true if 4 network-order IPv4 octets fall in private, loopback, CGNAT, link-local, or reserved ranges.
fn is_reserved_ipv4_octets(octs: const u8[4]&) -> bool {
    let b0 = octs[0];
    let b1 = octs[1];
    if b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224 { return true; }
    if b0 == 100 && (b1 & 0xC0) == 64 { return true; }
    if b0 == 169 && b1 == 254 { return true; }
    if b0 == 172 && b1 >= 16 && b1 <= 31 { return true; }
    if b0 == 192 && b1 == 168 { return true; }
    return is_reserved_ipv4_special(b0, b1, octs[2]);
}

// Returns true if 16 IPv6 octets use the IPv4-mapped prefix ::ffff:0:0/96.
fn is_ipv4_mapped_v6_octets(octs: const u8[16]&) -> bool {
    for i in 10 {
        if octs[i] != 0 { return false; }
    }
    return octs[10] == 0xFF && octs[11] == 0xFF;
}

inline fn octets_all_zero(slice: const u8[:]) -> bool {
    for b in slice {
        if b != 0 { return false; }
    }
    return true;
}

inline fn is_reserved_ipv6_nat64_or_tunnel(octs: const u8[16]&) -> bool {
    let b0 = octs[0];
    let b1 = octs[1];
    // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64 RFC 6052 / RFC 8215)
    if b0 == 0x00 && b1 == 0x64 && octs[2] == 0xFF && octs[3] == 0x9B {
        if octs[4] == 0x00 && octs[5] == 0x01 { return true; }
        if octets_all_zero(octs[4..12]) {
            let nat_v4: u8[4] = [octs[12], octs[13], octs[14], octs[15]];
            return is_reserved_ipv4_octets(nat_v4);
        }
    }
    // 2001::/23 (IETF Protocol Assignments / Teredo RFC 6890), 2001:db8::/32 (Docs), 2002::/16 (6to4)
    if b0 == 0x20 && b1 == 0x01 && ((octs[2] & 0xFE) == 0x00 || (octs[2] == 0x0D && octs[3] == 0xB8)) {
        return true;
    }
    return b0 == 0x20 && b1 == 0x02;
}

// Returns true if 16 network-order IPv6 octets fall in reserved, local, tunnel, or mapped private v4 ranges.
fn is_reserved_ipv6_octets(octs: const u8[16]&) -> bool {
    if is_ipv4_mapped_v6_octets(octs) {
        let mapped: u8[4] = [octs[12], octs[13], octs[14], octs[15]];
        return is_reserved_ipv4_octets(mapped);
    }
    // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated, non-globally-reachable per RFC 6890)
    if octets_all_zero(octs[..8]) && octs[8] == 0xFF && octs[9] == 0xFF && octs[10] == 0 && octs[11] == 0 {
        return true;
    }
    // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible ::/96)
    if octets_all_zero(octs[..12]) { return true; }
    let b0 = octs[0];
    let b1 = octs[1];
    // fc00::/7 (ULA), fe80::/10 (Link-Local), fec0::/10 (Deprecated Site-Local), ff00::/8 (Multicast)
    if (b0 & 0xFE) == 0xFC || (b0 == 0xFE && b1 >= 0x80) || b0 == 0xFF { return true; }
    // 100::/64 (Discard-Only RFC 6666)
    if b0 == 0x01 && b1 == 0x00 && octets_all_zero(octs[2..8]) { return true; }
    return is_reserved_ipv6_nat64_or_tunnel(octs);
}

// Returns true if a parsed binary IpAddr is reserved, private, loopback, link-local, or unknown.
fn is_reserved_ip_addr(ip: const IpAddr&) -> bool {
    if ip.family == IpFamily.V4 {
        let octs: u8[4] = [ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3]];
        return is_reserved_ipv4_octets(octs);
    }
    if ip.family == IpFamily.V6 {
        return is_reserved_ipv6_octets(ip.bytes);
    }
    return true;
}

// Returns true for egress TCP/UDP destination ports banned on open proxies (0, SMTP 25/465/587, SMB 445).
fn is_forbidden_proxy_port(port: u16) -> bool {
    return port == 0 || port == 25 || port == 445 || port == 465 || port == 587;
}

// Returns true for UDP amplification/reflection risk ports (QOTD 17, Chargen 19, RPC 111,
// NTP 123, NetBIOS 137, SNMP 161, CLDAP 389, SSDP 1900, mDNS 5353, Memcached 11211).
fn is_udp_amplification_port(port: u16) -> bool {
    return port == 17 ||
        port == 19 ||
        port == 111 ||
        port == 123 ||
        port == 137 ||
        port == 161 ||
        port == 389 ||
        port == 1900 ||
        port == 5353 ||
        port == 11211;
}
