// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for 3-tier SSRF IP, tunnel, and domain validation.
namespace url_internal;

import std;
import url.bytes_internal;
import url.ip;

// ---- SSRF IP and domain validation internal helpers ------------------------

enum MetadataIpMatch {
    NotMatched,
    Allowed,
    Blocked,
}

// Defense(cgnat-bounds): Matches 100.64.0.0/10 with 64 <= octet1 <= 127; wider masks block public
// 100.60/14 or miss 100.108/15 and 100.118/15.
fn is_private_ipv4_octets(octet0: i32, octet1: i32) -> bool {
    if octet0 == 0 { return true; }                                      // 0.0.0.0/8
    if octet0 == 10 { return true; }                                     // 10.0.0.0/8
    if octet0 == 127 { return true; }                                    // 127.0.0.0/8 Loopback
    if octet0 == 169 && octet1 == 254 { return true; }                   // 169.254.0.0/16 Link-Local / Cloud Metadata
    if octet0 == 172 && (octet1 >= 16 && octet1 <= 31) { return true; }  // 172.16.0.0/12
    if octet0 == 192 && octet1 == 168 { return true; }                   // 192.168.0.0/16
    if octet0 == 198 && (octet1 == 18 || octet1 == 19) { return true; }  // 198.18.0.0/15 Benchmarking
    if octet0 == 100 && (octet1 >= 64 && octet1 <= 127) { return true; } // 100.64.0.0/10 CGNAT
    if octet0 >= 224 { return true; }                                    // 224.0.0.0/4 Multicast and Reserved
    return false;
}

fn is_private_ipv4_4octets(octet0: i32, octet1: i32, octet2: i32, octet3: i32) -> bool {
    if is_private_ipv4_octets(octet0, octet1) { return true; }
    if octet0 == 192 && octet1 == 0 && octet2 == 0 { return true; }    // 192.0.0.0/24 (RFC 6890 Section 2.1)
    if octet0 == 192 && octet1 == 0 && octet2 == 2 { return true; }    // 192.0.2.0/24 TEST-NET-1 (RFC 5737)
    if octet0 == 192 && octet1 == 88 && octet2 == 99 { return true; }  // 192.88.99.0/24 6to4 Relay Anycast (RFC 7526)
    if octet0 == 198 && octet1 == 51 && octet2 == 100 { return true; } // 198.51.100.0/24 TEST-NET-2 (RFC 5737)
    if octet0 == 203 && octet1 == 0 && octet2 == 113 { return true; }  // 203.0.113.0/24 TEST-NET-3 (RFC 5737)
    return false;
}

fn split_ipv4_part_radix(part: const u8[:]) -> const u8[:], u64, bool {
    guard part.len > 0 else { return "", 0, false; }
    if starts_with_fold(part, "0x") {
        guard part.len > 2 else { return "", 0, false; }
        return part[2..], 16, true;
    }
    if part.len >= 2 && part[0] == '0' {
        return part[1..], 8, true;
    }
    return part, 10, true;
}

// Parses an IPv4 octet/part in decimal, octal (leading 0), or hex (0x prefix).
fn parse_ipv4_part(part: const u8[:]) -> u64, bool {
    let digits, base, ok = split_ipv4_part_radix(part);
    guard ok else { return 0, false; }

    var val = 0 as u64;
    for b in digits {
        let hex = hex_digit_to_val(b);
        guard hex >= 0 else { return 0, false; }
        let digit = hex as u64;
        guard digit < base else { return 0, false; }
        val = val * base + digit;
        guard val <= 0xFFFFFFFF else { return 0, false; }
    }
    return val, true;
}

inline fn pack_flexible_ipv4_octets(nums: const u64[4]&, n: i64, octets: u8[4]&) -> bool {
    var ip_u32 = 0 as u64;
    if n == 1 {
        guard nums[0] <= 0xFFFFFFFF else { return false; }
        ip_u32 = nums[0];
    } else if n == 2 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFFFFFF else { return false; }
        ip_u32 = (nums[0] << 24) | nums[1];
    } else if n == 3 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFF && nums[2] <= 0xFFFF else { return false; }
        ip_u32 = (nums[0] << 24) | (nums[1] << 16) | nums[2];
    } else if n == 4 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFF && nums[2] <= 0xFF && nums[3] <= 0xFF else { return false; }
        ip_u32 = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
    } else {
        return false;
    }
    octets[0] = ((ip_u32 >> 24) & 0xFF) as u8;
    octets[1] = ((ip_u32 >> 16) & 0xFF) as u8;
    octets[2] = ((ip_u32 >> 8) & 0xFF) as u8;
    octets[3] = (ip_u32 & 0xFF) as u8;
    return true;
}

// Parses IPv4 addresses in standard dotted-decimal, octal, hex, dword, or shorthand notation.
fn parse_flexible_ipv4(clean_ip: const u8[:], octets: u8[4]&) -> bool {
    guard clean_ip.len > 0 && clean_ip[0] != '.' && clean_ip[clean_ip.len - 1] != '.' else {
        return false;
    }
    var nums:  u64[4] = [0, 0, 0, 0];
    var count: i64    = 0;
    var tok = make_byte_tokenizer(clean_ip, '.');
    loop {
        let part, has_tok = token_next(tok);
        guard has_tok else { break; }
        guard part.len > 0 && count >= 0 && count < 4 else { return false; }
        let val, ok = parse_ipv4_part(part);
        guard ok else { return false; }
        nums[count] = val;
        count++;
    }
    return pack_flexible_ipv4_octets(nums, count, octets);
}

fn is_private_ipv4(clean_ip: const u8[:]) -> bool {
    var octets: u8[4] = [0, 0, 0, 0];
    guard parse_flexible_ipv4(clean_ip, octets) else { return false; }
    return is_private_ipv4_4octets(octets[0], octets[1], octets[2], octets[3]);
}

// Parses a 1..4 digit hexadecimal IPv6 segment into a 16-bit integer.
fn parse_ssrf_hex_u16(s: const u8[:]) -> u16, bool {
    guard s.len > 0 && s.len <= 4 else { return 0, false; }
    var val: u32 = 0;
    for b in s {
        let h = hex_digit_to_val(b);
        guard h >= 0 else { return 0, false; }
        val = (val << 4) | (h as u32);
    }
    return val as u16, true;
}

fn is_private_ipv4_mapped_hex(suffix: const u8[:]) -> bool {
    let part1, part2, has_colon = split_once_byte(suffix, ':');
    if !has_colon {
        let val_low, ok_low = parse_ssrf_hex_u16(suffix);
        guard ok_low else { return false; }
        let o2 = ((val_low >> 8) & 0xFF) as i32;
        let o3 = (val_low & 0xFF) as i32;
        return is_private_ipv4_4octets(0, 0, o2, o3);
    }
    guard part1.len > 0 && part2.len > 0 && !contains_byte(part2, ':') else { return false; }

    let val1, ok1 = parse_ssrf_hex_u16(part1);
    let val2, ok2 = parse_ssrf_hex_u16(part2);
    guard ok1 && ok2 else { return false; }

    return is_private_ipv4_4octets(
        (val1 >> 8) & 0xFF,
        val1 & 0xFF,
        (val2 >> 8) & 0xFF,
        val2 & 0xFF,
    );
}

inline fn is_private_6to4_special_net(o0: i32, o1: i32, o2: i32) -> bool {
    return (o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2)) ||
        (o0 == 198 && o1 == 51 && o2 == 100) ||
        (o0 == 203 && o1 == 0 && o2 == 113) ||
        (o0 == 192 && o1 == 88 && o2 == 99);
}

fn parse_6to4_second_hextet_o2(rem2: const u8[:]) -> i32, bool {
    if rem2[0] == ':' { return 0, true; }
    let seg2, _, has_col2 = split_once_byte(rem2, ':');
    let p2 = if has_col2 { seg2 } else { rem2 };
    guard p2.len > 0 else { return 0, false; }
    let hex_val2, ok2 = parse_ssrf_hex_u16(p2);
    guard ok2 else { return 0, false; }
    return (hex_val2 >> 8) & 0xFF, true;
}

fn is_private_6to4_prefix(eff_ip: const u8[:]) -> bool {
    guard eff_ip.len >= 5 && starts_with(eff_ip, "2002:") else { return false; }
    let rem = eff_ip[5..];
    let seg1, rem2, has_col = split_once_byte(rem, ':');
    let p1 = if has_col { seg1 } else { rem };
    guard p1.len > 0 else { return true; }
    let hex_val1, ok1 = parse_ssrf_hex_u16(p1);
    guard ok1 else { return true; }
    let o0 = ((hex_val1 >> 8) & 0xFF) as i32;
    let o1 = (hex_val1 & 0xFF) as i32;
    if is_private_ipv4_octets(o0, o1) { return true; }
    guard has_col && rem2.len > 0 else { return false; }
    let o2, ok2 = parse_6to4_second_hextet_o2(rem2);
    guard ok2 else { return true; }
    return is_private_6to4_special_net(o0, o1, o2);
}

inline fn ipv6_octs_all_zero(slice: const u8[:]) -> bool {
    for b in slice {
        if b != 0 { return false; }
    }
    return true;
}

inline fn is_ipv4_mapped_octs(octs: const u8[16]&) -> bool {
    return ipv6_octs_all_zero(octs[..10]) && octs[10] == 0xFF && octs[11] == 0xFF;
}

inline fn is_siit_translated_octs(octs: const u8[16]&) -> bool {
    return ipv6_octs_all_zero(octs[..8]) && octs[8] == 0xFF && octs[9] == 0xFF &&
        octs[10] == 0 && octs[11] == 0;
}

inline fn is_private_ipv6_nat64_or_tunnel(octs: const u8[16]&) -> bool {
    let b0 = octs[0];
    let b1 = octs[1];
    // 64:ff9b:1::/48 and 64:ff9b::/96 (NAT64 RFC 6052 / RFC 8215)
    if b0 == 0x00 && b1 == 0x64 && octs[2] == 0xFF && octs[3] == 0x9B {
        if octs[4] == 0x00 && octs[5] == 0x01 { return true; }
        if ipv6_octs_all_zero(octs[4..12]) {
            return is_private_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
        }
    }
    // 2001::/23 (RFC 6890 / Teredo / Benchmarking / ORCHIDv2) and 2001:db8::/32 (Docs)
    if b0 == 0x20 && b1 == 0x01 && ((octs[2] & 0xFE) == 0x00 || (octs[2] == 0x0D && octs[3] == 0xB8)) {
        return true;
    }
    // 2002::/16 (6to4): inspect embedded IPv4 address in octets 2..5
    if b0 == 0x20 && b1 == 0x02 {
        return is_private_ipv4_4octets(octs[2], octs[3], octs[4], octs[5]);
    }
    return false;
}

// Checks parsed 16-octet IPv6 address against reserved, private, loopback, ULA, link-local,
// multicast, NAT64, SIIT, 2001::/23, 2001:db8::/32, and 6to4 private-v4 ranges.
fn is_private_or_reserved_ipv6_octets(octs: const u8[16]&) -> bool {
    if is_ipv4_mapped_octs(octs) {
        return is_private_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
    }
    if is_siit_translated_octs(octs) || ipv6_octs_all_zero(octs[..12]) {
        return true;
    }
    let b0 = octs[0];
    let b1 = octs[1];
    // fc00::/7 (ULA), fe80::/10 (Link-Local), fec0::/10 (Site-Local), ff00::/8 (Multicast)
    if (b0 & 0xFE) == 0xFC || (b0 == 0xFE && b1 >= 0x80) || b0 == 0xFF {
        return true;
    }
    // 100::/64 (Discard-Only RFC 6666)
    if b0 == 0x01 && b1 == 0x00 && ipv6_octs_all_zero(octs[2..8]) {
        return true;
    }
    return is_private_ipv6_nat64_or_tunnel(octs);
}

// Strips `::ffff:` or `0:0:0:0:0:ffff:` IPv4-mapped IPv6 prefix.
fn strip_ipv4_mapped_prefix(eff_ip: const u8[:]) -> const u8[:], bool {
    if eff_ip.len >= 7 && starts_with(eff_ip, "::ffff:") {
        return eff_ip[7..], true;
    }
    if eff_ip.len >= 15 && starts_with(eff_ip, "0:0:0:0:0:ffff:") {
        return eff_ip[15..], true;
    }
    return eff_ip[..0], false;
}

inline fn is_private_ipv6_nat64_fallback(eff_ip: const u8[:]) -> bool {
    if starts_with(eff_ip, "64:ff9b:1:") || eff_ip == "64:ff9b:1::" {
        return true;
    }
    if eff_ip.len >= 9 && starts_with(eff_ip, "64:ff9b::") {
        let suffix = eff_ip[9..];
        if suffix.len == 0 { return true; }
        return is_private_ipv4(suffix) || is_private_ipv4_mapped_hex(suffix);
    }
    return is_private_6to4_prefix(eff_ip);
}

fn is_private_or_reserved_ipv6_fallback(eff_ip: const u8[:]) -> bool {
    let raw_suffix, is_mapped = strip_ipv4_mapped_prefix(eff_ip);
    if is_mapped {
        if starts_with(raw_suffix, "0:") { return true; }
        return is_private_ipv4(raw_suffix) || is_private_ipv4_mapped_hex(raw_suffix);
    }
    if contains_byte(eff_ip, '.') {
        let last_colon = last_index_of_byte(eff_ip, ':');
        let next_col = add_sat_i64(last_colon, 1);
        if last_colon >= 0 && next_col >= 0 && next_col < eff_ip.len && is_private_ipv4(eff_ip[next_col..]) {
            return true;
        }
    }
    if eff_ip.len >= 2 && starts_with(eff_ip, "::") && !starts_with(eff_ip, "::ffff:") {
        let suffix = eff_ip[2..];
        return is_private_ipv4(suffix) || is_private_ipv4_mapped_hex(suffix);
    }
    return is_private_ipv6_nat64_fallback(eff_ip);
}

inline fn is_forbidden_ipv6(host: const u8[:]) -> bool {
    let clean = trim_end_byte(strip_ssrf_ip_brackets_and_zone(trim_end_byte(host, '.')), '.');
    guard clean.len > 0 && contains_byte(clean, ':') else { return false; }
    var lower_buf: u8[..256] = [];
    let norm, ok_norm = normalize_ssrf_ip_chars(clean, lower_buf);
    guard ok_norm else { return true; }
    let octs, ok_v6 = url::parse_ipv6_octets(norm);
    if ok_v6 {
        return is_private_or_reserved_ipv6_octets(octs);
    }
    return is_private_or_reserved_ipv6_fallback(norm);
}

inline fn is_all_digits_or_dots(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        if b != '.' && !is_ascii_digit(b) {
            return false;
        }
    }
    return true;
}

inline fn is_ipv4_numeric_or_hex_segment(seg: const u8[:]) -> bool {
    if seg.len >= 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
        guard seg.len > 2 else { return false; }
        for b in seg[2..] {
            guard is_ascii_hexdigit(b) else { return false; }
        }
        return true;
    }
    guard seg.len > 0 else { return false; }
    for b in seg {
        guard is_ascii_digit(b) else { return false; }
    }
    return true;
}

inline fn has_hex_prefix(host: const u8[:]) -> bool {
    guard host.len >= 3 && host[0] >= '0' && host[0] <= '9' else { return false; }
    let trimmed = trim_end_byte(host, '.');
    guard trimmed.len >= 3 else { return false; }
    var saw_hex = false;
    var seg_count: i64 = 0;
    var tok = make_byte_tokenizer(trimmed, '.');
    loop {
        let seg, ok = token_next(tok);
        guard ok else { break; }
        guard seg_count < 4 && is_ipv4_numeric_or_hex_segment(seg) else { return false; }
        seg_count++;
        if seg.len >= 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
            saw_hex = true;
        }
    }
    return saw_hex && seg_count >= 1;
}

inline fn is_invalid_ipv4_octet_state(octet_len: i64, first_zero: bool, octet_val: i64) -> bool {
    return octet_len == 0 || (octet_len > 1 && first_zero) || octet_len > 3 || octet_val > 255;
}

inline fn is_forbidden_internal_domain(host: const u8[:]) -> bool {
    let h = trim_end_byte(host, '.');
    guard h.len >= 4 else { return false; }
    let last = h[h.len - 1] | 0x20;
    if last == 'l' {
        return ends_with_fold(h, ".local") || ends_with_fold(h, ".internal");
    }
    if last == 't' {
        return eq_ascii_fold(h, "localhost") || ends_with_fold(h, ".localhost");
    }
    if last == 'n' { return ends_with_fold(h, ".lan"); }
    if last == 'p' { return ends_with_fold(h, ".corp"); }
    if last == 'g' {
        return eq_ascii_fold(h, "metadata.goog") || ends_with_fold(h, ".metadata.goog");
    }
    if last == 'a' { return eq_ascii_fold(h, "instance-data"); }
    return false;
}

inline fn is_cloud_metadata_or_reserved_ipv4_4octets(o0: i32, o1: i32, o2: i32, o3: i32) -> bool {
    return o0 == 0 ||
        (o0 == 169 && o1 == 254) ||
        (o0 == 100 && o1 == 100 && o2 == 100 && o3 == 200) ||
        o0 >= 224;
}

fn is_cloud_metadata_ipv4_suffix(suffix: const u8[:]) -> bool {
    var octets: u8[4] = [0, 0, 0, 0];
    if parse_flexible_ipv4(suffix, octets) {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octets[0], octets[1], octets[2], octets[3]);
    }
    let p1, p2, has_colon = split_once_byte(suffix, ':');
    if !has_colon {
        let val_low, ok_low = parse_ssrf_hex_u16(suffix);
        guard ok_low else { return false; }
        return is_cloud_metadata_or_reserved_ipv4_4octets(0, 0, (val_low >> 8) & 0xFF, val_low & 0xFF);
    }
    guard p1.len > 0 && p2.len > 0 && !contains_byte(p2, ':') else { return false; }
    let val1, ok1 = parse_ssrf_hex_u16(p1);
    let val2, ok2 = parse_ssrf_hex_u16(p2);
    guard ok1 && ok2 else { return false; }
    return is_cloud_metadata_or_reserved_ipv4_4octets(
        (val1 >> 8) & 0xFF, val1 & 0xFF, (val2 >> 8) & 0xFF, val2 & 0xFF,
    );
}

inline fn match_cloud_metadata_nat64_ipv6(eff_ip: const u8[:]) -> MetadataIpMatch {
    if starts_with(eff_ip, "64:ff9b:1:") || eff_ip == "64:ff9b:1::" {
        return MetadataIpMatch.Blocked;
    }
    if eff_ip.len >= 9 && starts_with(eff_ip, "64:ff9b::") {
        let suffix = eff_ip[9..];
        let blocked = if suffix.len == 0 { true } else { is_cloud_metadata_ipv4_suffix(suffix) };
        return if blocked { MetadataIpMatch.Blocked } else { MetadataIpMatch.Allowed };
    }
    return MetadataIpMatch.NotMatched;
}

inline fn is_cloud_metadata_mapped_or_nat64_ipv6(eff_ip: const u8[:]) -> MetadataIpMatch {
    let raw_sfx, is_mapped = strip_ipv4_mapped_prefix(eff_ip);
    if is_mapped {
        let suffix = if raw_sfx.len >= 2 && starts_with(raw_sfx, "0:") {
            raw_sfx[2..]
        } else {
            raw_sfx
        };
        return if is_cloud_metadata_ipv4_suffix(suffix) {
            MetadataIpMatch.Blocked
        } else {
            MetadataIpMatch.Allowed
        };
    }
    return match_cloud_metadata_nat64_ipv6(eff_ip);
}

inline fn is_aws_ipv6_imds_octs(octs: const u8[16]&) -> bool {
    return octs[0] == 0xFD && octs[1] == 0x00 && octs[2] == 0x0E && octs[3] == 0xC2 &&
        ipv6_octs_all_zero(octs[4..14]) && octs[14] == 0x02 && octs[15] == 0x54;
}

fn is_cloud_metadata_or_reserved_ipv6_octets(octs: const u8[16]&) -> bool {
    let b0 = octs[0];
    let b1 = octs[1];
    // ff00::/8 (Multicast), fe80::/10 (Link-Local), fd00:ec2::254 (AWS IPv6 IMDS)
    if b0 == 0xFF || (b0 == 0xFE && (b1 & 0xC0) == 0x80) || is_aws_ipv6_imds_octs(octs) {
        return true;
    }
    if is_ipv4_mapped_octs(octs) || is_siit_translated_octs(octs) || ipv6_octs_all_zero(octs[..12]) {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
    }
    if b0 == 0x00 && b1 == 0x64 && octs[2] == 0xFF && octs[3] == 0x9B {
        if octs[4] == 0x00 && octs[5] == 0x01 { return true; }
        if ipv6_octs_all_zero(octs[4..12]) {
            return is_cloud_metadata_or_reserved_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
        }
    }
    if b0 == 0x20 && b1 == 0x02 {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octs[2], octs[3], octs[4], octs[5]);
    }
    return false;
}

inline fn is_cloud_metadata_6to4_fallback(eff_ip: const u8[:]) -> bool {
    guard eff_ip.len >= 5 && starts_with(eff_ip, "2002:") else { return false; }
    let rem = eff_ip[5..];
    let p1, rem2, has_col = split_once_byte(rem, ':');
    if !has_col || p1.len == 0 { return true; }
    let hex_val1, ok1 = parse_ssrf_hex_u16(p1);
    guard ok1 else { return true; }
    var o2: i32 = 0;
    var o3: i32 = 0;
    if rem2.len > 0 && rem2[0] != ':' {
        let p2, _, has_col2 = split_once_byte(rem2, ':');
        let seg2 = if has_col2 { p2 } else { rem2 };
        let hex_val2, ok2 = parse_ssrf_hex_u16(seg2);
        if ok2 {
            o2 = (hex_val2 >> 8) & 0xFF;
            o3 = hex_val2 & 0xFF;
        }
    }
    return is_cloud_metadata_or_reserved_ipv4_4octets((hex_val1 >> 8) & 0xFF, hex_val1 & 0xFF, o2, o3);
}

fn is_cloud_metadata_or_reserved_ipv6_fallback(eff_ip: const u8[:]) -> bool {
    let map_match = is_cloud_metadata_mapped_or_nat64_ipv6(eff_ip);
    if map_match != MetadataIpMatch.NotMatched {
        return map_match == MetadataIpMatch.Blocked;
    }
    if eff_ip.len >= 2 && starts_with(eff_ip, "::") && !starts_with(eff_ip, "::ffff:") {
        let suffix = eff_ip[2..];
        if suffix.len > 0 && is_cloud_metadata_ipv4_suffix(suffix) {
            return true;
        }
    }
    if contains_byte(eff_ip, '.') {
        let last_colon = last_index_of_byte(eff_ip, ':');
        let next_col = add_sat_i64(last_colon, 1);
        if last_colon >= 0 && next_col >= 0 && next_col < eff_ip.len &&
            is_cloud_metadata_ipv4_suffix(eff_ip[next_col..]) {
            return true;
        }
    }
    return is_cloud_metadata_6to4_fallback(eff_ip);
}

inline fn strip_ssrf_ip_brackets_and_zone(ip_str: const u8[:]) -> const u8[:] {
    var clean_ip = ip_str;
    if clean_ip.len > 2 && clean_ip[0] == '[' && clean_ip[clean_ip.len - 1] == ']' {
        clean_ip = clean_ip[1..clean_ip.len - 1];
    }
    let before_pct, _, has_pct = split_once_byte(clean_ip, '%');
    if has_pct {
        clean_ip = before_pct;
    }
    return clean_ip;
}

fn normalize_ssrf_ip_chars(clean_ip: const u8[:], lower_buf: u8[..256]&) -> const u8[:], bool {
    guard clean_ip.len > 0 && clean_ip.len <= 256 else { return clean_ip[..0], false; }
    lower_buf.clear();
    to_lower_ascii(clean_ip, lower_buf);
    return lower_buf[..], true;
}
