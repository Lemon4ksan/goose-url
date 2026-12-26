// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s

// Query parameter lookup, fragment isolation, form URL-encoding, IPv4/IPv6 binary
// parsing, formatting, and CIDR containment tests.
import std;
import url from "..";

fn test_query_and_security() {
    var out: u8[..256] = [];
    let q1 = "?alpha=hello%20world&flag&empty=&plus=a+b&semi=1;2=3#frag&injected=bad";

    assert(url::get_query_param(q1, "alpha", out) == url::QueryParamMatch.Value);
    assert(out[..] == "hello world");
    assert(url::get_query_param(q1, "flag", out) == url::QueryParamMatch.Valueless);
    assert(out.len == 0);
    assert(url::get_query_param(q1, "empty", out) == url::QueryParamMatch.Value);
    assert(out.len == 0);
    // '+' preserved verbatim in raw percent-decode query lookup
    assert(url::get_query_param(q1, "plus", out) == url::QueryParamMatch.Value);
    assert(out[..] == "a+b");
    // CVE-2021-31525: semicolon is NOT a query separator
    assert(url::get_query_param(q1, "semi", out) == url::QueryParamMatch.Value);
    assert(out[..] == "1;2=3");
    assert(!url::has_query_param(q1, "2"));
    // Fragment isolation: parameters after '#' must never match
    assert(!url::has_query_param(q1, "injected"));
    assert(url::get_query_param(q1, "injected", out) == url::QueryParamMatch.Missing);

    // >32 query parameters without arbitrary count cap
    var many: u8[..512] = [];
    many.push('?');
    for i in 40 {
        if i > 0 { many.push('&'); }
        many.append("k=");
        many.push(('a' as u8) + ((i % 26) as u8));
    }
    many.append("&target=found41");
    assert(url::has_query_param(many[..], "target"));
    assert(url::get_query_param(many[..], "target", out) == url::QueryParamMatch.Value);
    assert(out[..] == "found41");

    // >64-byte percent-encoded key must not truncate and false-match a 64-byte prefix
    var long_key_q: u8[..128] = [];
    for _ in 64 {
        long_key_q.push('a');
    }
    let key64 = long_key_q[..];
    var encoded_q: u8[..128] = [];
    encoded_q.append(key64);
    encoded_q.append("%62=wrong");
    assert(!url::has_query_param(encoded_q[..], key64));

    // Undersized output buffer fails closed with Missing and clears out
    var tiny: u8[..4] = [];
    tiny.append("old");
    assert(url::get_query_param("?v=123456789", "v", tiny) == url::QueryParamMatch.Missing);
    assert(tiny.len == 0);

    // Form URL-encoding and decoding
    var form: u8[..1024] = [];
    assert(url::append_form_urlencoded("hello world&a=1+2", form));
    assert(form[..] == "hello+world%26a%3D1%2B2");

    var dec: u8[..256] = [];
    assert(url::decode_form_urlencoded(form[..], dec));
    assert(dec[..] == "hello world&a=1+2");
    assert(!url::decode_form_urlencoded("bad%ZZval", dec));
    assert(!url::decode_form_urlencoded("nul%00byte", dec));

    var qcomp: u8[..128] = [];
    assert(url::append_query_component("a b&c=d#e+f", qcomp));
    assert(qcomp[..] == "a%20b%26c%3Dd%23e%2Bf");
}

fn test_ip_parsing_and_formatting() {
    assert(url::is_valid_ipv4_format("192.0.2.1"));
    assert(!url::is_valid_ipv4_format("01.2.3.4"));
    assert(!url::is_valid_ipv4_format("256.0.0.1"));
    assert(!url::is_valid_ipv4_format("127.1"));
    assert(url::is_whatwg_ipv4_literal("0x7f.0.0.1"));
    assert(url::is_whatwg_ipv4_literal("2130706433"));
    assert(!url::is_whatwg_ipv4_literal("example.com"));
    assert(url::is_ip_address_literal("[::1]"));
    assert(url::is_ip_address_literal("127.0.0.1"));
    assert(!url::is_ip_address_literal("example.com"));

    let o4, ok4 = url::parse_ipv4_octets("198.51.100.42");
    assert(ok4 && o4[0] == 198 && o4[1] == 51 && o4[2] == 100 && o4[3] == 42);
    let u32_v, oku32 = url::parse_ipv4_u32("198.51.100.42");
    assert(oku32 && u32_v == 0xC633642A);

    let ip4, ok_ip4 = url::parse_ip_addr("10.20.30.40");
    assert(ok_ip4 && ip4.family == url::IpFamily.V4);
    var fmt_buf: u8[..64] = [];
    assert(url::format_ip_addr(ip4, fmt_buf));
    assert(fmt_buf[..] == "10.20.30.40");

    let ip6, ok_ip6 = url::parse_ip_addr("[2001:0db8:0000:0000::1]");
    assert(ok_ip6 && ip6.family == url::IpFamily.V6);
    assert(url::format_ip_addr(ip6, fmt_buf));
    assert(fmt_buf[..] == "2001:db8::1");
    url::format_ipv6_bytes(ip6.bytes, fmt_buf);
    assert(fmt_buf[..] == "2001:0db8:0000:0000:0000:0000:0000:0001");

    // Tiny buffer fails closed without partial write
    var tiny: u8[..4] = [];
    assert(!url::format_ip_addr(ip4, tiny));
    assert(!url::format_ip_addr(ip6, tiny));
}

fn test_cidr_and_mapped_ipv6_matching() {
    let c_v4, ok_c4 = url::parse_cidr("10.0.0.0/8");
    let c_v4_sub, ok_c4s = url::parse_cidr("10.24.0.0/16");
    let c_v4_out, ok_c4o = url::parse_cidr("11.0.0.0/8");
    assert(ok_c4 && ok_c4s && ok_c4o);

    let ip_in, _ = url::parse_ip_addr("10.24.5.9");
    let ip_mapped, _ = url::parse_ip_addr("::ffff:10.24.5.9");
    let ip_out, _ = url::parse_ip_addr("8.8.8.8");

    assert(url::ip_addr_equals(ip_in, ip_mapped));
    assert(url::cidr_contains_ip(c_v4, ip_in));
    assert(url::cidr_contains_ip(c_v4, ip_mapped));
    assert(!url::cidr_contains_ip(c_v4, ip_out));
    assert(url::cidr_contains_cidr(c_v4, c_v4_sub));
    assert(!url::cidr_contains_cidr(c_v4_sub, c_v4));
    assert(!url::cidr_contains_cidr(c_v4, c_v4_out));

    // IPv4-mapped IPv6 CIDR matches IPv4 address via canonical normalization
    let c_mapped, ok_cm = url::parse_cidr("::ffff:10.0.0.0/104");
    assert(ok_cm);
    assert(url::cidr_contains_ip(c_mapped, ip_in));
    assert(url::cidr_contains_ip(c_mapped, ip_mapped));

    // Native IPv6 CIDR
    let c_v6, ok_c6 = url::parse_cidr("2001:db8::/32");
    let ip6_in, _ = url::parse_ip_addr("2001:db8:abcd::1");
    let ip6_out, _ = url::parse_ip_addr("2001:db9::1");
    assert(ok_c6);
    assert(url::cidr_contains_ip(c_v6, ip6_in));
    assert(!url::cidr_contains_ip(c_v6, ip6_out));

    // Reject invalid CIDRs
    let _, bad_c1 = url::parse_cidr("10.0.0.0/33");
    let _, bad_c2 = url::parse_cidr("2001:db8::/129");
    let _, bad_c3 = url::parse_cidr("10.0.0.1");
    assert(!bad_c1 && !bad_c2 && !bad_c3);
}

fn main() {
    test_query_and_security();
    test_ip_parsing_and_formatting();
    test_cidr_and_mapped_ipv6_matching();

    // CHECK: query_ip_cidr_ok=true
    print("query_ip_cidr_ok=true\n");
}
