// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s

// WHATWG URL parser, normalization, serialization, relative resolution, endpoint joining,
// UrlView zero-copy parsing, and HTTP target URI normalization tests.
import std;
import url from "..";

fn must_parse(raw: const u8[:]) -> url::Url {
    let u, err = url::parse(raw);
    assert(url::is_ok(err) && u.valid);
    return u;
}

fn test_basic_normalization_and_ports() {
    let u1, e1 = url::parse("HTTPS://Example.COM:443/a/b/../c?k=1#frag");
    assert(url::is_ok(e1) && u1.valid);
    assert(url::href(u1) == "https://example.com/a/c?k=1#frag");
    assert(url::serialize(u1) == "https://example.com/a/c?k=1#frag");
    var ser_buf: u8[..128] = [];
    assert(url::serialize(u1, ser_buf));
    assert(ser_buf[..] == "https://example.com/a/c?k=1#frag");
    var tiny_ser: u8[..8] = [];
    assert(!url::serialize(u1, tiny_ser));
    assert(url::scheme(u1) == "https");
    assert(url::hostname(u1) == "example.com");
    assert(url::host(u1) == "example.com");
    assert(url::port_str(u1) == "");
    assert(url::effective_port(u1) == 443);
    assert(url::pathname(u1) == "/a/c");
    assert(url::search(u1) == "?k=1");
    assert(url::hash(u1) == "#frag");
    assert(url::is_special(u1));
    assert(url::is_http_or_https(u1));
    assert(url::is_secure_scheme(u1));
    assert(!url::has_credentials(u1));

    // Default ports stripped across all special schemes
    let d1 = must_parse("http://a.test:80/x");
    let d2 = must_parse("http://a.test:0080/x");
    let d3 = must_parse("ws://a.test:80/s");
    let d4 = must_parse("wss://a.test:443/s");
    let d5 = must_parse("ftp://a.test:21/f");
    assert(url::serialize(d1) == "http://a.test/x");
    assert(url::serialize(d2) == "http://a.test/x");
    assert(url::serialize(d3) == "ws://a.test/s");
    assert(url::serialize(d4) == "wss://a.test/s");
    assert(url::serialize(d5) == "ftp://a.test/f");

    // Non-default, leading-zero, and port 0 handling
    let u2 = must_parse("http://user:pass@example.com:08080/p");
    assert(url::username(u2) == "user");
    assert(url::password(u2) == "pass");
    assert(url::has_credentials(u2));
    assert(url::host(u2) == "example.com:8080");
    assert(url::port_str(u2) == "8080");
    assert(url::effective_port(u2) == 8080);

    let u0 = must_parse("http://example.com:0/z");
    assert(url::effective_port(u0) == 0);
    assert(url::port_str(u0) == "0");
    assert(url::serialize(u0) == "http://example.com:0/z");

    // Invalid ports rejected
    let _, ep1 = url::parse("http://example.com:65536/");
    assert(ep1 == url::ParseError.InvalidPort);
    let _, ep2 = url::parse("http://example.com:999999/");
    assert(ep2 == url::ParseError.InvalidPort);
    let _, ep3 = url::parse("http://example.com:80:90/");
    assert(ep3 == url::ParseError.InvalidPort);
    let _, ep4 = url::parse("http://example.com:abc/");
    assert(ep4 == url::ParseError.InvalidPort);
    let _, ep5 = url::parse("http://example.com:-1/");
    assert(ep5 == url::ParseError.InvalidPort);
}

fn test_ipv6_compression_and_zone_id() {
    let v1 = must_parse("http://[2001:0db8:0000:0000:0000:ff00:0042:8329]/x");
    assert(url::hostname(v1) == "[2001:db8::ff00:42:8329]");

    let v2 = must_parse("http://[0:0:0:0:0:0:0:1]:8080/");
    assert(url::hostname(v2) == "[::1]");
    assert(url::host(v2) == "[::1]:8080");

    let v3 = must_parse("http://[0:0:0:0:0:0:0:0]/");
    assert(url::hostname(v3) == "[::]");

    // Single zero piece must not be compressed per RFC 5952 Section 4.2.2
    let v4 = must_parse("http://[2001:db8:0:1:1:1:1:1]/");
    assert(url::hostname(v4) == "[2001:db8:0:1:1:1:1:1]");

    // IPv4-mapped IPv6
    let v5 = must_parse("http://[::ffff:192.0.2.128]/");
    assert(url::hostname(v5) == "[::ffff:c000:280]");

    // RFC 6874 ZoneID on link-local and scoped multicast; rejected on global
    let vz1 = must_parse("http://[fe80::1%25eth0]:8080/status");
    assert(url::hostname(vz1) == "[fe80::1%25eth0]");
    var out_host: u8[..256] = [];
    url::format_outgoing_host(vz1, out_host);
    assert(out_host[..] == "[fe80::1]:8080");

    let vz2, ez2 = url::parse("http://[ff02::1%25eth0]/");
    assert(url::is_ok(ez2) && vz2.valid);
    let _, ez_bad1 = url::parse("http://[2001:db8::1%25eth0]/");
    assert(ez_bad1 == url::ParseError.InvalidIpv6);
    let _, ez_bad2 = url::parse("http://[ff0e::1%25eth0]/");
    assert(ez_bad2 == url::ParseError.InvalidIpv6);

    // Malformed IPv6 literals rejected
    let _, eb1 = url::parse("http://[:1:2:3:4:5:6:7]/");
    assert(eb1 == url::ParseError.InvalidIpv6);
    let _, eb2 = url::parse("http://[fe80::1:]/");
    assert(eb2 == url::ParseError.InvalidIpv6);
    let _, eb3 = url::parse("http://[1::2::3]/");
    assert(eb3 == url::ParseError.InvalidIpv6);
    let _, eb4 = url::parse("http://[:::1]/");
    assert(eb4 == url::ParseError.InvalidIpv6);
    let _, eb5 = url::parse("http://[gggg::1]/");
    assert(eb5 == url::ParseError.InvalidIpv6);
    let _, eb6 = url::parse("http://[::ffff:01.02.03.04]/");
    assert(eb6 == url::ParseError.InvalidIpv6);
    let _, eb7 = url::parse("http://[::1/");
    assert(eb7 == url::ParseError.InvalidIpv6);
    let _, eb8 = url::parse("http://[::1]bad/");
    assert(eb8 == url::ParseError.InvalidPort);
}

fn test_path_collapsing_and_schemes() {
    let p1 = must_parse("https://e.com/a/b/c/./../../g");
    let p2 = must_parse("https://e.com/a/b/..");
    let p3 = must_parse("https://e.com/a/b/.");
    let p4 = must_parse("https://e.com/a/%2e/b/%2E%2e/c");
    let p5 = must_parse("https://e.com/a/.%2e/b/%2e./c");
    let p6 = must_parse("https://e.com/a//b///c");
    assert(url::pathname(p1) == "/a/g");
    assert(url::pathname(p2) == "/a/");
    assert(url::pathname(p3) == "/a/b/");
    assert(url::pathname(p4) == "/a/c");
    assert(url::pathname(p5) == "/c");
    assert(url::pathname(p6) == "/a//b///c");

    // file: scheme, localhost normalization, Windows drive preservation, port rejection
    let f1 = must_parse("file://localhost/etc/hosts");
    assert(url::is_file(f1));
    assert(url::serialize(f1) == "file:///etc/hosts");
    let f2 = must_parse("file:///C:/a/b/../../../d");
    assert(url::pathname(f2) == "/C:/d");
    let f3 = must_parse("file:///C|/a/..");
    assert(url::pathname(f3) == "/C:/");
    let _, ef_port = url::parse("file://host:80/etc/hosts");
    assert(ef_port == url::ParseError.InvalidPort);

    // Non-special and opaque schemes
    let ns1 = must_parse("custom:/a/b/../c");
    assert(!url::is_special(ns1));
    assert(url::pathname(ns1) == "/a/c");
    let ns2 = must_parse("git:///org/repo.git");
    assert(url::pathname(ns2) == "/org/repo.git");
    let op1 = must_parse("mailto:user@example.com");
    assert(op1.has_opaque_path);
    assert(url::pathname(op1) == "user@example.com");

    // >256 segments path collapsing without desync, and PathTooDeep beyond 1024 segments
    var deep_ok: u8[..1024] = [];
    deep_ok.append("https://e.com");
    for _ in 300 {
        deep_ok.append("/x");
    }
    let ud_ok = must_parse(deep_ok[..]);
    assert(url::pathname(ud_ok).len == 600);

    var too_deep: u8[..1200] = [];
    too_deep.append("https://e.com");
    for _ in 1030 {
        too_deep.push('/');
    }
    let _, ed_fail = url::parse(too_deep[..]);
    assert(ed_fail == url::ParseError.PathTooDeep);

    var too_long: u8[..2100] = [];
    too_long.append("https://e.com/");
    for _ in 2050 {
        too_long.push('a');
    }
    let _, el_fail = url::parse(too_long[..]);
    assert(el_fail == url::ParseError.InputTooLong);
}

fn test_relative_resolution_and_endpoints() {
    let base = must_parse("https://api.example.com/v1/items/list?old=1#h");

    let r1, er1 = url::parse_with_base("detail", base);
    assert(url::is_ok(er1) && url::serialize(r1) == "https://api.example.com/v1/items/detail");
    let r2, er2 = url::parse_with_base("../summary?a=2", base);
    assert(url::is_ok(er2) && url::serialize(r2) == "https://api.example.com/v1/summary?a=2");
    let r3, er3 = url::parse_with_base("/root", base);
    assert(url::is_ok(er3) && url::serialize(r3) == "https://api.example.com/root");
    let r4, er4 = url::parse_with_base("", base);
    assert(url::is_ok(er4) && url::serialize(r4) == "https://api.example.com/v1/items/list?old=1");
    let r5, er5 = url::parse_with_base("#newhash", base);
    assert(url::is_ok(er5) && url::serialize(r5) == "https://api.example.com/v1/items/list?old=1#newhash");
    let r6, er6 = url::parse_with_base("?newq=9#f", base);
    assert(url::is_ok(er6) && url::serialize(r6) == "https://api.example.com/v1/items/list?newq=9#f");
    let r7, er7 = url::parse_with_base("//cdn.example.net/img.png", base);
    assert(url::is_ok(er7) && url::serialize(r7) == "https://cdn.example.net/img.png");
    let r8, er8 = url::parse_with_base("https:sibling", base);
    assert(url::is_ok(er8) && url::serialize(r8) == "https://api.example.com/v1/items/sibling");
    let r9, er9 = url::parse_with_base("http://other.test/ok", base);
    assert(url::is_ok(er9) && url::serialize(r9) == "http://other.test/ok");

    // Opaque base permits fragment-only relative, rejects path relative
    let opaque_base = must_parse("mailto:ops@example.com");
    let ro1, ero1 = url::parse_with_base("#sec", opaque_base);
    assert(url::is_ok(ero1) && url::serialize(ro1) == "mailto:ops@example.com#sec");
    let _, ero2 = url::parse_with_base("other", opaque_base);
    assert(ero2 == url::ParseError.OpaqueBaseCannotResolveRelative);

    // Relative without valid base
    let _, ernb = url::parse("/relative/only");
    assert(ernb == url::ParseError.RelativeWithoutBase);

    // Relative expansion exceeding 2048-byte buffer fails closed with InputTooLong
    var big_base_raw: u8[..1600] = [];
    big_base_raw.append("https://example.com/");
    for _ in 1500 {
        big_base_raw.push('a');
    }
    big_base_raw.push('/');
    let big_base = must_parse(big_base_raw[..]);
    var big_rel: u8[..700] = [];
    for _ in 650 {
        big_rel.push('b');
    }
    let big_out, ebig_rel = url::parse_with_base(big_rel[..], big_base);
    assert(!big_out.valid && ebig_rel == url::ParseError.InputTooLong);

    // Endpoint joining preserves mount prefixes
    let mount = must_parse("https://api.example.com/tenant/v2");
    let ep1 = url::resolve_endpoint(mount, "/users?limit=10#top");
    assert(ep1.valid && url::serialize(ep1) == "https://api.example.com/tenant/v2/users?limit=10#top");
    let ep2, eep2 = url::parse_endpoint(mount, "orders/42");
    assert(url::is_ok(eep2) && url::serialize(ep2) == "https://api.example.com/tenant/v2/orders/42");
    let ep3, eep3 = url::parse_endpoint(mount, "https://override.test/abs");
    assert(url::is_ok(eep3) && url::serialize(ep3) == "https://override.test/abs");
}

fn test_url_view_target_uri_and_lexer_security() {
    // UrlView parses URLs exceeding 2048 bytes without allocation
    var long_url: u8[..4200] = [];
    long_url.append("https://example.com/path/");
    for _ in 4050 {
        long_url.push('z');
    }
    long_url.append("?ok=1#end");
    let vw, evw = url::parse_view(long_url[..]);
    assert(url::is_ok(evw) && url::is_valid(vw));
    assert(url::scheme(vw) == "https");
    assert(url::hostname(vw) == "example.com");
    assert(url::port(vw) == -1);
    assert(url::search(vw) == "?ok=1");
    assert(url::hash(vw) == "#end");
    assert(url::pathname(vw).len == 4056);

    // UrlView rejects controls, spaces, backslashes, 4 slashes, non-canonical IPv4, bad brackets
    let _, evb1 = url::parse_view("https://example.com/a\r\nb");
    assert(!url::is_ok(evb1));
    let _, evb2 = url::parse_view("https://example.com/a\\b");
    assert(!url::is_ok(evb2));
    let _, evb3 = url::parse_view("https://example.com/a b");
    assert(!url::is_ok(evb3));
    let _, evb4 = url::parse_view("https:////example.com/");
    assert(!url::is_ok(evb4));
    let _, evb5 = url::parse_view("http://0x7f.0.0.1/");
    assert(!url::is_ok(evb5));
    let _, evb6 = url::parse_view("http://[::1]evil/");
    assert(!url::is_ok(evb6));
    let _, evb7 = url::parse_view("http://[google.com]/");
    assert(!url::is_ok(evb7));
    let _, evb8 = url::parse_view("http://[127.0.0.1]/");
    assert(!url::is_ok(evb8));

    // HTTP target URI normalization (RFC 9449 Section 4.2)
    var htu: u8[..256] = [];
    assert(url::normalize_http_target_uri("HTTPS://API.Example.COM:443/v1/a/../b?q=1#f", htu));
    assert(htu[..] == "https://api.example.com/v1/b");
    assert(url::normalize_http_target_uri("http://[FE80::0001%25eth0]:80/x?y=1", htu));
    assert(htu[..] == "http://[fe80::1]/x");
    assert(!url::normalize_http_target_uri("https://user:pass@example.com/x", htu));
    assert(!url::normalize_http_target_uri("http://0x7f.0.0.1/x", htu));
    assert(!url::normalize_http_target_uri("https://example.com:99999/x", htu));
    var tiny: u8[..12] = [];
    assert(!url::normalize_http_target_uri("https://example.com/long/path", tiny));
    assert(tiny.len == 0);

    // Path normalization, percent decode, HTTP Host header validation
    var pbuf: u8[..128] = [];
    assert(url::percent_decode("hello%20world%2F42", pbuf));
    assert(pbuf[..] == "hello world/42");
    pbuf.clear();
    assert(url::normalize_path("/a/b/../c/./", pbuf));
    assert(pbuf[..] == "/a/c/");
    var keep_path: u8[..8] = [];
    keep_path.append("keep:");
    assert(!url::normalize_path("/long/segment/overflow", keep_path));
    assert(keep_path[..] == "keep:");
    assert(url::is_valid_http_host_header("example.com:8443"));
    assert(url::is_valid_http_host_header("[::1]:8080"));
    assert(!url::is_valid_http_host_header("bad host"));
    assert(!url::is_valid_http_host_header("example.com:99999"));
    assert(!url::is_valid_http_host_header(""));

    // Lexer edge C0 trim, internal TAB/CR/LF strip, forbidden host code points, bad schemes
    let uc = must_parse("  https://ex\tample.com/pa\r\nth  ");
    assert(url::serialize(uc) == "https://example.com/path");
    let _, efh = url::parse("https://bad^host.com/");
    assert(efh == url::ParseError.ForbiddenHostCodePoint);
    let _, es1 = url::parse("123://example.com/");
    assert(es1 == url::ParseError.InvalidScheme);
    let _, es2 = url::parse("-http://example.com/");
    assert(es2 == url::ParseError.InvalidScheme);
    let _, ee = url::parse("   ");
    assert(ee == url::ParseError.EmptyInput);
}

fn main() {
    test_basic_normalization_and_ports();
    test_ipv6_compression_and_zone_id();
    test_path_collapsing_and_schemes();
    test_relative_resolution_and_endpoints();
    test_url_view_target_uri_and_lexer_security();

    // CHECK: url_parser_ok=true
    print("url_parser_ok=true\n");
}
