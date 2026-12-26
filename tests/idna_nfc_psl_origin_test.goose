// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s

// Unicode UAX #15 NFC, UTS #46 & RFC 3492 Punycode, Mozilla PSL DAFSA
// (ICANN, Private, wildcard, exception, Japanese designated cities),
// and RFC 6454 / WHATWG Origin model tests.
import std;
import url from "..";

fn test_unicode_nfc_and_uts46_tables() {
    assert(url::lookup_unicode_ccc('a') == 0);
    assert(url::lookup_unicode_ccc(0x0308) == 230);

    // Decomposed u + U+0308 -> precomposed U+00FC (u-umlaut)
    let decomp_u: u32[2] = [0x0075, 0x0308];
    var norm: u32[..256] = [];
    assert(url::normalize_nfc(decomp_u[..], norm));
    assert(norm.len == 1 && norm[0] == 0x00FC);

    // Hangul Jamo algorithmic composition: L(0x1100) + V(0x1161) + T(0x11A8) -> U+AC01
    let jamo: u32[3] = [0x1100, 0x1161, 0x11A8];
    assert(url::normalize_nfc(jamo[..], norm));
    assert(norm.len == 1 && norm[0] == 0xAC01);

    // Canonical combining class reordering (CCC 230 before CCC 220 -> sorted to 220 then 230)
    let unordered: u32[3] = [0x0061, 0x0301, 0x0323];
    assert(url::normalize_nfc(unordered[..], norm));
    assert(norm.len == 2 && norm[0] == 0x1EA1 && norm[1] == 0x0301);

    // UTS #46 multi-scalar map for U+0130 (Latin Capital Letter I With Dot Above)
    norm.clear();
    let mapped, ok_map = url::try_append_uts46_multi_map(0x0130, norm);
    assert(mapped && ok_map && norm.len == 2 && norm[0] == 0x0069 && norm[1] == 0x0307);
}

fn test_idna_uts46_and_punycode() {
    var ace: u8[..256] = [];

    // Precomposed and decomposed German umlaut normalize to identical Punycode
    assert(url::to_ascii_domain("B\xC3\xBCcher.example", ace));
    assert(ace[..] == "xn--bcher-kva.example");
    var ace_nfd: u8[..256] = [];
    assert(url::to_ascii_domain("Bu\xCC\x88cher.example", ace_nfd));
    assert(ace_nfd[..] == ace[..]);

    // U+0130 multi-scalar map -> xn--i-9bb.example
    assert(url::to_ascii_domain("\xC4\xB0.example", ace));
    assert(ace[..] == "xn--i-9bb.example");

    // CJK domain
    assert(url::to_ascii_domain("example.\xE4\xB8\xAD\xE5\x9B\xBD", ace));
    assert(ace[..] == "example.xn--fiqs8s");

    // Cyrillic + ASCII hyphen + halfwidth ideographic full stop (U+FF61)
    assert(
        url::to_ascii_domain(
            "\xD0\xA2\xD0\x95\xD0\xA1\xD0\xA2-1\xEF\xBD\xA1\xD0\xA0\xD0\xA4",
            ace,
        ),
    );
    assert(ace[..] == "xn---1-mlc2cdc.xn--p1ai");

    // Ideographic full stop (U+3002) and fullwidth full stop (U+FF0E) as separators
    assert(url::to_ascii_domain("a\xE3\x80\x82b\xEF\xBC\x8Ec", ace));
    assert(ace[..] == "a.b.c");

    // Single-label and domain Punycode encoders
    var lbl: u8[..63] = [];
    assert(url::punycode_encode_label("b\xC3\xBCcher", lbl));
    assert(lbl[..] == "xn--bcher-kva");
    assert(url::punycode_encode_domain("b\xC3\xBCcher.de", ace));
    assert(ace[..] == "xn--bcher-kva.de");

    // Strict ACE / Punycode validation
    assert(url::validate_punycode_label("xn--bcher-kva"));
    assert(url::validate_punycode_label("xn--fiqs8s"));
    assert(url::validate_punycode_label("xn--p1ai"));
    assert(url::validate_punycode_label("xn---1-mlc2cdc"));
    assert(url::is_valid_punycode_ace_body("bcher-kva"));
    assert(!url::validate_punycode_label("xn--"));
    assert(!url::validate_punycode_label("xn--test-"));
    assert(!url::validate_punycode_label("-leading"));
    assert(!url::validate_punycode_label("trailing-"));
    assert(!url::validate_host_punycode_labels("xn--test-.com"));
    assert(!url::validate_host_punycode_labels("xn--.com"));
    assert(url::validate_host_punycode_labels("xn--bcher-kva.example.com"));

    // Domain length (>253B) and label length (>63B) bounds checks
    assert(url::validate_idna_domain_bounds("example.com"));
    var long_lbl: u8[..80] = [];
    for _ in 64 {
        long_lbl.push('a');
    }
    assert(!url::validate_idna_domain_bounds(long_lbl[..]));

    var over253: u8[..270] = [];
    for i in 5 {
        if i > 0 { over253.push('.'); }
        for _ in 52 {
            over253.push('a');
        }
    }
    assert(!url::validate_idna_domain_bounds(over253[..]));
}

fn check_jp_city_psl(city: const u8[:]) {
    var ward: u8[..128] = [];
    ward.append("ward.");
    ward.append(city);
    var sub_ward: u8[..128] = [];
    sub_ward.append("a.ward.");
    sub_ward.append(city);
    var city_host: u8[..128] = [];
    city_host.append("city.");
    city_host.append(city);
    var sub_city: u8[..128] = [];
    sub_city.append("sub.city.");
    sub_city.append(city);

    var suf:  u8[..256] = [];
    var etld: u8[..256] = [];

    // Wildcard *.<city>: ward.<city> is a public suffix; a.ward.<city> has eTLD+1 a.ward.<city>
    assert(url::compute_public_suffix(ward[..], suf));
    assert(suf[..] == ward[..]);
    url::extract_etld_plus_one(sub_ward[..], etld);
    assert(etld[..] == sub_ward[..]);

    // Exception !city.<city>: public suffix is <city>, eTLD+1 is city.<city>
    assert(url::compute_public_suffix(city_host[..], suf));
    assert(suf[..] == city);
    url::extract_etld_plus_one(city_host[..], etld);
    assert(etld[..] == city_host[..]);
    url::extract_etld_plus_one(sub_city[..], etld);
    assert(etld[..] == city_host[..]);
}

fn test_mozilla_psl_dafsa() {
    var suf:  u8[..256] = [];
    var etld: u8[..256] = [];

    // ICANN rules
    assert(url::is_known_one_level_suffix("com"));
    assert(url::is_known_two_level_suffix("co.uk"));
    let _, matched_uk = url::dafsa_lookup_string("co.uk");
    assert(matched_uk);

    let s1, m1, icann1, exc1 = url::dafsa_find_public_suffix("a.b.example.co.uk");
    assert(m1 && icann1 && !exc1 && s1 == "co.uk");
    url::extract_etld_plus_one("a.b.example.co.uk", etld);
    assert(etld[..] == "example.co.uk");

    url::extract_etld_plus_one("sub.domain.com.mx", etld);
    assert(etld[..] == "domain.com.mx");

    // Private section rules (github.io, onrender.com)
    let s_priv, m_priv, icann_priv, exc_priv = url::dafsa_find_public_suffix("app.myorg.github.io");
    assert(m_priv && !icann_priv && !exc_priv && s_priv == "github.io");
    url::extract_etld_plus_one("app.myorg.github.io", etld);
    assert(etld[..] == "myorg.github.io");

    url::extract_etld_plus_one("svc.team.onrender.com", etld);
    assert(etld[..] == "team.onrender.com");

    // Wildcard (*.ck) and exception (!www.ck)
    let s_wild, m_wild, _, exc_wild = url::dafsa_find_public_suffix("sub.foo.ck");
    assert(m_wild && !exc_wild && s_wild == "foo.ck");
    url::extract_etld_plus_one("sub.foo.ck", etld);
    assert(etld[..] == "sub.foo.ck");

    let s_exc, m_exc, _, exc_exc = url::dafsa_find_public_suffix("sub.www.ck");
    assert(m_exc && exc_exc && s_exc == "ck");
    url::extract_etld_plus_one("sub.www.ck", etld);
    assert(etld[..] == "www.ck");

    // All 7 Japanese designated cities (wildcard + exception rules)
    check_jp_city_psl("kawasaki.jp");
    check_jp_city_psl("kitakyushu.jp");
    check_jp_city_psl("kobe.jp");
    check_jp_city_psl("nagoya.jp");
    check_jp_city_psl("sapporo.jp");
    check_jp_city_psl("sendai.jp");
    check_jp_city_psl("yokohama.jp");

    // Mixed case and trailing dot normalization
    url::extract_etld_plus_one("Sub.Example.CO.UK.", etld);
    assert(etld[..] == "example.co.uk");
    assert(url::compute_public_suffix("Example.CO.UK", suf));
    assert(suf[..] == "co.uk");

    // url::is_public_suffix: ICANN, Private, wildcards, exceptions, bare single-label TLDs vs localhost
    assert(url::is_public_suffix("co.uk"));
    assert(url::is_public_suffix("CO.UK."));
    assert(url::is_public_suffix("com.mx"));
    assert(url::is_public_suffix("github.io"));
    assert(url::is_public_suffix("s3.amazonaws.com"));
    assert(url::is_public_suffix("fly.dev"));
    assert(url::is_public_suffix("r2.dev"));
    assert(url::is_public_suffix("spb.ru"));
    assert(url::is_public_suffix("eu.org"));
    assert(url::is_public_suffix("foo.ck"));
    assert(url::is_public_suffix("ward.kawasaki.jp"));
    assert(url::is_public_suffix("com"));
    assert(url::is_public_suffix("internal"));
    assert(!url::is_public_suffix("localhost"));
    assert(!url::is_public_suffix("LOCALHOST."));
    assert(!url::is_public_suffix("www.ck"));
    assert(!url::is_public_suffix("city.kawasaki.jp"));
    assert(!url::is_public_suffix("example.com"));
    assert(!url::is_public_suffix("app.github.io"));
    assert(!url::is_public_suffix(""));

    // IP literals returned intact without suffix stripping
    url::extract_etld_plus_one("127.0.0.1", etld);
    assert(etld[..] == "127.0.0.1");
    url::extract_etld_plus_one("[::1]", etld);
    assert(etld[..] == "[::1]");

    // Long (>180B) valid domain
    var long_dom: u8[..220] = [];
    for _ in 3 {
        for _ in 50 {
            long_dom.push('a');
        }
        long_dom.push('.');
    }
    long_dom.append("site.co.uk");
    url::extract_etld_plus_one(long_dom[..], etld);
    assert(etld[..] == "site.co.uk");
}

fn test_rfc6454_origin_model() {
    let u1, _ = url::parse("https://example.com/a");
    let u2, _ = url::parse("HTTPS://EXAMPLE.COM:443/b?x=1");
    let u3, _ = url::parse("https://example.com:8443/a");
    let u4, _ = url::parse("http://example.com/a");

    assert(url::is_same_origin(u1, u2));
    assert(!url::is_same_origin(u1, u3));
    assert(!url::is_same_origin(u1, u4));

    var s: u8[..256] = [];
    url::serialize_origin(url::origin(u1), s);
    assert(s[..] == "https://example.com");
    url::serialize_origin(url::origin(u3), s);
    assert(s[..] == "https://example.com:8443");

    // Explicit port 0 serializes :0
    let u0, _ = url::parse("http://example.com:0/");
    url::serialize_origin(url::origin(u0), s);
    assert(s[..] == "http://example.com:0");

    // IPv6 canonical compression and ZoneID stripped in origin
    let uz, _ = url::parse("http://[FE80::0001%25eth0]:8080/x");
    url::serialize_origin(url::origin(uz), s);
    assert(s[..] == "http://[fe80::1]:8080");

    // blob: origin inheritance
    let b_https, _ = url::parse("blob:https://example.com/550e8400-e29b-41d4-a716-446655440000");
    assert(url::is_same_origin(b_https, u1));
    let b_port, _ = url::parse("blob:http://example.com:8080/id");
    url::serialize_origin(url::origin(b_port), s);
    assert(s[..] == "http://example.com:8080");
    let b_ws, _ = url::parse("blob:ws://example.com/id");
    url::serialize_origin(url::origin(b_ws), s);
    assert(s[..] == "ws://example.com");
    let b_bad, _ = url::parse("blob:data:text/plain,hi");
    let o_bad = url::origin(b_bad);
    assert(o_bad.kind == url::OriginKind.Opaque);

    // file: and data: produce distinct opaque origins and serialize as "null"
    let uf1, _ = url::parse("file:///etc/hosts");
    let uf2, _ = url::parse("file:///etc/hosts");
    let of1 = url::origin(uf1);
    let of2 = url::origin(uf2);
    assert(of1.kind == url::OriginKind.Opaque && of2.kind == url::OriginKind.Opaque);
    assert(!url::is_same_origin(of1, of2));
    assert(!url::is_same_origin(uf1, uf2));
    url::serialize_origin(of1, s);
    assert(s[..] == "null");

    let op_a = url::new_opaque_origin();
    let op_b = url::new_opaque_origin();
    assert(!url::is_same_origin(op_a, op_b));
    assert(url::is_same_origin(op_a, op_a));

    // IDN origin with trailing dot
    let idn_orig = url::new_origin_tuple("https", "B\xC3\xBCcher.example.", 443);
    assert(idn_orig.kind == url::OriginKind.Tuple);
    url::serialize_origin(idn_orig, s);
    assert(s[..] == "https://xn--bcher-kva.example.");
}

fn main() {
    test_unicode_nfc_and_uts46_tables();
    test_idna_uts46_and_punycode();
    test_mozilla_psl_dafsa();
    test_rfc6454_origin_model();

    // CHECK: idna_nfc_psl_origin_ok=true
    print("idna_nfc_psl_origin_ok=true\n");
}
