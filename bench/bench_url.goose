// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compiled -O2 microbenchmark suite for goose-url (WHATWG URL, UrlView, PSL DAFSA,
// query/path normalization, 3-tier SSRF guard, Unicode NFC, and IDNA / UTS #46).
import std;
import os;
import url from "..";

const ROUNDS: i64 = 9;

fn sort_i64(xs: i64[:]) {
    let n = xs.len;
    for i in 1..n {
        let key = xs[i];
        var j = i;
        while j > 0 && xs[j - 1] > key {
            xs[j] = xs[j - 1];
            j -= 1;
        }
        xs[j] = key;
    }
}

fn median_i64(xs: i64[:]) -> i64 {
    sort_i64(xs);
    return xs[xs.len / 2];
}

fn emit_bench(name: const u8[:], input_bytes: i64, iters: i64, samples: i64[:], sink: i64) {
    let med_ns = median_i64(samples);
    let safe_ns = if med_ns > 0 { med_ns } else { 1 };
    let ns_x10 = (safe_ns * 10) / iters;
    let ns_int = ns_x10 / 10;
    let ns_dec = ns_x10 % 10;
    let ops_s = (iters * 1000000000) / safe_ns;
    let mb_x10 = (iters * input_bytes * 10000) / safe_ns;
    let mb_int = mb_x10 / 10;
    let mb_dec = mb_x10 % 10;
    print(
        "BENCH|",
        name,
        "|bytes=",
        input_bytes,
        "|iters=",
        iters,
        "|ns_op=",
        ns_int,
        ".",
        ns_dec,
        "|ops_s=",
        ops_s,
        "|mb_s=",
        mb_int,
        ".",
        mb_dec,
        "|sink=",
        sink,
        "\n",
    );
}

fn main() {
    var samples: i64[9] = [0; 9];
    var sink:    i64    = 0;

    // 1. parse_https_simple
    let s_simple = "https://api.example.com/v1/users/profile";
    let it_parse: i64 = 200000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_parse {
            let u, _ = url::parse(s_simple);
            sink += u.href.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_https_simple", s_simple.len, it_parse, samples[..], sink);

    // 2. parse_complex_query
    let s_complex = "HTTPS://User:Pass@API.Example.CO.UK:443/v1/a/b/../c/d?lang=en&q=hello%20world&sort=desc#section-2";
    let it_complex: i64 = 100000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_complex {
            let u, _ = url::parse(s_complex);
            sink += u.href.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_complex_query", s_complex.len, it_complex, samples[..], sink);

    // 3. parse_with_base
    let base, _ = url::parse("https://api.example.com/v1/items/list?old=1#top");
    let s_rel = "../orders/42?expand=items#summary";
    let it_rel: i64 = 100000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_rel {
            let u, _ = url::parse_with_base(s_rel, base);
            sink += u.href.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_with_base", s_rel.len, it_rel, samples[..], sink);

    // 4. parse_ipv6
    let s_ipv6 = "http://[2001:0db8:0000:0000:0000:ff00:0042:8329]:8080/status";
    let it_ipv6: i64 = 100000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ipv6 {
            let u, _ = url::parse(s_ipv6);
            sink += u.href.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_ipv6", s_ipv6.len, it_ipv6, samples[..], sink);

    // 5. parse_idna_unicode
    let s_idna = "https://B\xC3\xBCcher.example.\xE4\xB8\xAD\xE5\x9B\xBD/catalog";
    let it_idna: i64 = 50000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_idna {
            let u, _ = url::parse(s_idna);
            sink += u.href.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_idna_unicode", s_idna.len, it_idna, samples[..], sink);

    // 6. parse_view_https
    let s_view = "https://api.example.com/v1/users/profile?lang=en&limit=50#top";
    let it_view: i64 = 500000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_view {
            let v, _ = url::parse_view(s_view);
            sink += v.host.len + v.pathname.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("parse_view_https", s_view.len, it_view, samples[..], sink);

    // 7. extract_etld_plus_one (Mozilla PSL DAFSA)
    let s_host = "a.b.tenant.example.co.uk";
    var etld: u8[..256] = [];
    let it_psl: i64 = 200000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_psl {
            url::extract_etld_plus_one(s_host, etld);
            sink += etld.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("extract_etld_plus_one", s_host.len, it_psl, samples[..], sink);

    // 7b. is_public_suffix (Mozilla PSL DAFSA, Private + ICANN)
    let s_psl = "s3.amazonaws.com";
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_psl {
            if url::is_public_suffix(s_psl) { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("is_public_suffix_psl", s_psl.len, it_psl, samples[..], sink);

    // 8. get_query_param
    let s_query = "?page=2&limit=50&filter=active%20users&tenant=acme&sort=created_desc&cursor=xyz#footer";
    var qval: u8[..128] = [];
    let it_query: i64 = 500000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_query {
            let _ = url::get_query_param(s_query, "sort", qval);
            sink += qval.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("get_query_param", s_query.len, it_query, samples[..], sink);

    // 9. normalize_path
    let s_path = "/api/v1/users/./42/../profile/settings";
    var pbuf: u8[..256] = [];
    let it_path: i64 = 200000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_path {
            pbuf.clear();
            let _ = url::normalize_path(s_path, pbuf);
            sink += pbuf.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("normalize_path", s_path.len, it_path, samples[..], sink);

    // 10. ssrf_check (public HTTPS URL: scheme + port + host + IP)
    let policy = url::default_ssrf_policy();
    let pub_u, _ = url::parse("https://api.example.com:8443/v1/webhooks");
    let it_ssrf_u: i64 = 500000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ssrf_u {
            let v = url::ssrf_check(pub_u, policy);
            if v == url::SsrfVerdict.Allowed { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_public_url", pub_u.href.len, it_ssrf_u, samples[..], sink);

    // 11. ssrf_check_ip (public IPv4)
    let ip_pub4 = "93.184.216.34";
    let it_ip: i64 = 500000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ip {
            let v = url::ssrf_check_ip(ip_pub4, policy);
            if v == url::SsrfVerdict.Allowed { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_ip_pub_v4", ip_pub4.len, it_ip, samples[..], sink);

    // 12. ssrf_check_ip (private RFC 1918 IPv4)
    let ip_priv4 = "10.24.5.9";
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ip {
            let v = url::ssrf_check_ip(ip_priv4, policy);
            if v == url::SsrfVerdict.BlockedIp { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_ip_priv_v4", ip_priv4.len, it_ip, samples[..], sink);

    // 13. ssrf_check_ip (IPv4-mapped IPv6 ::ffff:127.0.0.1)
    let ip_map6 = "::ffff:127.0.0.1";
    let it_ip6: i64 = 200000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ip6 {
            let v = url::ssrf_check_ip(ip_map6, policy);
            if v == url::SsrfVerdict.BlockedIp { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_ip_mapped_v6", ip_map6.len, it_ip6, samples[..], sink);

    // 14. ssrf_check_ip (AWS/GCP/Azure IMDS 169.254.169.254)
    let ip_imds = "169.254.169.254";
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ip {
            let v = url::ssrf_check_ip(ip_imds, policy);
            if v == url::SsrfVerdict.BlockedIp { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_ip_imds", ip_imds.len, it_ip, samples[..], sink);

    // 15. ssrf_check_ip (public IPv6)
    let ip_pub6 = "2606:4700:4700::1111";
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_ip6 {
            let v = url::ssrf_check_ip(ip_pub6, policy);
            if v == url::SsrfVerdict.Allowed { sink += 1; }
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("ssrf_check_ip_pub_v6", ip_pub6.len, it_ip6, samples[..], sink);

    // 16. normalize_nfc (pure ASCII fast path)
    let nfc_ascii: u32[24] = [
        'a', 'p', 'i', '.', 's', 'u', 'b', '.', 'e', 'x', 'a', 'm',
        'p', 'l', 'e', '.', 'c', 'o', '.', 'u', 'k', '1', '2', '3',
    ];
    var nfc_out: u32[..256] = [];
    let it_nfc_a: i64 = 500000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_nfc_a {
            let _ = url::normalize_nfc(nfc_ascii[..], nfc_out);
            sink += nfc_out.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("normalize_nfc_ascii", 24, it_nfc_a, samples[..], sink);

    // 17. normalize_nfc (decomposed Latin + Hangul Jamo)
    let nfc_uni: u32[12] = [
        'b', 'u', 0x0308, 'c', 'h', 'e', 'r', 0x1100, 0x1161, 0x11A8, 'a', 0x0301,
    ];
    let it_nfc_u: i64 = 100000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_nfc_u {
            let _ = url::normalize_nfc(nfc_uni[..], nfc_out);
            sink += nfc_out.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("normalize_nfc_unicode", 12, it_nfc_u, samples[..], sink);

    // 18. to_ascii_domain (pure ASCII domain)
    let d_ascii = "api.sub.example.co.uk";
    var ace: u8[..256] = [];
    let it_d_a: i64 = 200000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_d_a {
            let _ = url::to_ascii_domain(d_ascii, ace);
            sink += ace.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("to_ascii_domain_ascii", d_ascii.len, it_d_a, samples[..], sink);

    // 19. to_ascii_domain (non-ASCII UTS #46 + NFC + Punycode)
    let d_idn = "B\xC3\xBCcher.example.\xE4\xB8\xAD\xE5\x9B\xBD";
    let it_d_u: i64 = 100000;
    for r in ROUNDS {
        let t0 = clock_ns();
        for _ in it_d_u {
            let _ = url::to_ascii_domain(d_idn, ace);
            sink += ace.len;
        }
        samples[r] = clock_ns() - t0;
    }
    emit_bench("to_ascii_domain_idn", d_idn.len, it_d_u, samples[..], sink);
}
