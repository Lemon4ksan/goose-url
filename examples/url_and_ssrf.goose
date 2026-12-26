// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Runnable example showing WHATWG URL parsing, IDNA, PSL eTLD+1, and 3-tier SSRF checks.
import std;
import url from "..";

fn main() {
    let parsed, err = url::parse("HTTPS://B\xC3\xBCcher.Example.CO.UK:443/a/b/../c?lang=en#top");
    assert(url::is_ok(err) && parsed.valid);
    print("href: ", url::serialize(parsed), "\n");
    print("hostname: ", url::hostname(parsed), "\n");
    print("pathname: ", url::pathname(parsed), "\n");

    var etld: u8[..256] = [];
    url::extract_etld_plus_one("sub.tenant.example.co.uk", etld);
    assert(etld[..] == "example.co.uk");
    print("etld+1: ", etld[..], "\n");

    let policy = url::default_ssrf_policy();
    let imds, imds_err = url::parse("http://169.254.169.254/latest/meta-data/");
    assert(url::is_ok(imds_err));
    assert(url::ssrf_check(imds, policy) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_host("metadata.google.internal") == url::SsrfVerdict.BlockedHost);
    assert(url::ssrf_check_ip("::ffff:127.0.0.1") == url::SsrfVerdict.BlockedIp);
    assert(url::is_dangerous_service_port(6379));
    print("ssrf_blocked: true\n");
}
