// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s

// 3-tier SSRF guard tests: SsrfPolicy, ssrf_check, ssrf_check_host, ssrf_check_ip,
// 25 dangerous ports, RFC 6761 localhost, cloud metadata hosts/IPs, private/reserved
// IPv4 & IPv6, SIIT, NAT64, 6to4, Teredo/2001::/23, IPv4-mapped/compatible, binary octets.
import std;
import url from "..";

fn test_tier1_policy_and_ports() {
    let def_pol = url::default_ssrf_policy();

    let pub_u, _ = url::parse("https://example.com/api");
    assert(url::ssrf_check(pub_u, def_pol) == url::SsrfVerdict.Allowed);

    // Invalid URL rejected
    let bad_u, _ = url::parse("://invalid");
    assert(url::ssrf_check(bad_u, def_pol) == url::SsrfVerdict.InvalidUrl);

    // https_only enforcement
    var tls_pol = url::default_ssrf_policy();
    tls_pol.https_only = true;
    let http_u, _ = url::parse("http://example.com/");
    assert(url::ssrf_check(http_u, tls_pol) == url::SsrfVerdict.SchemeNotHttps);
    assert(url::ssrf_check(pub_u, tls_pol) == url::SsrfVerdict.Allowed);

    // All 25 dangerous service ports + port 0 blocked; 80/443/8443 allowed
    assert(url::is_dangerous_service_port(0));
    assert(url::is_dangerous_service_port(-1));
    for p in url::DANGEROUS_SERVICE_PORTS {
        assert(url::is_dangerous_service_port(p));
    }
    assert(!url::is_dangerous_service_port(80));
    assert(!url::is_dangerous_service_port(443));
    assert(!url::is_dangerous_service_port(8443));

    let redis_u, _ = url::parse("http://example.com:6379/");
    assert(url::ssrf_check(redis_u, def_pol) == url::SsrfVerdict.BlockedPort);
    let port0_u, _ = url::parse("http://example.com:0/");
    assert(url::ssrf_check(port0_u, def_pol) == url::SsrfVerdict.BlockedPort);
    // Omitted port on special schemes resolves to default port (80/443), whereas non-special
    // schemes without an explicit port (-1) fail closed under default deny_local_network.
    let http_def_u, _ = url::parse("http://example.com/");
    assert(url::ssrf_check(http_def_u, def_pol) == url::SsrfVerdict.Allowed);
    let file_u, _ = url::parse("file:///etc/passwd");
    assert(url::ssrf_check(file_u, def_pol) == url::SsrfVerdict.BlockedPort);
    let gopher_u, _ = url::parse("gopher://example.com/");
    assert(url::ssrf_check(gopher_u, def_pol) == url::SsrfVerdict.BlockedPort);

    // Explicit allowed_ports / denied_ports
    var custom_pol = url::default_ssrf_policy();
    custom_pol.allowed_ports.push(8443);
    let p8443, _ = url::parse("https://example.com:8443/");
    assert(url::ssrf_check(p8443, custom_pol) == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check(pub_u, custom_pol) == url::SsrfVerdict.BlockedPort);

    var deny_pol = url::default_ssrf_policy();
    deny_pol.denied_ports.push(8443);
    assert(url::ssrf_check(p8443, deny_pol) == url::SsrfVerdict.BlockedPort);

    // deny_local_network=false still blocks cloud metadata hosts and IMDS IPs
    var local_ok = url::default_ssrf_policy();
    local_ok.deny_local_network = false;
    let lo_u, _ = url::parse("http://127.0.0.1:8080/health");
    assert(url::ssrf_check(lo_u, local_ok) == url::SsrfVerdict.Allowed);
    let imds_u, _ = url::parse("http://169.254.169.254/latest/meta-data/");
    assert(url::ssrf_check(imds_u, local_ok) == url::SsrfVerdict.BlockedIp);
    let gcp_u, _ = url::parse("http://metadata.google.internal/computeMetadata/v1/");
    assert(url::ssrf_check(gcp_u, local_ok) == url::SsrfVerdict.BlockedHost);

    // Direct ssrf_check_host / ssrf_check_ip entrypoints
    assert(url::ssrf_check_host("example.com") == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_host("localhost") == url::SsrfVerdict.BlockedHost);
    assert(url::ssrf_check_host("service.internal") == url::SsrfVerdict.BlockedHost);
    assert(url::ssrf_check_host("metadata.google.internal") == url::SsrfVerdict.BlockedHost);
    assert(url::ssrf_check_host("169.254.169.254") == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_host("0x7f.0.0.1") == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip("1.1.1.1") == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_ip("::ffff:127.0.0.1") == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip("127.0.0.1", local_ok) == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_ip("169.254.169.254", local_ok) == url::SsrfVerdict.BlockedIp);

    // Proxy and UDP amplification port helpers
    assert(url::is_forbidden_proxy_port(0));
    assert(url::is_forbidden_proxy_port(25));
    assert(url::is_forbidden_proxy_port(445));
    assert(url::is_forbidden_proxy_port(465));
    assert(url::is_forbidden_proxy_port(587));
    assert(!url::is_forbidden_proxy_port(443));
    assert(url::is_udp_amplification_port(123));
    assert(url::is_udp_amplification_port(1900));
    assert(url::is_udp_amplification_port(11211));
    assert(!url::is_udp_amplification_port(443));
}

fn test_tier2_hosts_and_non_canonical_ipv4() {
    // RFC 6761 localhost and subdomains
    assert(url::is_localhost_name("localhost"));
    assert(url::is_localhost_name("LOCALHOST."));
    assert(url::is_localhost_name("api.localhost"));
    assert(url::is_localhost_name("sub.LOCALHOST."));
    assert(!url::is_localhost_name("notlocalhost.com"));
    assert(!url::is_localhost_name("localhost.example.com"));

    // Cloud metadata domains
    assert(url::is_cloud_metadata_domain("metadata.google.internal"));
    assert(url::is_cloud_metadata_domain("METADATA.GOOGLE.INTERNAL."));
    assert(url::is_cloud_metadata_domain("sub.metadata.goog"));
    assert(url::is_cloud_metadata_domain("metadata.azure.internal"));
    assert(url::is_cloud_metadata_domain("instance-data"));
    assert(!url::is_cloud_metadata_domain("example.com"));

    // Forbidden internal domains
    assert(url::is_forbidden_internal_host("printer.local"));
    assert(url::is_forbidden_internal_host("service.internal"));
    assert(url::is_forbidden_internal_host("router.lan"));
    assert(url::is_forbidden_internal_host("intranet.corp"));
    assert(!url::is_forbidden_internal_host("example.com"));

    // Non-canonical IPv4 literals (octal, hex, uppercase 0X, dword, shorthand)
    assert(url::is_non_canonical_ipv4("0177.0.0.1"));
    assert(url::is_non_canonical_ipv4("0x7f.0.0.1"));
    assert(url::is_non_canonical_ipv4("0X7f.0.0.1"));
    assert(url::is_non_canonical_ipv4("2130706433"));
    assert(url::is_non_canonical_ipv4("127.1"));
    assert(url::is_non_canonical_ipv4("10.1"));
    assert(!url::is_non_canonical_ipv4("8.8.8.8"));
    assert(!url::is_non_canonical_ipv4("example.com"));
}

fn test_tier3_ipv4_and_imds_boundaries() {
    // Public IPv4 allowed
    assert(!url::is_private_or_reserved_ip("1.1.1.1"));
    assert(!url::is_private_or_reserved_ip("8.8.8.8"));
    assert(!url::is_private_or_reserved_ip("100.63.255.255"));
    assert(!url::is_private_or_reserved_ip("100.128.0.0"));
    assert(!url::is_private_or_reserved_ip("172.15.255.255"));
    assert(!url::is_private_or_reserved_ip("172.32.0.0"));

    // Private, loopback, CGNAT, link-local, TEST-NET, benchmark, multicast blocked
    assert(url::is_private_or_reserved_ip("0.0.0.0"));
    assert(url::is_private_or_reserved_ip("10.0.0.1"));
    assert(url::is_private_or_reserved_ip("127.0.0.1"));
    assert(url::is_private_or_reserved_ip("100.64.0.0"));
    assert(url::is_private_or_reserved_ip("100.127.255.255"));
    assert(url::is_private_or_reserved_ip("169.254.169.254"));
    assert(url::is_private_or_reserved_ip("172.16.0.1"));
    assert(url::is_private_or_reserved_ip("172.31.255.254"));
    assert(url::is_private_or_reserved_ip("192.168.1.1"));
    assert(url::is_private_or_reserved_ip("192.0.2.1"));
    assert(url::is_private_or_reserved_ip("198.18.0.1"));
    assert(url::is_private_or_reserved_ip("198.51.100.1"));
    assert(url::is_private_or_reserved_ip("203.0.113.1"));
    assert(url::is_private_or_reserved_ip("224.0.0.1"));
    assert(url::is_private_or_reserved_ip("255.255.255.255"));

    // Flexible non-canonical representations of private/IMDS IPs
    assert(url::is_private_or_reserved_ip("0x7f.0.0.1"));
    assert(url::is_private_or_reserved_ip("0177.0.0.1"));
    assert(url::is_private_or_reserved_ip("2130706433"));
    assert(url::is_private_or_reserved_ip("2852039166")); // 169.254.169.254

    // Cloud metadata IPs (AWS/GCP/Azure 169.254.169.254, Alibaba 100.100.100.200, AWS IPv6)
    assert(url::is_cloud_metadata_or_reserved_ip("169.254.169.254"));
    assert(url::is_cloud_metadata_or_reserved_ip("100.100.100.200"));
    assert(url::is_cloud_metadata_or_reserved_ip("fd00:ec2::254"));
    assert(url::is_cloud_metadata_or_reserved_ip("[FD00:EC2::254]"));
    assert(!url::is_cloud_metadata_or_reserved_ip("1.1.1.1"));
    assert(!url::is_cloud_metadata_or_reserved_ip("127.0.0.1"));
}

fn test_tier3_ipv6_tunnels_and_binary_octets() {
    // Public IPv6 including 00fc::1, 00ff::1, 2001:200::1 (outside 2001::/23), public mapped/NAT64/6to4
    assert(!url::is_private_or_reserved_ip("2606:4700:4700::1111"));
    assert(!url::is_private_or_reserved_ip("00fc::1"));
    assert(!url::is_private_or_reserved_ip("00ff::1"));
    assert(!url::is_private_or_reserved_ip("2001:200::1"));
    assert(!url::is_private_or_reserved_ip("::ffff:8.8.8.8"));
    assert(!url::is_private_or_reserved_ip("64:ff9b::8.8.8.8"));
    assert(!url::is_private_or_reserved_ip("2002:808:808::1"));

    // Reserved, local, ZoneID, RFC 6890 2001::/23 (Teredo/ORCHIDv2), IPv4-mapped, SIIT, NAT64, 6to4, IPv4-compat
    assert(url::is_private_or_reserved_ip("::"));
    assert(url::is_private_or_reserved_ip("::1"));
    assert(url::is_private_or_reserved_ip("[::1]"));
    assert(url::is_private_or_reserved_ip("0:0:0:0:0:0:0:1"));
    assert(url::is_private_or_reserved_ip("fc00::1"));
    assert(url::is_private_or_reserved_ip("fd12:3456::1"));
    assert(url::is_private_or_reserved_ip("fe80::1"));
    assert(url::is_private_or_reserved_ip("fe80::1%eth0"));
    assert(url::is_private_or_reserved_ip("ff02::1"));
    assert(url::is_private_or_reserved_ip("2001:db8::1"));
    assert(url::is_private_or_reserved_ip("2001:20::1"));
    assert(url::is_private_or_reserved_ip("2001:2f::1"));
    assert(url::is_private_or_reserved_ip("2001:30::1")); // Inside RFC 6890 2001::/23
    assert(url::is_private_or_reserved_ip("::ffff:127.0.0.1"));
    assert(url::is_private_or_reserved_ip("::FFFF:7F00:0001"));
    assert(url::is_private_or_reserved_ip("::ffff:169.254.169.254"));
    assert(url::is_private_or_reserved_ip("::ffff:0:127.0.0.1")); // SIIT
    assert(url::is_private_or_reserved_ip("64:ff9b::127.0.0.1")); // NAT64 RFC 6052
    assert(url::is_private_or_reserved_ip("64:ff9b:1::169.254.169.254")); // NAT64 local RFC 8215
    assert(url::is_private_or_reserved_ip("64:ff9b:1::8.8.8.8"));
    assert(url::is_private_or_reserved_ip("2002:a00::1")); // 6to4 -> 10.0.0.0
    assert(url::is_private_or_reserved_ip("2002:7f00:1::1")); // 6to4 -> 127.0.0.1
    assert(url::is_private_or_reserved_ip("2002::1")); // 6to4 -> 0.0.0.0
    assert(url::is_private_or_reserved_ip("::169.254.169.254")); // IPv4-compatible
    assert(url::is_private_or_reserved_ip("::a9fe:a9fe"));

    // Fail closed past 256 bytes
    var over_ip: u8[..300] = [];
    for _ in 270 {
        over_ip.push('1');
    }
    assert(url::is_private_or_reserved_ip(over_ip[..]));
    assert(url::is_cloud_metadata_or_reserved_ip(over_ip[..]));

    // Resolved IP literal validator
    assert(url::is_valid_resolved_ip_literal("1.1.1.1"));
    assert(url::is_valid_resolved_ip_literal("[2606:4700:4700::1111]"));
    assert(url::is_valid_resolved_ip_literal("fe80::1%eth0"));
    assert(!url::is_valid_resolved_ip_literal("not-an-ip"));
    assert(!url::is_valid_resolved_ip_literal(""));

    // Binary octet & IpAddr APIs
    let pub4, _ = url::parse_ip_addr("93.184.216.34");
    let priv4, _ = url::parse_ip_addr("10.0.0.1");
    let pub6, _ = url::parse_ip_addr("2606:2800:220:1:248:1893:25c8:1946");
    let mapped_lo, _ = url::parse_ip_addr("::ffff:127.0.0.1");
    let siit_ip, _ = url::parse_ip_addr("::ffff:0:127.0.0.1");
    let nat64_pub, _ = url::parse_ip_addr("64:ff9b::8.8.8.8");
    let nat64_priv, _ = url::parse_ip_addr("64:ff9b::10.0.0.1");
    let unknown_ip = url::IpAddr { .. };

    assert(url::ssrf_check_ip(pub4) == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_ip(priv4) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip(pub6) == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_ip(mapped_lo) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip(siit_ip) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip(nat64_pub) == url::SsrfVerdict.Allowed);
    assert(url::ssrf_check_ip(nat64_priv) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_ip(unknown_ip) == url::SsrfVerdict.BlockedIp);
}

fn main() {
    test_tier1_policy_and_ports();
    test_tier2_hosts_and_non_canonical_ipv4();
    test_tier3_ipv4_and_imds_boundaries();
    test_tier3_ipv6_tunnels_and_binary_octets();

    // CHECK: ssrf_ok=true
    print("ssrf_ok=true\n");
}
