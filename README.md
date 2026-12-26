# goose-url

[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-url/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-url/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-url?style=flat-square)](https://github.com/Lemon4ksan/goose-url/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![Goose](https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square)](https://github.com/aardappel/goose)

`goose-url` is a standalone, 100% pure-Goose Sans-IO WHATWG URL, IDNA / UTS #46,
Unicode NFC, Mozilla Public Suffix List (PSL) DAFSA, IPv4/IPv6/CIDR, and 3-tier
SSRF guard library for the [Goose programming language](https://github.com/aardappel/goose).

It carries zero HTTP, TLS, socket, C-shim, or external package dependencies,
uses fixed-capacity stack buffers (`u8[..N]`) and borrowed slices
(`const u8[:]`), compiles with 0 data stacks across all shipping `url/*.goose`
modules, and elides 100% of bounds checks (`0 kept BCE`).

## Quick start

### Parse, normalize, serialize, and inspect URLs, IDNA, and PSL

```goose
import std;
import url from "github.com/Lemon4ksan/goose-url@v0.1.0";

fn main() {
    let parsed, err = url::parse("HTTPS://B\xC3\xBCcher.Example.CO.UK:443/a/b/../c?lang=en#top");
    guard url::is_ok(err) else { return; }

    print("href: ", url::serialize(parsed), "\n");
    print("host: ", url::hostname(parsed), "\n");
    print("path: ", url::pathname(parsed), "\n");

    var etld: u8[..256] = [];
    url::extract_etld_plus_one("sub.tenant.example.co.uk", etld);
    assert(url::is_public_suffix("s3.amazonaws.com"));
    print("eTLD+1: ", etld[..], "\n");
}
```

### 3-tier SSRF protection

```goose
import std;
import url from "github.com/Lemon4ksan/goose-url@v0.1.0";

fn main() {
    let policy = url::default_ssrf_policy();
    let target, err = url::parse("http://169.254.169.254/latest/meta-data/");
    guard url::is_ok(err) else { return; }

    assert(url::ssrf_check(target, policy) == url::SsrfVerdict.BlockedIp);
    assert(url::ssrf_check_host("metadata.google.internal") == url::SsrfVerdict.BlockedHost);
    assert(url::ssrf_check_ip("::ffff:127.0.0.1") == url::SsrfVerdict.BlockedIp);
    assert(url::is_cloud_metadata_or_reserved_ip("fd00:ec2::254"));
    assert(url::is_dangerous_service_port(6379));
}
```

See [`examples/url_and_ssrf.goose`](examples/url_and_ssrf.goose) for a runnable
end-to-end example.

## Module map

| Module | Namespace | Contents |
| :--- | :--- | :--- |
| [`url.goose`](url.goose) | `url` | Package umbrella entrypoint |
| [`url/types.goose`](url/types.goose) | `url` | `Url`, `UrlView`, `Origin`, `ParseError`, `parse`, `parse_with_base`, `serialize`, target URI normalization |
| [`url/parser.goose`](url/parser.goose) | `url` | WHATWG URL state machine, relative resolution, `parse_view` |
| [`url/ip.goose`](url/ip.goose) | `url` | IPv4/IPv6 parsers, RFC 5952 compression, RFC 6874 ZoneID, CIDR, HTTP `Host` |
| [`url/idna.goose`](url/idna.goose) | `url` | `to_ascii_domain`, UTS #46 folding, RFC 3492 Punycode encode/decode and strict ACE validation |
| [`url/nfc.goose`](url/nfc.goose) | `url` | `normalize_nfc`, Unicode UAX #15 NFC tables, Hangul Jamo, UTS #46 multi-scalar maps |
| [`url/psl_dafsa.goose`](url/psl_dafsa.goose) | `url` | 57,142-byte Mozilla PSL DAFSA (ICANN + Private) and O(L) interpreter |
| [`url/origin.goose`](url/origin.goose) | `url` | `origin`, `is_same_origin`, `serialize_origin`, `blob:` inheritance, `extract_etld_plus_one`, `is_public_suffix` |
| [`url/path.goose`](url/path.goose) | `url` | `percent_decode`, `normalize_path`, `parse_endpoint`, `resolve_endpoint`, `is_file` |
| [`url/query.goose`](url/query.goose) | `url` | `get_query_param`, `has_query_param`, fragment isolation, form URL-encoding |
| [`url/ssrf.goose`](url/ssrf.goose) | `url` | `SsrfPolicy`, `ssrf_check`, `ssrf_check_host`, `ssrf_check_ip`, 3-tier IP/host/port guards |
| [`url/ssrf_internal.goose`](url/ssrf_internal.goose) | `url_internal` | Flexible IPv4/IPv6/SIIT/NAT64/6to4/IMDS internal matchers |
| [`url/bytes_internal.goose`](url/bytes_internal.goose) | `url_internal` | Pure-Goose SWAR byte, UTF-8, integer, and bounded buffer helpers |

## Performance

Measured on AMD Ryzen 5 5500U with Radeon Graphics, Windows 10 (10.0.19045),
`goose v2026.6-56-g5050acc1` with `gcc 16.2.0 -O2` (pure Goose, 0 C shims).
Median of 9 rounds via `just bench` (`bench/bench_url.goose`):

| Workload | Input | Median latency | Throughput |
| :--- | ---: | ---: | ---: |
| `url::parse` (HTTPS simple) | 40 B | 173.1 ns/op | 5.78M ops/s (231.0 MB/s) |
| `url::parse` (complex query/dots/userinfo) | 97 B | 493.2 ns/op | 2.03M ops/s (196.6 MB/s) |
| `url::parse_with_base` (relative) | 33 B | 308.4 ns/op | 3.24M ops/s (106.9 MB/s) |
| `url::parse` (RFC 5952 IPv6) | 60 B | 291.1 ns/op | 3.44M ops/s (206.1 MB/s) |
| `url::parse` (IDNA Unicode) | 38 B | 1,007.7 ns/op | 0.99M ops/s (37.7 MB/s) |
| `url::parse_view` (zero-copy HTTPS) | 61 B | 56.0 ns/op | 17.83M ops/s (1,087.5 MB/s) |
| `url::extract_etld_plus_one` (PSL DAFSA) | 24 B | 860.2 ns/op | 1.16M ops/s (27.8 MB/s) |
| `url::is_public_suffix` (`s3.amazonaws.com`) | 16 B | 238.0 ns/op | 4.20M ops/s (67.2 MB/s) |
| `url::get_query_param` (6 params + `#frag`) | 86 B | 86.4 ns/op | 11.57M ops/s (995.0 MB/s) |
| `url::normalize_path` (dot-segments) | 38 B | 88.8 ns/op | 11.25M ops/s (427.5 MB/s) |
| `url::ssrf_check` (public HTTPS URL) | 40 B | 10.8 ns/op | 92.40M ops/s (3,695.9 MB/s) |
| `url::ssrf_check_ip` (public IPv4) | 13 B | 31.6 ns/op | 31.62M ops/s (411.0 MB/s) |
| `url::ssrf_check_ip` (private RFC 1918 IPv4) | 9 B | 25.5 ns/op | 39.16M ops/s (352.4 MB/s) |
| `url::ssrf_check_ip` (IMDS `169.254.169.254`) | 15 B | 31.5 ns/op | 31.71M ops/s (475.7 MB/s) |
| `url::ssrf_check_ip` (`::ffff:127.0.0.1`) | 16 B | 68.5 ns/op | 14.58M ops/s (233.2 MB/s) |
| `url::ssrf_check_ip` (public IPv6) | 20 B | 71.6 ns/op | 13.96M ops/s (279.2 MB/s) |
| `url::normalize_nfc` (ASCII fast path) | 24 scalars | 16.8 ns/op | 59.34M ops/s (1,424.2 MB/s) |
| `url::normalize_nfc` (Latin + Hangul) | 12 scalars | 232.8 ns/op | 4.29M ops/s (51.5 MB/s) |
| `url::to_ascii_domain` (ASCII domain) | 21 B | 94.3 ns/op | 10.60M ops/s (222.6 MB/s) |
| `url::to_ascii_domain` (UTS #46 + NFC + IDN) | 22 B | 723.6 ns/op | 1.38M ops/s (30.4 MB/s) |

Compiler guarantees verified across the full test suite:

- Bounds-check elimination (`goose check --stats --bce-lines`): 21,553/21,553
  checks elided (17,188 index + 4,365 slice), 0 kept across all shipping
  `url/*.goose` modules.
- Data stacks (`goose check --stacks`): 0 data stacks (`0 regions`) across
  `url.goose` and all shipping `url/*.goose` functions.
- Complexity and smells (`goose-lit gate . 25`, `goose-lit sloc . --smells`):
  388 functions scanned, 0 panic hazards, 0 violations, 0 compiler smells.

Reproduce locally:

```bash
just bench
```

## Checks and tests

```bash
just check         # goose check + goose-lit check .
just test          # check + zero-BCE + goose-lit tests + G-CRAP <= 25.0
just bce-check     # verify 0 kept bounds checks across shipping modules
just bench         # build -O2 and run bench/bench_url.goose
just fmt-check     # goose format --check .
just license-check # python tools/licensing.py --check
just lint          # ruff check tools/
```

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md)
- [`SECURITY.md`](SECURITY.md)
- [`AGENTS.md`](AGENTS.md)

## License

Apache License 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
