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
(`const u8[:]`), and compiles with 0 kept bounds checks across shipping modules.

## Quick start

### Parse, normalize, serialize, and inspect URLs, IDNA, and PSL eTLD+1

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
| [`url/origin.goose`](url/origin.goose) | `url` | `origin`, `is_same_origin`, `serialize_origin`, `blob:` inheritance, `extract_etld_plus_one` |
| [`url/path.goose`](url/path.goose) | `url` | `percent_decode`, `normalize_path`, `parse_endpoint`, `resolve_endpoint`, `is_file` |
| [`url/query.goose`](url/query.goose) | `url` | `get_query_param`, `has_query_param`, fragment isolation, form URL-encoding |
| [`url/ssrf.goose`](url/ssrf.goose) | `url` | `SsrfPolicy`, `ssrf_check`, `ssrf_check_host`, `ssrf_check_ip`, 3-tier IP/host/port guards |
| [`url/ssrf_internal.goose`](url/ssrf_internal.goose) | `url_internal` | Flexible IPv4/IPv6/SIIT/NAT64/6to4/IMDS internal matchers |
| [`url/bytes_internal.goose`](url/bytes_internal.goose) | `url_internal` | Pure-Goose SWAR byte, UTF-8, integer, and bounded buffer helpers |

## Checks and tests

```bash
just check         # goose check + goose-lit check .
just test          # check + zero-BCE + goose-lit tests + G-CRAP <= 25.0
just bce-check     # verify 0 kept bounds checks across shipping modules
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
