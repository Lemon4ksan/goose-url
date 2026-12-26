# Architecture

`goose-url` is a pure-Goose, Sans-IO library for WHATWG URL parsing, IDNA /
UTS #46 domain normalization, Unicode NFC normalization, Mozilla Public Suffix
List (PSL) DAFSA lookup, IPv4/IPv6/CIDR parsing, and 3-tier SSRF protection.

It has zero external Goose dependencies, zero C shims, zero OS or network I/O,
and zero dynamic heap allocations (`[>..]`) in shipping modules.

## Layer map

```text
url.goose (namespace url)
├── url/bytes_internal.goose   (namespace url_internal: std-only helpers)
├── url/types.goose            (Url, UrlView, Origin, ParseError, parse, serialize)
├── url/ip.goose               (IPv4/IPv6/RFC 5952/RFC 6874/CIDR/HTTP Host)
├── url/nfc.goose              (UAX #15 CCC/NFD/NFC tables + Hangul + normalize_nfc)
├── url/idna.goose             (to_ascii_domain + RFC 3492 Punycode encode/validate)
├── url/psl_dafsa.goose        (57,142-byte Mozilla PSL DAFSA + O(L) interpreter)
├── url/origin.goose           (RFC 6454 origin/is_same_origin, extract_etld_plus_one, is_public_suffix)
├── url/path.goose             (percent_decode, normalize_path, parse_endpoint)
├── url/parser.goose           (WHATWG URL parser + zero-copy parse_view scanner)
├── url/query.goose            (get_query_param, has_query_param, form URL-encoding)
├── url/ssrf_internal.goose    (namespace url_internal: flexible v4/v6/tunnel helpers)
└── url/ssrf.goose             (SsrfPolicy, ssrf_check, ssrf_check_host, ssrf_check_ip)
```

## Core data representations

- **`Url`** (`url/types.goose`): Stores a single canonical `u8[..2048]` `href`
  buffer with compact `i32` component offsets (`scheme_end`, `username_*`,
  `password_*`, `host_*`, `port_*`, `pathname_*`, `search_*`, `hash_*`).
  Accessors and `url::serialize` return zero-copy `const u8[:]` slices into
  `href` with no substring allocations.
- **`UrlView`** (`url/types.goose`, `url/parser.goose`): Non-owning zero-copy
  view holding `const u8[:]` slices directly into caller-owned input of
  arbitrary length (no 2048-byte limit). Rejects unencoded C0/DEL controls,
  spaces, non-canonical IPv4 literals, malformed IPv6 brackets, and special
  scheme backslashes.
- **`Origin`** (`url/types.goose`, `url/origin.goose`): Models RFC 6454 /
  WHATWG URL §7.1 `Tuple` (`scheme`, `host`, `port`) and `Opaque` (monotonic
  `u64` nonce) origins. Strips IPv6 ZoneIDs on tuple and `blob:` origins and
  inherits embedded tuple origins for `blob:` URLs.
- **`IpAddr` & `IpCidr`** (`url/ip.goose`): Fixed 16-byte network-order IP
  storage with `IpFamily` (`Unknown`, `V4`, `V6`). Normalizes IPv4-mapped IPv6
  (`::ffff:0:0/96`) during equality and CIDR containment checks.

## Static tables and bounded algorithms

- **Unicode NFC (`url/nfc.goose`)**: Embeds sorted binary-search `.rodata`
  tables (`UTS46_MULTI_MAPS` 17 entries, `UNICODE_CCC_TABLE` 922 entries,
  `UNICODE_NFD_TABLE` 2,061 entries, `UNICODE_NFC_TABLE` 941 entries) plus
  algorithmic Hangul decomposition and composition (`U+AC00..U+D7A3`). Uses a
  fixed 16-entry iterative stack capped at 64 steps (zero recursion).
- **Mozilla PSL DAFSA (`url/psl_dafsa.goose`)**: Embeds the 57,142-byte
  Chromium/libpsl DAFSA covering both ICANN and Private sections. The bytecode
  interpreter evaluates candidate suffixes in O(L) time with zero allocations,
  honoring exact, wildcard (`*.`), and exception (`!`) rules.
- **3-tier SSRF guard (`url/ssrf.goose`, `url/ssrf_internal.goose`)**:
  - Tier 1 (Policy & URL gate): `SsrfPolicy`, `ssrf_check`, HTTPS enforcement,
    custom port allow/deny lists, and 25 `DANGEROUS_SERVICE_PORTS`.
  - Tier 2 (Host & domain gate): `ssrf_check_host`, RFC 6761 `localhost` /
    `*.localhost`, internal suffixes (`.local`, `.internal`, `.lan`, `.corp`),
    cloud metadata domains (`metadata.google.internal`, `metadata.goog`,
    `metadata.azure.internal`, `instance-data`), and non-canonical IPv4 literal
    detection (hex `0x`/`0X`, octal, dword, shorthand).
  - Tier 3 (IPv4 & IPv6 network gate): `ssrf_check_ip`, RFC 1918, loopback,
    link-local / AWS IMDS `169.254.0.0/16`, Alibaba IMDS `100.100.100.200`,
    CGNAT `100.64.0.0/10`, TEST-NETs, benchmarking `198.18.0.0/15`,
    multicast/reserved `>= 224.0.0.0`, IPv6 `::/96`, ULA `fc00::/7`, link-local
    `fe80::/10`, site-local `fec0::/10`, multicast `ff00::/8`, discard
    `100::/64`, AWS IPv6 IMDS `fd00:ec2::254`, IPv4-mapped `::ffff:0:0/96`,
    SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`,
    IETF/Teredo/ORCHIDv2 `2001::/23`, docs `2001:db8::/32`, and 6to4 `2002::/16`.

## Safety and namespace hygiene

- Public API lives in `namespace url;` with zero `_url` / `url_` name stutter.
- Internal helpers live in `namespace url_internal;` so they never collide with
  downstream packages.
- Zero global `fn ::...` UFCS functions are declared; receiver-namespace UFCS
  still works naturally on `Url`, `UrlView`, `Origin`, `IpAddr`, `IpCidr`, and
  `SsrfPolicy`.
- All shipping modules are verified with `goose check --bce-lines` (0 kept
  bounds checks) and `goose-lit crap . --threshold 25.0`.
