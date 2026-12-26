# Security policy

## Supported versions

`goose-url` is in alpha (`0.x`). Security fixes apply to the `main` branch and
the latest tagged release in `version.txt`.

## Reporting a vulnerability

Do not open public GitHub issues or pull requests for suspected vulnerabilities.
Report security bugs through [GitHub Private Vulnerability
Reporting](https://github.com/Lemon4ksan/goose-url/security/advisories/new).

Include the following details in your report:

- Affected subsystem and source file path (for example, `url/parser.goose`,
  `url/idna.goose`, `url/psl_dafsa.goose`, or `url/ssrf.goose`).
- A reproduction test case written in Goose or raw input bytes that triggers
  the bug.
- The impact class: URL parser authority confusion or host/path desync, IDNA or
  Unicode normalization bypass, Public Suffix List eTLD+1 misclassification,
  SSRF IPv4/IPv6/tunnel filter bypass, or unbounded loop / panic on untrusted
  input.

Reports receive an initial triage response within 7 days. Once a fix is verified
on `main`, an advisory is published upon release.

## Scope

The security boundary covers untrusted URL, hostname, IP literal, query string,
and origin inputs across:

- WHATWG URL parsing, normalization, relative resolution, and `UrlView` zero-copy
  slicing (`url/types.goose`, `url/parser.goose`, `url/path.goose`).
- IPv4, IPv6 (RFC 4291 / RFC 5952), ZoneID (RFC 6874), CIDR, and HTTP `Host`
  validation (`url/ip.goose`).
- Unicode NFC (UAX #15), UTS #46 case folding, and RFC 3492 Punycode label
  encoding and roundtrip validation (`url/nfc.goose`, `url/idna.goose`).
- Mozilla Public Suffix List DAFSA matching and RFC 6454 origin isolation
  (`url/psl_dafsa.goose`, `url/origin.goose`).
- Query parameter lookup, fragment isolation, and form URL-encoding
  (`url/query.goose`).
- 3-tier SSRF classification covering RFC 6761 localhost, private/reserved IPv4
  and IPv6 ranges, IPv4-mapped/SIIT/NAT64/6to4/Teredo/ORCHIDv2 forms,
  non-canonical IPv4 literals, cloud metadata endpoints, and the 25 blocked
  internal service ports (`url/ssrf.goose`, `url/ssrf_internal.goose`).

## Out of scope

- Exhaustion of fixed compile-time buffer capacities (`u8[..N]`) when the parser
  returns an explicit error status (`ParseError.InputTooLong`,
  `ParseError.PathTooDeep`, or `false`) without panicking or truncating
  silently.
- DNS resolution or socket-level TOCTOU / DNS rebinding enforcement, which
  belongs to callers that resolve hostnames and pass resolved IP literals to
  `goose-url`'s SSRF classifiers.
