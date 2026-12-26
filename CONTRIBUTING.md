# Contributing to goose-url

This document covers architectural invariants, repository layout, and testing
workflows for `goose-url`.

## Architectural invariants

`goose-url` is a pure-Goose Sans-IO URL, IDNA, Unicode NFC, PSL DAFSA, IP/CIDR,
and SSRF library for [Goose](https://github.com/aardappel/goose). Contributions
must follow five rules:

1. Stay 100% pure Goose (`std`-only). Do not add C shims, `extern fn`
   declarations, socket/OS calls, or external Goose package dependencies.
2. Do not use dynamic heap allocations (`[>..]`) in shipping modules under
   `url/`. Use bounded stack arrays (`u8[..N]`, `u32[..N]`, `i32[..N]`) and
   borrowed byte slices (`const u8[:]`).
3. Never panic or truncate silently on untrusted input. Return explicit
   `ParseError`, `SsrfVerdict`, or `(result, bool)` status values, and roll
   back caller buffers transactionally on overflow.
4. Keep shipping modules at 0 kept bounds checks under `goose check --bce-lines`
   and below the G-CRAP ceiling of `25.0`.
5. Do not declare global UFCS extensions (`fn ::...`) so downstream packages
   (`goose-wing`, `anser`, `pinion`, `goose-core`) can import `goose-url`
   without symbol collisions.

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`.
- `goose-lit` `v0.1.0+` on `PATH`.
- Python `3.12+` for `tools/licensing.py` and `tools/check_zero_bce.py`.
- `ruff` for linting Python files in `tools/`.
- `just` (optional) for running recipes from [`Justfile`](Justfile).

## Repository layout

```text
goose-url/
├── url.goose                # Umbrella entrypoint (namespace url)
├── url.build                # Package build sidecar (pure Goose, zero C shims)
├── url/                     # Pure-Goose Sans-IO implementation modules
│   ├── bytes_internal.goose # Self-contained SWAR byte/UTF-8/math helpers
│   ├── types.goose          # Url, UrlView, Origin, ParseError, parse, serialize
│   ├── ip.goose             # IPv4, IPv6 RFC 5952, ZoneID RFC 6874, CIDR, Host
│   ├── nfc.goose            # Unicode UAX #15 NFC tables and normalize_nfc
│   ├── idna.goose           # to_ascii_domain and RFC 3492 Punycode codec
│   ├── psl_dafsa.goose      # Full Mozilla PSL compiled DAFSA + O(L) interpreter
│   ├── origin.goose         # RFC 6454 origin model and extract_etld_plus_one
│   ├── path.goose           # percent_decode, normalize_path, parse_endpoint
│   ├── parser.goose         # WHATWG URL parser and zero-copy parse_view
│   ├── query.goose          # get_query_param, fragment isolation, form codec
│   ├── ssrf_internal.goose  # Internal flexible IPv4/IPv6/tunnel classifiers
│   └── ssrf.goose           # SsrfPolicy, ssrf_check, ssrf_check_host, ssrf_check_ip
├── examples/                # Runnable standalone example
├── tests/                   # Goose LIT verification suites
└── tools/                   # SPDX checker, zero-BCE gate, Windows CC wrappers
```

## Development and testing workflow

```bash
just fmt            # Format all .goose files in place
just fmt-check      # Verify Goose formatting without modifying files
just license-check  # Verify Apache-2.0 SPDX headers across tracked files
just lint           # Ruff lint tools/
just check          # Typecheck package, example, and tests
just bce-check      # Verify 0 kept bounds checks in shipping code
just test           # Full check + zero-BCE + LIT suite + G-CRAP gate (<= 25.0)
```

## Pull request checklist

- [ ] `just check`, `just test`, and `just bce-check` pass with 0 kept BCE.
- [ ] `just fmt-check`, `just license-check`, and `just lint` pass.
- [ ] Zero C shims, zero `extern fn`, zero external Goose imports, zero `[>..]`
      in shipping `url/*.goose` modules.
- [ ] Every bugfix or spec edge case includes a regression test in `tests/`.
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `refactor:`,
      `perf:`, `test:`, `docs:`, `chore:`).
