# Agent notes for goose-url

Standalone pure-Goose Sans-IO package extracted from `goose-wing` (`core/url/*`
and `security/{ssrf,policy_internal}.goose`). Zero HTTP/TLS/socket/C-shim
dependencies.

## Layout and build config

- `url.goose` (`namespace url;`): umbrella entrypoint importing
  `url/{bytes_internal,types,ip,nfc,idna,path,psl_dafsa,origin,parser,query,ssrf_internal,ssrf}`.
- `url.build`: `exclude = ["scratch", "vendor", "tools", "bench", "examples", "tests"];`.
- `.litconfig`: `ceiling = 25.0`, `bce = true`, `exclude = vendor/, tools/, examples/, .gemini/`.
- `tools/licensing.py`, `tools/check_zero_bce.py`, `tools/gcc_noavx.cmd`,
  `tools/cc_windows.cmd`.

## Package invariants

- Keep `url.goose` and `url/*.goose` strictly `std`-only: no C shims, no
  `extern fn`, no external Goose package imports, no OS/socket I/O, and no
  `[>..]` heap allocations in shipping modules.
- Do not add global UFCS extensions (`fn ::...`) to avoid collisions with
  downstream packages (`goose-wing`, `anser`, `pinion`, `goose-core`).
- Keep public symbols in `namespace url;` free of `url_` / `_url` stutter, and
  keep internal byte/math/SSRF helpers in `namespace url_internal;`.
- Maintain 0 kept bounds checks across all shipping `url/*.goose` files under
  `goose check --bce-lines` and G-CRAP `<= 25.0`.
- Do not hand-edit generated static tables (`UNICODE_*` in `url/nfc.goose`,
  `PSL_DAFSA_GRAPH` in `url/psl_dafsa.goose`).

## Verification commands

- Local formatting, licensing, and Python linting:
  - `just fmt` / `just fmt-check` (`goose format --check .`)
  - `just license-check` (`python tools/licensing.py --check`)
  - `just lint` (`ruff check tools/`)
- Goose typecheck, BCE, LIT tests, and G-CRAP gate (locally or via `laptop-run`
  from `D:\GooseProjects\goose-url`):
  - `just check`
  - `just bce-check`
  - `just test`
  - `goose check --bce-lines url.goose`

## Traps

- `tests/*.goose` are self-contained LIT tests using `// RUN: goose %s | %FileCheck %s`
  with direct `assert(...)` checks and zero external package imports so they
  run offline on every platform and abort immediately on any failed assertion.
- `new_opaque_origin()` uses one monotonic `u64` counter (`g_opaque_nonce_counter`)
  so distinct opaque origins (`data:`, `file:`) never compare equal per RFC 6454
  / WHATWG URL §7.1.
