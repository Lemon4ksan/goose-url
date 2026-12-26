# Task runner for goose-url

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

default:
    @just --list --unsorted

# Format all Goose source files in place
fmt:
    goose format .

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check .

# Check Apache-2.0 SPDX license headers across tracked source files
license-check:
    python tools/licensing.py --check

# Apply missing Apache-2.0 SPDX license headers
license-fix:
    python tools/licensing.py --fix

# Lint Python tooling with Ruff
lint:
    ruff check tools/

# Enforce hard 0-BCE (bounds-check elimination) gate across shipping modules
bce-check:
    python tools/check_zero_bce.py

# Typecheck package, example, and tests
check:
    goose check --stacks --stats url.goose
    goose check --stacks examples/url_and_ssrf.goose
    goose-lit check .

# Run full LIT suite, zero-BCE gate, and G-CRAP complexity gate
test: check bce-check
    goose-lit tests
    goose-lit gate . 25
    goose-lit crap . --threshold 25.0

# Run -O2 compiled benchmark suite
[windows]
bench:
    New-Item -ItemType Directory -Force -Path bin | Out-Null
    $env:GOOSE_CC = (Resolve-Path tools/gcc_noavx.cmd).Path; goose build -O2 -o bin/bench_url.exe bench/bench_url.goose; ./bin/bench_url.exe

[unix]
bench:
    mkdir -p bin
    goose build -O2 -o bin/bench_url bench/bench_url.goose && ./bin/bench_url
