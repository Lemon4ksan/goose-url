#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Zero-BCE (bounds-check elimination) gate for shipping goose-url modules."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

BCE_LINE_RE = re.compile(r"^bce-line:\s+(.+?):(\d+):\s+\d+\s+elided,\s+(\d+)\s+kept\s*$")


def normalize_rel(repo: Path, raw_path: str) -> str:
    norm = raw_path.strip().replace("\\", "/")
    if not norm:
        return ""
    repo_posix = repo.resolve().as_posix().rstrip("/") + "/"
    if os.name == "nt":
        if norm.lower().startswith(repo_posix.lower()):
            return norm[len(repo_posix) :]
    elif norm.startswith(repo_posix):
        return norm[len(repo_posix) :]
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_shipping_file(rel: str) -> bool:
    if not rel.endswith(".goose"):
        return False
    return rel == "url.goose" or rel.startswith("url/")


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify 0 kept bounds checks in shipping code.")
    ap.add_argument("targets", nargs="*", help="Goose entrypoints to check.")
    args = ap.parse_args()

    repo = Path(__file__).resolve().parent.parent
    targets = list(args.targets)
    if not targets:
        targets = [p.relative_to(repo).as_posix() for p in sorted((repo / "tests").glob("*.goose"))]
        targets.insert(0, "examples/url_and_ssrf.goose")
        targets.insert(0, "url.goose")

    hits: dict[tuple[str, int], int] = {}
    for target in targets:
        res = subprocess.run(
            ["goose", "check", "--bce-lines", target],
            cwd=repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        out = "\n".join(part for part in (res.stdout, res.stderr) if part)
        if res.returncode != 0:
            print(f"[ZERO-BCE ERROR] goose check failed for {target} (exit {res.returncode}):")
            print(out.strip())
            return 1
        for line in out.splitlines():
            m = BCE_LINE_RE.match(line.strip())
            if not m:
                continue
            kept = int(m.group(3))
            if kept <= 0:
                continue
            rel = normalize_rel(repo, m.group(1))
            if not is_shipping_file(rel):
                continue
            key = (rel, int(m.group(2)))
            hits[key] = hits.get(key, 0) + kept

    if hits:
        for (rel, lineno), kept in sorted(hits.items()):
            print(f"  {rel}:{lineno}: {kept} kept")
        print(f"[ZERO-BCE REJECTED] {sum(hits.values())} kept bounds check(s) in shipping code.")
        return 1

    print(f"[ZERO-BCE PASSED] 0 kept bounds checks across {len(targets)} target(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
