#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import argparse
from pathlib import Path


def prune(dir_path: Path, pattern: str, keep: int):
    files = sorted(dir_path.glob(pattern), key=lambda p: p.name, reverse=True)
    for p in files[keep:]:
        p.unlink()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--keep", type=int, default=30)
    args = ap.parse_args()

    d = Path(args.dir)
    if not d.is_dir():
        raise SystemExit(f"{d} is not a directory")

    prune(d, "bench-*.json", args.keep)
    prune(d, "bench-*.md", args.keep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
