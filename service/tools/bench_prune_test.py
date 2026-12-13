#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import tempfile
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
PR_PATH = ROOT / "tools" / "bench_prune.py"

spec = importlib.util.spec_from_file_location("bench_prune", PR_PATH)
assert spec and spec.loader
bp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bp)


def test_prune_keeps_latest():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for i in range(1, 6):
            (td / f"bench-2024010{i}-abcd{i}.json").write_text("{}")
            (td / f"bench-2024010{i}-abcd{i}.md").write_text("#")
        bp.prune(td, "bench-*.json", 3)
        bp.prune(td, "bench-*.md", 2)
        assert len(list(td.glob("bench-*.json"))) == 3
        assert len(list(td.glob("bench-*.md"))) == 2


def run():
    test_prune_keeps_latest()


if __name__ == "__main__":
    run()
