#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import json
import tempfile
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
BR_PATH = ROOT / "tools" / "bench_render.py"

spec = importlib.util.spec_from_file_location("bench_render", BR_PATH)
assert spec and spec.loader
br = importlib.util.module_from_spec(spec)
spec.loader.exec_module(br)


def sample_bench():
    return {
        "schema_version": 1,
        "generated_unix_ms": 1_700_000_000_000,
        "tool_version": "0.1.0",
        "git_head": "abcdef123456",
        "spec_pin": "deadbeef",
        "fingerprint": {
            "runner_name": "runner-1",
            "os": "linux",
            "kernel": "6.8",
            "cpu_model": "Xeon",
            "ram_bytes": 64 * 1024 ** 3,
            "disk": "nvme",
            "rustc": "rustc 1.79.0",
        },
        "params": {
            "preset": "default",
            "file_size_bytes": 1024,
            "part_size_bytes": 256,
            "range_len_bytes": 64,
            "range_ops": 10,
            "seed": 1,
            "http_concurrency": 4,
            "uring_queue_depth": 64,
            "uring_buffer_size": 65536,
            "uring_buffer_count": 16,
            "max_inflight_reads_per_request": 2,
            "warmup_runs": 1,
            "runs": 3,
        },
        "results": {"ingest": {}, "verify": {}, "range_reads": {}},
        "service": {
            "disk_backend": "uring",
            "upload": {"bytes_per_sec": 1024 * 1024},
            "parts_full": {"bytes_per_sec": 1024 * 1024},
            "parts_range": {"ops_per_sec": 100},
            "cat_full": {"bytes_per_sec": 1024 * 1024},
            "cat_range": {"ops_per_sec": 100, "latency_p50_ms": 1.0, "latency_p95_ms": 2.0},
            "mixed": {"bytes_per_sec": 1024 * 1024},
        },
    }


def test_render_markers_idempotent():
    bench = sample_bench()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bench_path = td / "bench.json"
        bench_path.write_text(json.dumps(bench))
        readme = td / "README.md"
        readme.write_text(
            "header\n" + br.MARKER_START + "\nold\n" + br.MARKER_END + "\nfooter\n"
        )

        section = br.render_readme_section(bench, "benchmarks/latest.json", "benchmarks/latest.md")
        assert "bench.json" in section

        new_text = (
            readme.read_text().split(br.MARKER_START)[0]
            + br.MARKER_START
            + "\n"
            + section
            + "\n"
            + br.MARKER_END
            + readme.read_text().split(br.MARKER_END)[1]
        )
        readme.write_text(new_text)

        prev = readme.read_text()
        new_text2 = (
            readme.read_text().split(br.MARKER_START)[0]
            + br.MARKER_START
            + "\n"
            + section
            + "\n"
            + br.MARKER_END
            + readme.read_text().split(br.MARKER_END)[1]
        )
        readme.write_text(new_text2)
        assert readme.read_text() == prev


def test_marker_missing_fails():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        readme = td / "README.md"
        readme.write_text("no markers")
        assert br.MARKER_START not in readme.read_text()
        assert br.MARKER_END not in readme.read_text()


def test_marker_duplicate_detected():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        readme = td / "README.md"
        readme.write_text(
            br.MARKER_START + "\n" + br.MARKER_END + "\n" + br.MARKER_START + "\n" + br.MARKER_END
        )
        assert readme.read_text().count(br.MARKER_START) == 2


def run():
    test_render_markers_idempotent()
    test_marker_missing_fails()
    test_marker_duplicate_detected()


if __name__ == "__main__":
    run()
