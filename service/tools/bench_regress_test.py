#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import json
import tempfile
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
BR_PATH = ROOT / "tools" / "bench_regress.py"

spec = importlib.util.spec_from_file_location("bench_regress", BR_PATH)
assert spec and spec.loader
br = importlib.util.module_from_spec(spec)
spec.loader.exec_module(br)


def sample_bench(lat_p95=2.0, runner="runner", backend="uring"):
    return {
        "fingerprint": {
            "runner_name": runner,
            "os": "linux",
            "kernel": "6.8",
            "cpu_model": "Xeon",
            "ram_bytes": 64,
            "disk": "nvme",
            "rustc": "rustc 1.79",
        },
        "params": {
            "preset": "default",
            "file_size_bytes": 1024,
            "part_size_bytes": 256,
            "range_len_bytes": 64,
            "range_ops": 10,
            "http_concurrency": 4,
            "uring_queue_depth": 64,
            "uring_buffer_size": 65536,
            "uring_buffer_count": 16,
            "max_inflight_reads_per_request": 2,
            "warmup_runs": 1,
            "runs": 3,
        },
        "service": {
            "disk_backend": backend,
            "upload": {"bytes_per_sec": 100.0},
            "parts_full": {"bytes_per_sec": 100.0},
            "cat_full": {"bytes_per_sec": 100.0},
            "parts_range": {"ops_per_sec": 100.0},
            "cat_range": {"ops_per_sec": 100.0, "latency_p95_ms": lat_p95},
        },
    }


def write_json(path: Path, data: dict):
    path.write_text(json.dumps(data))


def test_fingerprint_mismatch_skips():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        base = td / "base.json"
        new = td / "new.json"
        write_json(base, sample_bench())
        write_json(new, sample_bench(runner="other"))
        assert br.fingerprint_key(json.loads(base.read_text())) != br.fingerprint_key(json.loads(new.read_text()))


def test_latency_improvement_not_regression():
    delta = br.pct_change(3.0, 2.0)
    assert delta < 0


def test_latency_regression_flagged():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        base = td / "base.json"
        new = td / "new.json"
        write_json(base, sample_bench(lat_p95=2.0))
        write_json(new, sample_bench(lat_p95=3.0))
        base_data = json.loads(base.read_text())
        new_data = json.loads(new.read_text())
        assert br.fingerprint_key(base_data) == br.fingerprint_key(new_data)
        delta = br.pct_change(2.0, 3.0)
        assert delta > 0


def run():
    test_fingerprint_mismatch_skips()
    test_latency_improvement_not_regression()
    test_latency_regression_flagged()


if __name__ == "__main__":
    run()
