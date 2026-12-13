#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import argparse
import json
from pathlib import Path


def get(d, *keys):
    cur = d
    for k in keys:
        if cur is None or k not in cur:
            return None
        cur = cur[k]
    return cur


def pct_change(base, new):
    if base is None or new is None or base == 0:
        return None
    return (new - base) / base * 100.0


def fingerprint_key(bench: dict):
    fp = bench.get("fingerprint") or {}
    params = bench.get("params") or {}
    return {
        "runner_name": fp.get("runner_name"),
        "os": fp.get("os"),
        "kernel": fp.get("kernel"),
        "cpu_model": fp.get("cpu_model"),
        "ram_bytes": fp.get("ram_bytes"),
        "disk": fp.get("disk"),
        "rustc": fp.get("rustc"),
        "preset": params.get("preset"),
        "file_size_bytes": params.get("file_size_bytes"),
        "part_size_bytes": params.get("part_size_bytes"),
        "range_len_bytes": params.get("range_len_bytes"),
        "range_ops": params.get("range_ops"),
        "http_concurrency": params.get("http_concurrency"),
        "uring_queue_depth": params.get("uring_queue_depth"),
        "uring_buffer_size": params.get("uring_buffer_size"),
        "uring_buffer_count": params.get("uring_buffer_count"),
        "max_inflight_reads_per_request": params.get("max_inflight_reads_per_request"),
        "warmup_runs": params.get("warmup_runs"),
        "runs": params.get("runs"),
        "disk_backend": get(bench, "service", "disk_backend"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--warn", type=float, default=2.0)
    ap.add_argument("--fail", type=float, default=5.0)
    args = ap.parse_args()

    baseline_path = Path(args.baseline)
    if not baseline_path.exists():
        print("bench_regress: baseline missing, skipping")
        return 0

    with baseline_path.open("r", encoding="utf-8") as f:
        base = json.load(f)
    with Path(args.new).open("r", encoding="utf-8") as f:
        new = json.load(f)

    if fingerprint_key(base) != fingerprint_key(new):
        print("bench_regress: fingerprint or config mismatch, skipping")
        return 0

    metrics = {
        "upload.bytes_per_sec": ("service", "upload", "bytes_per_sec", "higher"),
        "parts_full.bytes_per_sec": ("service", "parts_full", "bytes_per_sec", "higher"),
        "cat_full.bytes_per_sec": ("service", "cat_full", "bytes_per_sec", "higher"),
        "parts_range.ops_per_sec": ("service", "parts_range", "ops_per_sec", "higher"),
        "cat_range.ops_per_sec": ("service", "cat_range", "ops_per_sec", "higher"),
        "cat_range.latency_p95_ms": ("service", "cat_range", "latency_p95_ms", "lower"),
    }

    warn = []
    fail = []

    for name, (s1, s2, s3, direction) in metrics.items():
        b = get(base, s1, s2, s3)
        n = get(new, s1, s2, s3)
        delta = pct_change(b, n)
        if delta is None:
            continue
        is_regress = delta < -args.fail if direction == "higher" else delta > args.fail
        is_warn = delta < -args.warn if direction == "higher" else delta > args.warn
        if is_regress:
            fail.append((name, delta))
        elif is_warn:
            warn.append((name, delta))

    if warn:
        print("bench_regress: warnings:")
        for name, delta in warn:
            print(f"  {name}: {delta:.2f}%")

    if fail:
        print("bench_regress: regressions:")
        for name, delta in fail:
            print(f"  {name}: {delta:.2f}%")
        return 2

    print("bench_regress: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
