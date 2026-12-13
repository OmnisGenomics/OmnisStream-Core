#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 OmnisGenomics
import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

MARKER_START = "<!-- BENCHMARKS:START -->"
MARKER_END = "<!-- BENCHMARKS:END -->"


def fmt_mib_per_sec(v: float) -> str:
    return f"{v / (1024 * 1024):,.1f}"


def fmt_qps(v: float) -> str:
    return f"{v:,.0f}"


def fmt_ms(v):
    if v is None:
        return "n/a"
    return f"{v:.2f}"


def fmt_gib(v):
    if v is None:
        return "unknown"
    return f"{v / (1024 ** 3):.1f} GiB"


def trunc(s: str, n: int = 36) -> str:
    if len(s) <= n:
        return s
    return s[: n - 1] + "…"


def render_report(bench: dict) -> str:
    svc = bench.get("service", {})
    params = bench.get("params", {})
    fp = bench.get("fingerprint") or {}

    upload = svc.get("upload", {})
    cat_full = svc.get("cat_full", {})
    cat_range = svc.get("cat_range", {})

    lines = []
    lines.append("# OmnisStream Service Benchmark Report")
    lines.append("")
    lines.append(f"Generated (unix ms): {bench.get('generated_unix_ms')}")
    lines.append(f"Tool version: {bench.get('tool_version')}")
    lines.append(f"Git SHA: {bench.get('git_head')}")
    lines.append("")
    lines.append("## Fingerprint")
    lines.append("")
    lines.append(f"- Runner: {fp.get('runner_name', 'unknown')}")
    lines.append(f"- OS: {fp.get('os', 'unknown')}")
    lines.append(f"- Kernel: {fp.get('kernel', 'unknown')}")
    lines.append(f"- CPU: {fp.get('cpu_model', 'unknown')}")
    lines.append(f"- RAM: {fmt_gib(fp.get('ram_bytes'))}")
    lines.append(f"- Disk: {fp.get('disk', 'unknown')}")
    lines.append(f"- Rust: {fp.get('rustc', 'unknown')}")
    lines.append("")
    lines.append("## Config")
    lines.append("")
    lines.append(f"- preset: {params.get('preset')}")
    lines.append(f"- file_size_bytes: {params.get('file_size_bytes')}")
    lines.append(f"- part_size_bytes: {params.get('part_size_bytes')}")
    lines.append(f"- range_len_bytes: {params.get('range_len_bytes')}")
    lines.append(f"- range_ops: {params.get('range_ops')}")
    lines.append(f"- http_concurrency: {params.get('http_concurrency')}")
    lines.append(f"- disk_backend: {svc.get('disk_backend')}")
    lines.append(f"- uring_queue_depth: {params.get('uring_queue_depth')}")
    lines.append(f"- uring_buffer_size: {params.get('uring_buffer_size')}")
    lines.append(f"- uring_buffer_count: {params.get('uring_buffer_count')}")
    lines.append(f"- max_inflight_reads_per_request: {params.get('max_inflight_reads_per_request')}")
    lines.append(f"- warmup_runs: {params.get('warmup_runs')}")
    lines.append(f"- runs: {params.get('runs')}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- upload throughput (MiB/s): {fmt_mib_per_sec(upload.get('bytes_per_sec', 0.0))}")
    lines.append(f"- cat throughput (MiB/s): {fmt_mib_per_sec(cat_full.get('bytes_per_sec', 0.0))}")
    lines.append(f"- range QPS: {fmt_qps(cat_range.get('ops_per_sec', 0.0))}")
    lines.append(
        f"- range latency p50/p95/max (ms): {fmt_ms(cat_range.get('latency_p50_ms'))} / {fmt_ms(cat_range.get('latency_p95_ms'))} / {fmt_ms(cat_range.get('latency_max_ms'))}"
    )
    lines.append("")
    return "\n".join(lines)


def render_readme_section(bench: dict, bench_rel: str, report_rel: str) -> str:
    svc = bench.get("service", {})
    params = bench.get("params", {})
    fp = bench.get("fingerprint") or {}

    ts_ms = bench.get("generated_unix_ms", 0)
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
    date = dt.strftime("%Y-%m-%d")

    git_sha = bench.get("git_head") or "unknown"
    git_short = git_sha[:7] if git_sha != "unknown" else "unknown"

    upload = svc.get("upload", {})
    cat_full = svc.get("cat_full", {})
    cat_range = svc.get("cat_range", {})

    p50 = cat_range.get("latency_p50_ms")
    p95 = cat_range.get("latency_p95_ms")

    row = [
        date,
        bench.get("tool_version", "unknown"),
        git_short,
        trunc(fp.get("runner_name", "unknown"), 24),
        trunc(fp.get("cpu_model", "unknown"), 32),
        fmt_gib(fp.get("ram_bytes")),
        trunc(fp.get("disk", "unknown"), 28),
        trunc(fp.get("os", "unknown"), 28),
        trunc(fp.get("rustc", "unknown"), 24),
        fmt_mib_per_sec(upload.get("bytes_per_sec", 0.0)),
        fmt_mib_per_sec(cat_full.get("bytes_per_sec", 0.0)),
        fmt_qps(cat_range.get("ops_per_sec", 0.0)),
        f"{fmt_ms(p50)} / {fmt_ms(p95)}",
    ]

    header = [
        "Date (UTC)",
        "Version",
        "Git SHA",
        "Runner",
        "CPU",
        "RAM",
        "Disk",
        "OS",
        "Rust",
        "Upload MiB/s",
        "Cat MiB/s",
        "Range QPS",
        "Range p50/p95 (ms)",
    ]

    lines = []
    lines.append(f"Latest benchmark artifacts: [bench.json]({bench_rel}) | [report.md]({report_rel})")
    lines.append("")
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "|".join([" --- " for _ in header]) + "|")
    lines.append("| " + " | ".join(row) + " |")
    lines.append("")

    config = (
        f"Config: preset={params.get('preset')}, file_size={params.get('file_size_bytes')} B, "
        f"part_size={params.get('part_size_bytes')} B, range_len={params.get('range_len_bytes')} B, "
        f"range_ops={params.get('range_ops')}, http_concurrency={params.get('http_concurrency')}, "
        f"backend={svc.get('disk_backend')}, uring_qd={params.get('uring_queue_depth')}, "
        f"uring_buf={params.get('uring_buffer_size')} B, uring_bufs={params.get('uring_buffer_count')}, "
        f"inflight_reads={params.get('max_inflight_reads_per_request')}, "
        f"warmup_runs={params.get('warmup_runs')}, runs={params.get('runs')}"
    )
    lines.append(config)
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--readme", required=True)
    args = ap.parse_args()

    bench_path = Path(args.bench)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with bench_path.open("r", encoding="utf-8") as f:
        bench = json.load(f)

    ts_ms = bench.get("generated_unix_ms", 0)
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
    date = dt.strftime("%Y%m%d")
    sha = bench.get("git_head") or "unknown"
    sha_short = sha[:7] if sha != "unknown" else "unknown"

    stem = f"bench-{date}-{sha_short}"
    bench_json = out_dir / f"{stem}.json"
    report_md = out_dir / f"{stem}.md"

    shutil.copy2(bench_path, bench_json)
    report_md.write_text(render_report(bench), encoding="utf-8")

    shutil.copy2(bench_json, out_dir / "latest.json")
    shutil.copy2(report_md, out_dir / "latest.md")

    readme = Path(args.readme)
    text = readme.read_text(encoding="utf-8")
    if text.count(MARKER_START) != 1 or text.count(MARKER_END) != 1:
        raise SystemExit("README must contain exactly one benchmarks marker pair")

    section = render_readme_section(
        bench,
        bench_rel=f"benchmarks/{bench_json.name}",
        report_rel=f"benchmarks/{report_md.name}",
    )

    new_text = (
        text.split(MARKER_START)[0]
        + MARKER_START
        + "\n"
        + section
        + "\n"
        + MARKER_END
        + text.split(MARKER_END)[1]
    )
    readme.write_text(new_text, encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
