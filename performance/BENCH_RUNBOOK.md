# OmnisStream Performance benchmarks

Compare the Core `pread` and Linux `io_uring` ingest backends on a single host.
Both runs verify the ingested object and read random ranges through Core.
The Cargo commands below keep the existing Enterprise package names.

## Run a small comparison

Use a Linux host with permission to run `io_uring` and register buffers.
Start with a fresh output directory for each run. The `ci` preset generates
8 MiB of deterministic input.

```bash
set -e
out=$(mktemp -d ./bench.XXXXXXXX)
cargo run --locked --release -p omnisstream_enterprise_bench -- \
  --preset ci --out-dir "$out"
```

## Measure an existing file

Set `--work-dir` to a directory on the device you want to measure.
Use a nonempty regular file and keep it unchanged throughout both runs.
The benchmark reads the exact size from the file, including partial final
parts. Omit `--file-size-mib` unless you want to assert an exact size.

```bash
set -e
out=$(mktemp -d ./bench.XXXXXXXX)
cargo run --locked --release -p omnisstream_enterprise_bench -- \
  --out-dir "$out" \
  --work-dir /mnt/nvme/os_bench_work \
  --input /mnt/nvme/bigfile.bin \
  --part-size-mib 16 \
  --range-len-kib 64 \
  --range-ops 10000
```

For generated data, omit `--input` and set `--file-size-mib` to the desired size.
For device-specific configuration suggestions, run
`cargo run --locked -p omnisstream_enterprise_cli -- recommend /mnt/nvme/bigfile.bin`.

## Interpret the result

A complete comparison exits zero and produces `bench_pread.json` and
`bench_uring.json` in the output directory. Both use schema version 1.
Check the `ok` flag for ingest, verification and range reads in both files.
The ingest and verification byte counts must match the input length. For
example, a 64 MiB file with 4 MiB parts should report 67,108,864 bytes and
16 parts. Review the system fingerprint for private mount details before
sharing reports.

A nonzero exit means the comparison is incomplete. Inspect the stage errors in
any reports written by that run. Input errors can stop the run before either
report is written. If buffer registration fails, check the host's locked-memory
limit with `ulimit -l` and try smaller `--uring-buffer-count` or
`--uring-buffer-size` values. If the host prohibits `io_uring`, rerun on a
supported host. Exclude incomplete runs from performance claims.

## Compare successful runs

Use the same shell and `out` variable as the successful run above.
Build the comparison tool from the pinned Core tag in a temporary checkout.

```bash
core=$(mktemp -d)
git clone --branch v0.1.0 --depth 1 --recurse-submodules \
  https://github.com/OmnisGenomics/OmnisStream-Core.git "$core"
cargo run --locked --quiet --manifest-path "$core/Cargo.toml" \
  -p omnisstream_benchdiff -- "$out/bench_pread.json" "$out/bench_uring.json"
```
