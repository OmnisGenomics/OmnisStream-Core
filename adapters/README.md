# OmnisStream Adapters

Ingest uncompressed FASTQ into an OmnisStream repository without splitting a
record across parts. Use the generic Core CLI to verify the stored bytes and
reconstruct the original file.

## Try a FASTQ round trip

Use a Rust toolchain with Cargo and the `omnisstream` CLI from
[Core](https://github.com/OmnisGenomics/OmnisStream-Core). The example writes
only to a temporary directory.

```sh
set -eu
cargo build --locked --release -p omnisstream_adapters_cli
tmp=$(mktemp -d)
printf '@read1\nACGT\n+\n!!!!\n' > "$tmp/reads.fastq"
manifest=$(./target/release/omnisstream-adapters fastq-ingest \
  --repo "$tmp/repo" --input "$tmp/reads.fastq" --compression none)
omnisstream --repo "$tmp/repo" verify "$manifest"
omnisstream --repo "$tmp/repo" cat "$manifest" > "$tmp/restored.fastq"
cmp "$tmp/reads.fastq" "$tmp/restored.fastq"
```

For an example that spans two parts and checks HTTP range reads and corruption
detection, run `python3 examples/fastq_roundtrip.py` with the Adapters CLI, Core
CLI and `omnisstreamd` on your PATH. The example uses a temporary repository and
a loopback-only POSIX server.

## Existing parts

Ingest reads each stored part back in 64 KiB chunks before publishing its
manifest. If a digest path already contains damaged bytes, ingest fails and
leaves the existing part untouched. A damaged part in either mate prevents
publication of both manifests. Verify existing versions and restore damaged
parts from a trusted copy before retrying. This readback adds I/O even on
the first ingest.

An existing version keeps its original manifest. An identical retry is
safe. If the sample, lane or other metadata changes for the same bytes,
use a distinct input basename. Paired ingest checks both manifests before
publishing either pointer. The two pointer updates are separate operations.
After a crash, compare both pointers to the versions you expected.

## Supported input

- Supply `--input` for one file or `--r1` and `--r2` for a pair. Give paired
  files distinct basenames. The basename determines the object ID.
- Use four unwrapped lines per record, an @ header, a nonempty sequence,
  a + separator and one printable quality character per sequence character.
  LF and CRLF are preserved. The checks cover structure, not read identity or
  biological quality.
- Use `--compression none` for compatibility with Core and Service.
  Seekable Zstd framing is experimental. The pinned readers cannot reconstruct
  it even when a stored-byte hash check succeeds.

## Build and test

```sh
nix build
nix flake check
nix develop
cargo test --locked --workspace
```

## License and distribution

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and the
[dependency notice process](tools/RELEASE_NOTICES.md).
Build the ZIP with `nix build .#release-archive`.
