# OmnisStream

**Apache 2.0 · Corrective preview · For review and testing only**

OmnisStream stores data in content-addressed parts. A manifest describes how the
parts fit together and how to check their integrity. Read an entire object, fetch
a byte range or verify a transfer without changing the original file format.

This source preview includes all five components. The first example uses genomics
data and runs on one Linux machine. The storage engine works with arbitrary bytes.

## Before using an existing repository

The [integrity advisory](https://github.com/OmnisGenomics/OmnisStream-Core/issues/9)
covers Core v0.1.0 and the December 12 preview. Pause writers and preserve
an offline backup with its SQLite journal. Work on a separate copy. Use the Core
`verify` command on each manifest, then compare reconstructed data to
independent hashes. Resolve damaged parts and ambiguous publication state
from trusted originals and receipts. Upgrading alone cannot repair data.

The candidate checks reads and upload completion, preserves a previous
restore destination on verification failure, and rejects conflicting FASTQ
metadata. HTTP responses are staged before transmission. Large responses
need temporary disk space. A local success alone does not prove replication.
After an enqueue failure, restore catalog availability and retry the same
completion request with the original upload ID. Check peer acknowledgements.
See [Core integrity](core/README.md#read-integrity-and-restore-behavior),
[Service recovery](service/README.md#retrying-an-interrupted-upload) and the
[operator runbook](service/docs/RUNBOOK.md) before testing. Keep the original
store isolated. Migration, power loss and sustained load remain under review.
A paired FASTQ import updates the two mate pointers separately. After an
interruption, verify both mates against the same source pair before use.

## Try a FASTQ round trip

Start in the extracted source directory. On Linux x86-64, install a current
stable Rust toolchain with Cargo, Git, a C/C++ build toolchain, Python 3.11+
and GNU coreutils. The first build needs network access for public dependencies
unless they are already cached. No account, cloud storage or sample download
is required.

```sh
sh try-preview.sh
```

The script verifies source checksums, builds the Rust commands with locked
dependencies, checks two manifest examples and runs a temporary HTTP server on
loopback. It writes 30,000 synthetic FASTQ records across two parts, reconstructs
the original bytes and checks a 32-byte read spanning the boundary. Finally,
it changes one byte in a temporary part and checks that both readers reject it.

A successful run ends with this message.

```text
Verified 1,320,000 bytes, a cross-part range and corruption rejection.
```

The test removes the temporary data and stops the server. Local builds remain
in `target/debug/` for further experiments. To verify the source separately,
run `sha256sum --strict -c SHA256SUMS` before editing it.

## Explore the stack

| Component | What to try |
| --- | --- |
| [Spec](spec/) | Validate protobuf manifests using the Python reference validator and deterministic test vectors. |
| [Core](core/) | Use the Rust library, CLI or [C interface](core/include/omnisstream_ffi.h) to store, verify and reconstruct objects. |
| [Adapters](adapters/) | Import uncompressed four-line FASTQ while preserving record boundaries. |
| [Service](service/) | Serve stored parts and objects over HTTP and request byte ranges. See the [deployment guidance](service/docs/SECURITY_POSTURE.md). |
| [Performance](performance/) | Compare positional reads and Linux io_uring using the [benchmark instructions](performance/BENCH_RUNBOOK.md). |

## Run the Python validator

This optional step needs Python venv and pip. It runs independently of the Rust
build. Use the standalone Spec directory for the validator.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ./spec/tools/validator
.venv/bin/python -m unittest discover -s spec/tools/validator/tests
.venv/bin/omnisstream-validate spec/test-vectors/vector-minimal/manifest.pb --base-dir spec/test-vectors/vector-minimal
```

## Preview limits

- Use manifest versions in the 0.1.x series. The API and disk format may evolve.
- Use uncompressed FASTQ for this workflow. Seekable Zstd reconstruction remains experimental.
- The local demo uses POSIX I/O. The Performance binaries retain their original
  Cargo names. Running the optional io_uring tests requires a compatible kernel
  and permission to register buffers. This preview makes no throughput claims.
- The release includes source and small deterministic test fixtures. It has no
  prebuilt executables, container images or production deployment certification.

## Feedback and license

Report reproducible issues in [OmnisStream-Core](https://github.com/OmnisGenomics/OmnisStream-Core/issues).
Include the preview tag, platform, the command you ran and a small synthetic
example. Keep sample data and credentials out of reports.

OmnisGenomics publishes the first-party source under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution and [SOURCES.md](SOURCES.md) for version pins
and the scope of this snapshot. Third-party material retains its own terms.
