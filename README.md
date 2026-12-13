# OmnisStream Core

Store a byte stream in content-addressed parts, verify it against a manifest,
and reconstruct the full object or a byte range. The Rust library, CLI and
C interface share the same storage format.

> [!WARNING]
> **Data integrity advisory** · Core v0.1.0 and the December 12 source preview
> can return damaged data without an error. Keep original files, pause writes
> and follow the [verification and recovery instructions](https://github.com/OmnisGenomics/OmnisStream-Core/issues/9)
> before trusting an export. This branch is under qualification.

The canonical specification is vendored as a git submodule at `spec/omnisstream-spec`.

For a local benchmark, see the `omnisstream_bench` crate. The custom ingest
backend API remains experimental.

## What’s in here

* Core data model and hashing
* Manifest and payload verification
* Storage primitives used by higher level services
* CLI for inspecting and validating spec vectors

## Read integrity and restore behavior

`cat`, `range` and the corresponding Rust reader methods check the stored
length, CRC32C and BLAKE3 of every part they touch before returning bytes
from it. A one-byte range can therefore read a full part. Use `verify` to
check all parts, including ones outside a requested range. A failed stream
may already contain a valid prefix. Discard that output on error.

The `*-object` commands require an explicit `latest` pointer. They check the
requested object ID and recompute the native version from the ordered part
numbers, logical lengths and BLAKE3 digests, including relative-path parts.
Keep a trusted copy of the selected version and metadata. A valid older
pointer can still select older data. For a missing pointer or a store with
external version names, reconcile against trusted records before using
`verify`, `cat` or `range` with an explicit manifest path.

Each read stages the requested portion of an uncompressed part or the full
stored bytes of a compressed part. Snapshots larger than 8 MiB spill to
temporary storage. Concurrent reads can each require this space.

`get-object` reconstructs into a temporary file on the same filesystem, syncs it and
atomically replaces the destination after all workers succeed. A directory
sync error after replacement is reported separately. On Unix the replacement
is private (mode 0600 with a typical umask). Previous permissions and
ownership are not copied.

On Linux, use a trusted, readable local output directory supporting directory
locks, hard links, user extended attributes and atomic rename. The CLI
checks attribute support before writing output. Each job locks a private
directory. A record binds its device and inode to the temporary output and
an additional hard link keeps that inode alive. The link shares storage.
A synced user attribute binds the private directory to its name, device,
inode and owner. It survives removal of the final owner file and disappears
when the directory is removed. Recovery can therefore finish removing a
marked empty directory without guessing who created it.
After an interruption, rerun `get-object` targeting the same parent directory.
Before allocating payload space it reclaims recognized abandoned jobs,
including ones interrupted immediately after publication. Check the restored
file against the trusted source. Concurrent successful restores to one
destination use last-rename-wins ordering.

Live jobs, unrecognized files and ambiguous ownership records are left alone.
An interruption before ownership registration can leave an empty job or
incomplete record. Inspect these manually. Older preview files and restores
on other platforms require manual cleanup after confirming ownership and
worker exit. Never delete files by prefix alone. Namespace recovery does
not establish power-loss durability or protect against a hostile directory
owner.

For repeated reads of a single version up to 64 MiB, the
[verified ranges example](crates/omnisstream/examples/verified_ranges.rs)
checks the entire object once and retains a private in-memory copy. The
example prints BLAKE3 for each offset and length pair. Reload to observe
changes on disk. This example leaves the default read behavior unchanged.

```sh
cargo run -p omnisstream --example verified_ranges -- "$REPO" "$MANIFEST" 0 5 4 5
```

## Repository layout

* `spec/omnisstream-spec`  Spec submodule plus test vectors
* `crates/`  Workspace crates
* `omnisstream_cli`  CLI crate (invoked via Cargo during development)

## Prerequisites

* Nix with flakes enabled
* Git with submodules enabled for direct Cargo development

## First run for operators

Start with [docs/first-run.md](docs/first-run.md) for the supported clone,
submodule, validation, CLI, and troubleshooting path.

For the short path:

```sh
git submodule update --init --recursive
nix build
nix flake check
cd spec/omnisstream-spec
python3 -m venv .venv
. .venv/bin/activate
pip install -e tools/validator 'protobuf>=6.30.2'
python -m unittest discover -s tools/validator/tests
```

If the validator package is installed from `spec/omnisstream-spec`, the
`omnisstream-validate` command can be used directly for manifest checks.
Run `bash scripts/check-first-run-docs.sh` to verify the first-run documentation
still references supported commands.

## Get the spec submodule

```sh
git submodule update --init --recursive
```

## Build

```sh
nix build
```

## Test

```sh
nix flake check
```

## Quick start with release artifacts

**Using v0.1.0?** Follow the [corrected checksum instructions](docs/releases/v0.1.0/README.md).
The original manifests contain escaped line breaks. Use the files there to verify
the original ZIP and its contents.

For subsequent builds, download the ZIPs and their checksums
from the same release.

Linux x86_64: `omnisstream-vX.Y.Z-x86_64-unknown-linux-gnu.zip`

Verify the archive before extraction. Use an empty destination and check
the files inside before running the CLI. Run this in a directory containing the single Linux ZIP and the corresponding
SHA256SUMS file produced by the local release build.

```sh
set -eu
sha256sum --strict -c SHA256SUMS
dest=$(mktemp -d)
unzip -q ./*.zip -d "$dest"
(
  cd "$dest"
  sha256sum --strict -c SHA256SUMS
  ./omnisstream version
  ./omnisstream --help
)
```

Build the release archive with `nix build .#release-archive`. It includes
the project license, NOTICE and [dependency notices](tools/RELEASE_NOTICES.md).

## CLI (development)

Run the workspace CLI crate:

```sh
cargo run -p omnisstream_cli -- --help
```

## Examples (spec vectors)

Inspect a manifest:

```sh
cargo run -p omnisstream_cli -- inspect spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb
```

Verify stored payload bytes against the manifest hashes:

```sh
cargo run -p omnisstream_cli -- verify spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb
```

Reconstruct object bytes (writes raw bytes to stdout):

```sh
cargo run -p omnisstream_cli -- cat spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb > /tmp/vector-minimal.out
```

Read an arbitrary byte range:

```sh
cargo run -p omnisstream_cli -- range spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb 4 5
```

## Common dev checks

CI runs these through `nix flake check`. For direct Cargo development, enter
the flake shell first:

```sh
nix develop
cargo check
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

## License

This repository is licensed under the Apache License, Version 2.0. See LICENSE.

The specification is vendored as a git submodule at spec/omnisstream-spec and is licensed separately. See spec/omnisstream-spec/LICENSE.
