# OmnisStream Core

Store arbitrary bytes as content-addressed parts. Check each part against
the manifest, read a range, or reconstruct the original object. For an end-to-end
test with FASTQ and HTTP, use the [preview guide](../README.md).

This source snapshot includes the schema and test vectors from the revision
in `SPEC_PIN.txt`. No submodule checkout is needed. The
[standalone specification and validator](../spec/) include newer packaging.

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

`get-object` reconstructs into a sibling temporary file, syncs it and
atomically replaces the destination after all workers succeed. A directory
sync error after replacement is reported separately. On Unix the replacement
is private (mode 0600 with a typical umask). Previous permissions and
ownership are not copied. Killing a restore can leave a partial
`.omnisstream-restore-*` file. Remove it after confirming its writer has
stopped.

For repeated reads of a single version up to 64 MiB, the
[verified ranges example](crates/omnisstream/examples/verified_ranges.rs)
checks the entire object once and retains a private in-memory copy. The
example prints BLAKE3 for each offset and length pair. Reload to observe
changes on disk. This example leaves the default read behavior unchanged.

```sh
cargo run -p omnisstream --example verified_ranges -- "$REPO" "$MANIFEST" 0 5 4 5
```

## Build and test

Run these commands from the `core` directory.

```sh
cargo build --locked -p omnisstream_cli
cargo test --locked --workspace --all-features
cargo run --locked -p omnisstream_cli -- verify spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb
cargo run --locked -p omnisstream_cli -- inspect spec/omnisstream-spec/test-vectors/vector-compressed/manifest.pb
```

The [C interface](include/omnisstream_ffi.h) and [CMake example](docs/ffi_cmake.md)
show how to consume the Rust library from C or C++. The backend API remains
experimental. See the [upstream project](https://github.com/OmnisGenomics/OmnisStream-Core)
for development history.

## License

[Apache License 2.0](LICENSE) · [NOTICE](NOTICE) · [Cargo notices](tools/RELEASE_NOTICES.md)
