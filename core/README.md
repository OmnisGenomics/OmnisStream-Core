# OmnisStream Core

Store arbitrary bytes as content-addressed parts. Check each part against
the manifest, read a range, or reconstruct the original object. For an end-to-end
test with FASTQ and HTTP, use the [preview guide](../README.md).

This source snapshot includes the schema and test vectors from the revision
in `SPEC_PIN.txt`. No submodule checkout is needed. The
[standalone specification and validator](../spec/) include newer packaging.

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
