# Cargo release notices

Use Python 3.11 or later with an existing Cargo vendor directory or the Nix cargoDeps directory. All reads are local. The output covers registry entries across the entire lockfile, including optional platforms, build tools and tests. It also lists the recognized first-party Git packages. Review platform libraries, container inputs and any separately shipped source or tools outside this inventory.

```sh
python3 -B tools/test_release_notices.py
python3 tools/release_notices.py --vendor "$cargoDeps" --output THIRD_PARTY_NOTICES.txt
```

The release command verifies the package name and version, the archive digest recorded in .cargo-checksum.json, and any populated checksums for the manifest and notice files it reads. Nix supplies an empty file map after fetching the pinned archive. Cargo and Nix remain responsible for the source downloads and Git checkout. Release output must match both reviewed digests in `tools/release-notices.sha256`. The first digest covers Cargo.lock with LF line endings and the second covers the exact notices. Hash checks complement source review.

## Updating a dependency

Prepare the new vendor directory, then capture the proposed files separately.

```sh
python3 tools/release_notices.py --vendor "$cargoDeps" --review \
  > candidate-notices.txt 2> candidate-hashes.txt
```

Check that the command succeeded. Examine the lockfile diff, new upstream attribution, bundled native code and all changed texts. If a new archive lacks license text, inspect the upstream sources at the exact version and add an explicit, documented case. After review, replace `tools/release-notices.sha256` with the two proposed checksum lines. Rerun the release command and include the output with LICENSE and applicable project notices. Preview mode does not update the reviewed pins.

## Sources for packages without a conventional license file

The two MIT files in `tools/notice-sources/` preserve the upstream copyright and terms at the revisions recorded in .cargo_vcs_info.json. The remaining cases use the Apache 2.0 option and the repository license text. Each exception is version-specific.

| Package | Evidence |
| --- | --- |
| protoc-bin-vendored 3.2.0 and its eight platform packages | [Wrapper license](https://github.com/stepancheg/rust-protoc-bin-vendored/blob/895c0433c3727a552970ce961e398e20e52d6353/LICENSE.txt). The platform packages also contain Google's attribution in `include/google/protobuf/any.proto`. The build compiler itself needs separate review if redistributed. |
| valuable 0.1.1 | [Upstream MIT license](https://github.com/tokio-rs/valuable/blob/9efc29b6e58cef28f6566a47aa7e142a55fead77/LICENSE) |
| crc32c 0.6.8 | [License choice in README](https://github.com/zowens/crc32c/blob/254a861f7cc71bfe455e86f0e1d86e3c83c33390/README.md) |
| wasip2 1.0.1+wasi-0.2.4 | [Upstream Apache 2.0 option](https://github.com/bytecodealliance/wasi-rs/blob/3da562c06214feafc14d37bf290671636caa6718/LICENSE-APACHE) |
| yasna 0.5.2 | [Copyright and license choice](https://github.com/qnighy/yasna.rs/blob/b7e65f9a4c317494cce2d18ea02b3d6eaaea7985/src/lib.rs) |
| r-efi 5.3.0 | [License choices and authors](https://github.com/r-efi/r-efi/blob/97b55bed1c2c91dcbf787674849f05337ff80b33/AUTHORS) |

For zstd-sys, retain the bundled Zstandard BSD notice. The C header `zstd/lib/zstd.h` grants a choice between that license and GPLv2. For libsqlite3-sys the Rust wrapper and bundled [SQLite](https://www.sqlite.org/copyright.html) have separate terms. These cases apply only where the components are present.

## Check the toolchain separately

The Rust standard library can bring in dependencies outside this workspace's
Cargo.lock. For binary distribution, record the active `rustc -vV`, target and
package source. Inspect the linked libraries and retain the corresponding
upstream notices with the build. Review any distribution patches and native
libraries separately. For official rustc archives, start with
`share/doc/rust/COPYRIGHT.html`, `COPYRIGHT-library.html` and `licenses/`
under the compiler's installation prefix. Collect them from the build stage
before reducing an image to runtime files. The Cargo notice generator does
not perform this step.
