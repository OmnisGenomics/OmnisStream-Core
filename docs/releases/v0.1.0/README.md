# Verify the original Core v0.1.0 downloads

The [v0.1.0 release](https://github.com/OmnisGenomics/OmnisStream-Core/releases/tag/v0.1.0)
wrote literal backslash and n characters between checksum entries. The files
in this directory replace those separators with line feeds. Filenames and
SHA-256 digests are unchanged. Both ZIPs and all ten payload files were
checked against these lists. This is an integrity check, not a signature.

From the repository root, set the download directory and choose the stem for
your platform. The two supported stems are the directory names beside this file.
These commands use a POSIX shell, GNU sha256sum and unzip.

```sh
set -eu
checks="$PWD/docs/releases/v0.1.0"
downloads="$HOME/Downloads"
stem=omnisstream-v0.1.0-x86_64-unknown-linux-gnu
dest=$(mktemp -d)
(
  cd "$downloads"
  test -f "$stem.zip"
  grep -F "  $stem.zip" "$checks/SHA256SUMS" | sha256sum --strict -c -
  unzip -q "$stem.zip" -d "$dest"
)
(cd "$dest" && sha256sum --strict -c "$checks/$stem/SHA256SUMS")
```

Keep the archived files for comparison. Both historic archives predate the
current license packaging. Use a reviewed build from source for redistribution.

## Toolchain evidence

The archived binaries contain compiler paths for Rust 1.92.0 at
`ded5c06cf21d2b93bffd5d884aa6e96934ee4234`. This identifies the recorded
revision without establishing reproducibility. The [official Rust manifest](https://static.rust-lang.org/dist/channel-rust-1.92.0.toml)
lists each host's compiler archive and SHA-256. The Linux GNU and Windows
MSVC x86-64 compiler archives have identical copies of these two files.

| File under `rustc/share/doc/rust/` | SHA-256 |
| --- | --- |
| `COPYRIGHT.html` | `4c00ebce99a3e37d52257eb99dd31ee25f193280b4ec594601ab2dde7b47522d` |
| `COPYRIGHT-library.html` | `c90d52b09be83ce6e930d00f4b26559611eadcee806b2307184e04f2c78ad522` |

Check the full notices as well as the library subset. For example, the Linux
binaries reference `addr2line` and `miniz_oxide`. Both names occur in the full
document and are absent from the library subset. Review the [Cargo and
toolchain notices](../../../tools/RELEASE_NOTICES.md) before distributing any
replacement build.
