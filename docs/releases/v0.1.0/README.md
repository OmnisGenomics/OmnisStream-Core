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
