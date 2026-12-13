#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(dirname "$0")"
root=$(pwd -P)
case "$(uname -s)" in
  Linux) ;;
  *) echo "This example is tested on Linux." >&2; exit 1 ;;
esac
for cmd in cargo python3 sha256sum; do
  command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }
done
sha256sum --check --strict --quiet SHA256SUMS
export CARGO_TARGET_DIR="$root/target"
cargo build --locked --manifest-path core/Cargo.toml -p omnisstream_cli
cargo build --locked --manifest-path adapters/Cargo.toml -p omnisstream_adapters_cli
cargo build --locked --manifest-path service/Cargo.toml -p omnisstreamd
cargo build --locked --manifest-path performance/Cargo.toml --workspace
export PATH="$CARGO_TARGET_DIR/debug:$PATH"
omnisstream-enterprise --help >/dev/null
omnisstream verify spec/test-vectors/vector-minimal/manifest.pb
omnisstream verify spec/test-vectors/vector-compressed/manifest.pb
python3 -B adapters/examples/fastq_roundtrip.py
