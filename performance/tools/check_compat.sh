#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ ! -f COMPATIBILITY.toml ]]; then
  echo "missing COMPATIBILITY.toml" >&2
  exit 1
fi

ws_version="$(
  awk '
    BEGIN { in_pkg=0 }
    /^\[workspace\.package\]/ { in_pkg=1; next }
    in_pkg && /^version[[:space:]]*=/ {
      gsub(/"/, "", $3);
      print $3;
      exit
    }
    in_pkg && /^\[/ { in_pkg=0 }
  ' Cargo.toml
)"

compat_version="$(awk -F\" '/^this_repo_version[[:space:]]*=/{print $2; exit}' COMPATIBILITY.toml)"
core_tag="$(awk -F\" '/^omnisstream_core_tag[[:space:]]*=/{print $2; exit}' COMPATIBILITY.toml)"

if [[ -z "${ws_version}" ]]; then
  echo "failed to parse workspace version from Cargo.toml" >&2
  exit 1
fi
if [[ -z "${compat_version}" ]]; then
  echo "failed to parse this_repo_version from COMPATIBILITY.toml" >&2
  exit 1
fi
if [[ -z "${core_tag}" ]]; then
  echo "failed to parse omnisstream_core_tag from COMPATIBILITY.toml" >&2
  exit 1
fi

if [[ "${compat_version}" != "${ws_version}" ]]; then
  echo "version mismatch: COMPATIBILITY.toml this_repo_version=${compat_version} != Cargo.toml workspace.package.version=${ws_version}" >&2
  exit 1
fi

bad_lines="$(rg -n "OmnisStream-Core" -g'Cargo.toml' . | rg -v "tag = \\\"${core_tag}\\\"" || true)"
if [[ -n "${bad_lines}" ]]; then
  echo "found OmnisStream-Core git deps not pinned to tag ${core_tag}:" >&2
  echo "${bad_lines}" >&2
  exit 1
fi

branch_lines="$(rg -n "OmnisStream-Core" -g'Cargo.toml' . | rg "branch\\s*=" || true)"
if [[ -n "${branch_lines}" ]]; then
  echo "found OmnisStream-Core git deps pinned by branch (must pin by tag):" >&2
  echo "${branch_lines}" >&2
  exit 1
fi

echo "compat OK: this_repo_version=${compat_version} omnisstream_core_tag=${core_tag}"
