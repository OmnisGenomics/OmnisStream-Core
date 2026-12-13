#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Parse Cargo tables, including aliases and inherited workspace dependencies.
# Python 3.11+ is available in the Nix compatibility check.
python3 -I - <<'PY'
import re
import tomllib
from pathlib import Path

URL = "https://github.com/OmnisGenomics/OmnisStream-Core"
CORE = {"omnisstream", "omnisstream_backend_api"}


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def load(path):
    try:
        with open(path, "rb") as stream:
            return tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(f"{path}: {exc}") from exc


def tables(manifest):
    for parent in [manifest, *manifest.get("target", {}).values()]:
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield parent.get(section, {})
    yield from manifest.get("patch", {}).values()
    yield manifest.get("replace", {})


compat = load("COMPATIBILITY.toml")
root = load("Cargo.toml")
workspace = root["workspace"]
version = workspace["package"]["version"]
check(isinstance(version, str) and version.strip() and version == compat.get("this_repo_version"),
      "COMPATIBILITY.toml must match workspace.package.version")
rev = compat.get("omnisstream_core_rev")
check(isinstance(rev, str) and re.fullmatch(r"[0-9a-f]{40}", rev),
      "Expected a full lowercase omnisstream_core_rev in COMPATIBILITY.toml")
check("omnisstream_core_tag" not in compat, "Remove the obsolete omnisstream_core_tag")

shared = workspace.get("dependencies", {})
manifests = {Path("Cargo.toml"): root}
for pattern in workspace["members"]:
    paths = list(Path(".").glob(f"{pattern}/Cargo.toml"))
    check(paths, f"No manifest for workspace member {pattern}")
    for path in paths:
        manifests[path] = load(path)

used = set()
for path, manifest in manifests.items():
    for deps in [manifest.get("workspace", {}).get("dependencies", {}), *tables(manifest)]:
        for name, value in deps.items():
            dep = value if isinstance(value, dict) else {}
            if dep.get("workspace") is True:
                check(deps is not shared and name in shared and
                      not (dep.keys() & {"git", "rev", "tag", "branch", "package", "path"}),
                      f"{path}: invalid inherited dependency {name}")
                dep = shared[name] if isinstance(shared[name], dict) else {}
            package = dep.get("package", name.split(":", 1)[0])
            if package in CORE or name in CORE or "git" in dep:
                check(package in CORE and dep.get("git") == URL and dep.get("rev") == rev
                      and not (dep.keys() & {"tag", "branch", "path", "registry"}),
                      f"{path}: expected {name} at {URL} revision {rev}")
                if deps is not shared:
                    used.add(package)
check("omnisstream" in used, "No pinned omnisstream reference in package dependencies")

expected = f"git+{URL}?rev={rev}#{rev}"
locked = set()
for pkg in load("Cargo.lock")["package"]:
    name, source = pkg["name"], pkg.get("source", "")
    if name in CORE or source.startswith("git+"):
        check(name in CORE and source == expected and name not in locked,
              f"Cargo.lock: unexpected source or duplicate for {name}")
        locked.add(name)
check(locked == CORE, "Cargo.lock must pin omnisstream and omnisstream_backend_api")
print(f"compat OK: this_repo_version={version} omnisstream_core_rev={rev}")
PY
