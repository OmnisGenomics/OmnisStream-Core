"""Build deterministic, reviewed Cargo notices offline. Requires Python 3.11+."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

HERE = Path(__file__).resolve().parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CORE = "git+https://github.com/OmnisGenomics/OmnisStream-Core?rev=6bf5b2892de695b54462b588824da9aa8c46bfea#6bf5b2892de695b54462b588824da9aa8c46bfea"
PROTOC = {"protoc-bin-vendored"} | {
    "protoc-bin-vendored-" + system for system in
    ("linux-aarch_64", "linux-ppcle_64", "linux-s390_64", "linux-x86_32", "linux-x86_64",
     "macos-aarch_64", "macos-x86_64", "win32")
}
DOCUMENT = re.compile(
    r"(LICEN[CS]E|COPYING|NOTICE|UNLICENSE|AUTHORS|PATENTS|COPYRIGHT|LEGAL|THIRD[_.-]PARTY[_.-]NOTICES?)(?:[._-].*)?", re.I
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_text(path):
    return path.read_text(encoding="utf-8").strip()


def documents(root, package, checksum, apache):
    """Check the archive identity and relevant file hashes, when Cargo provides them."""
    metadata = json.loads(read_text(root / ".cargo-checksum.json"))
    if not re.fullmatch("[0-9a-f]{64}", checksum) or metadata["package"] != checksum:
        raise ValueError(f"{root.name}: package checksum mismatch")
    files = metadata["files"]
    if not isinstance(files, dict):
        raise ValueError(f"{root.name}: malformed checksum map")

    def checked(path):
        target = root / path
        if not target.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"{root.name}: file outside crate: {path}")
        raw = target.read_bytes()
        if files and files.get(path) != digest(raw):
            raise ValueError(f"{root.name}: checksum mismatch for {path}")
        text = raw.decode("utf-8-sig").replace("\r\n", "\n").strip()
        if not text:
            raise ValueError(f"{root.name}: empty file: {path}")
        return text

    checked("Cargo.toml")
    result = {p.relative_to(root).as_posix(): checked(p.relative_to(root).as_posix())
              for p in sorted(root.rglob("*")) if DOCUMENT.fullmatch(p.name) and p.is_file()}
    name, version = package["name"], package["version"]
    sources = HERE / "notice-sources"
    # Reviewed alternatives for archives that lack their own stand-alone license.
    if (name, version) == ("valuable", "0.1.1"):
        result["Upstream MIT license (9efc29b)"] = read_text(sources / "valuable.MIT")
    elif name in PROTOC and version == "3.2.0":
        result["Upstream wrapper MIT license (895c043)"] = read_text(sources / "protoc-bin-vendored.MIT")
        if name != "protoc-bin-vendored":
            path = "include/google/protobuf/any.proto"
            result[path + " (Google notice)"] = checked(path).split("\n\n", 1)[0]
    elif (name, version) in {("crc32c", "0.6.8"), ("r-efi", "5.3.0"), ("wasip2", "1.0.1+wasi-0.2.4"), ("yasna", "0.5.2")}:
        result["Apache-2.0 option"] = apache
        if name == "yasna":
            result["src/lib.rs (notice)"] = checked("src/lib.rs").split("\n\n", 1)[0]
        if name == "crc32c":
            result["README.md (license)"] = checked("README.md").split("## License\n", 1)[1]
    elif (name, version) == ("libsqlite3-sys", "0.28.0"):
        result["sqlite3/sqlite3.c (SQLite 3.45.0)"] = "Public domain. https://www.sqlite.org/copyright.html"
    if not any(
        len(text) > 300 and re.match(r"(?:un)?licen[cs]e|copying|apache-2.0 option|upstream", path, re.I)
        for path, text in result.items()
    ):
        raise ValueError(f"{root.name}: no usable license text, manual review required")
    return result


def render(lock, vendor):
    packages = tomllib.loads(read_text(lock))["package"]
    apache = read_text(lock.with_name("LICENSE"))
    if "Apache License" not in apache or "END OF TERMS AND CONDITIONS" not in apache:
        raise ValueError("expected the Apache 2.0 project LICENSE")
    crates = {}
    for manifest in sorted(vendor.glob("*/Cargo.toml")):
        package = tomllib.loads(read_text(manifest))["package"]
        if package["name"] in {"omnisstream", "omnisstream_backend_api"}:
            # First-party Git sources can inherit their version from a workspace.
            # The lock's full source URL and commit are checked below.
            continue
        key = package["name"], package["version"]
        if key in crates:
            raise ValueError(f"duplicate package {key}")
        crates[key] = (manifest.parent, package)

    texts = {}
    lines = ["OmnisStream third-party notices", "",
             "This inventory covers all Cargo.lock registry entries, including build,",
             "development and platform-specific dependencies. A listing does not imply",
             "that a particular executable contains the component. The numbered texts",
             "below preserve upstream alternatives and notices. Identical texts are shared.",
             "System libraries and container layers require separate review.", ""]
    for entry in sorted(packages, key=lambda p: (p["name"], p["version"])):
        if "source" not in entry:
            continue
        name, version = key = entry["name"], entry["version"]
        lines.append(f"{name} {version}")
        if entry["source"] == CORE and key in {("omnisstream", "0.1.0"), ("omnisstream_backend_api", "0.1.0")}:
            lines += ["  OmnisStream Core, Copyright 2025 OmnisGenomics. Apache-2.0, see LICENSE.",
                      "  " + CORE, ""]
            continue
        if entry["source"] != REGISTRY:
            raise ValueError(f"{key}: unreviewed source")
        if key not in crates:
            raise ValueError(f"{key}: missing vendored source")
        root, package = crates[key]
        if not package.get("license"):
            raise ValueError(f"{key}: missing license declaration")
        lines += [f"  {package['license']}", f"  https://static.crates.io/crates/{name}/{name}-{version}.crate",
                  f"  SHA-256 {entry['checksum']}"]
        if name == "zstd-sys":
            lines.append("  Bundled Zstandard uses the BSD option in zstd/LICENSE.")
        for path, text in sorted(documents(root, package, entry["checksum"], apache).items()):
            number = texts.setdefault(text, len(texts) + 1)
            lines.append(f"  [{number}] {path}")
        lines.append("")
    if not texts:
        raise ValueError("empty registry inventory")
    for text, number in texts.items():
        lines.extend([f"===== [{number}] =====", "", text, ""])
    return "\n".join(lines).encode("utf-8")


def generate(lock, vendor, output):
    document = render(lock, vendor)
    lock_hash = digest(lock.read_text(encoding="utf-8").encode("utf-8"))
    pins = f"{lock_hash}  Cargo.lock\n{digest(document)}  THIRD_PARTY_NOTICES.txt"
    if output is None:
        print(pins, file=sys.stderr)
        sys.stdout.buffer.write(document)
        return
    if read_text(lock.parent / "tools/release-notices.sha256") != pins:
        raise ValueError("unreviewed lock or notice change. Inspect --review before updating release-notices.sha256")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(document)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("Cargo.lock"))
    parser.add_argument("--vendor", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--review", action="store_true", help="preview on stdout, proposed checksums on stderr")
    args = parser.parse_args()
    try:
        generate(args.lock, args.vendor, args.output)
    except (OSError, KeyError, TypeError, IndexError, ValueError) as exc:
        parser.exit(1, f"release notices: {exc}\n")
