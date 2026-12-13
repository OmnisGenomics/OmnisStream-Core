"""Offline regression tests. Run python3 -B tools/test_release_notices.py."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import release_notices as tool


class NoticeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.vendor = root / "vendor"
        self.crate = self.vendor / "fixture"
        self.crate.mkdir(parents=True)
        self.out = root / "out" / "THIRD_PARTY_NOTICES.txt"
        self.lock = root / "Cargo.lock"
        self.lock.write_text(f'[[package]]\nname="example"\nversion="1"\nsource="{tool.REGISTRY}"\nchecksum="{"a"*64}"\n')
        self.license = (tool.HERE.parent / "LICENSE").read_bytes()
        (root / "LICENSE").write_bytes(self.license)
        (self.crate / "LICENSE").write_bytes(self.license)
        (self.crate / "NOTICE").write_text("Upstream attribution")
        self.manifest = self.crate / "Cargo.toml"
        self.manifest.write_text('[package]\nname="example"\nversion="1"\nlicense="Apache-2.0"\n')
        self.checksums = self.crate / ".cargo-checksum.json"
        self.metadata = {"package": "a" * 64, "files": {}}
        self.write_metadata()
        expected = tool.render(self.lock, self.vendor)
        (root / "tools").mkdir()
        self.policy = root / "tools/release-notices.sha256"
        self.policy.write_text(f"{tool.digest(self.lock.read_bytes())}  Cargo.lock\n"
                               f"{tool.digest(expected)}  THIRD_PARTY_NOTICES.txt\n")

    def write_metadata(self):
        self.checksums.write_text(json.dumps(self.metadata))

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            tool.generate(self.lock, self.vendor, self.out)
        self.assertFalse(self.out.exists())

    def test_nix_and_cargo_lookups_match(self):
        tool.generate(self.lock, self.vendor, self.out)
        expected = self.out.read_bytes()
        self.assertIn(b"Upstream attribution", expected)
        self.metadata["files"] = {f.name: tool.digest(f.read_bytes()) for f in self.crate.iterdir()}
        self.write_metadata()
        self.crate.rename(self.vendor / "example-1")
        tool.generate(self.lock, self.vendor, self.out)
        self.assertEqual(self.out.read_bytes(), expected)

    def test_bad_package_identity(self):
        self.manifest.write_text(self.manifest.read_text().replace('version="1"', 'version="2"'))
        self.reject("missing vendored")

    def test_bad_archive_digest(self):
        self.metadata["package"] = "b" * 64
        self.write_metadata()
        self.reject("package checksum")

    def test_bad_file_digest(self):
        self.metadata["files"] = {"Cargo.toml": tool.digest(self.manifest.read_bytes()), "LICENSE": "b" * 64}
        self.write_metadata()
        self.reject("checksum mismatch for LICENSE")

    def test_attribution_alone_is_insufficient(self):
        (self.crate / "LICENSE").unlink()
        self.reject("no usable license")

    def test_changed_notices_are_held_even_with_empty_nix_file_map(self):
        (self.crate / "NOTICE").write_text("Unexpected change")
        self.reject("unreviewed lock or notice")

    def test_changed_lock_is_held(self):
        self.lock.write_text(self.lock.read_text() + "# changed\n")
        self.reject("unreviewed lock or notice")

    def test_unrecognized_git_package(self):
        self.lock.write_text(self.lock.read_text().replace(tool.REGISTRY, "git+https://example.invalid/other"))
        self.reject("unreviewed source")


if __name__ == "__main__":
    unittest.main()
