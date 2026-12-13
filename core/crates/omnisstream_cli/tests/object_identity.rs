// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;
use std::process::Command;

fn reject_object(repo: &Path, id: &str, message: &str) {
    let destination = repo.join("result");
    fs::write(&destination, b"preserve").unwrap();
    for command in [
        "cat-object",
        "range-object",
        "get-object",
        "verify-object",
        "inspect-object",
    ] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_omnisstream"));
        cli.arg("--repo").arg(repo).arg(command).arg(id);
        if command == "range-object" {
            cli.args(["0", "1"]);
        }
        if command == "get-object" {
            cli.arg(&destination);
        }
        let result = cli.output().unwrap();
        assert!(
            !result.status.success(),
            "{command} accepted invalid metadata"
        );
        assert!(result.stdout.is_empty(), "{command} emitted bytes");
        let reason = String::from_utf8_lossy(&result.stderr);
        assert!(reason.contains(message), "{command}: {reason}");
        assert_eq!(fs::read(&destination).unwrap(), b"preserve");
    }
}

#[test]
fn native_reads_require_the_published_object_and_ordered_parts() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let ingest = |name: &str, bytes: &[u8]| {
        let input = dir.path().join(name);
        fs::write(&input, bytes).unwrap();
        omnisstream::ingest_file(&repo, input, 4).unwrap()
    };
    let old = ingest("sample", b"bbbbaaaa");
    let other = ingest("other", b"aaaabbbb");
    let current = ingest("sample", b"aaaabbbb");
    assert_eq!(other.object_version, current.object_version);
    fs::copy(other.manifest_path, &current.manifest_path).unwrap();
    reject_object(&repo, "sample", "manifest object ID");
    fs::copy(old.manifest_path, &current.manifest_path).unwrap();
    reject_object(&repo, "sample", "manifest parts");
    fs::write(&current.manifest_path, current.manifest.to_pb_bytes()).unwrap();
    fs::remove_file(repo.join("objects/sample/latest")).unwrap();
    reject_object(&repo, "sample", "latest");
}

#[test]
fn relative_paths_cannot_disable_native_version_checks() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let input = dir.path().join("vector-minimal");
    fs::write(&input, b"other bytes").unwrap();
    let current = omnisstream::ingest_file(&repo, input, 4).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/omnisstream-spec/test-vectors/vector-minimal/manifest.pb");
    fs::copy(fixture, current.manifest_path).unwrap();
    reject_object(&repo, "vector-minimal", "manifest parts");
}
