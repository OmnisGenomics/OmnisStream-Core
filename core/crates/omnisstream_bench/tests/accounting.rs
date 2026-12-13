use std::fs;
use std::process::Command;

use serde_json::Value;

fn run(input: &[u8], invalid_temp_dir: bool) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("input.bin");
    let report = temp.path().join("bench.json");
    fs::write(&source, input).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_omnisstream_bench"));
    command
        .current_dir(temp.path())
        .args([
            "--range-ops",
            "5",
            "--range-len-kib",
            "64",
            "--bench-decompression",
        ])
        .arg("--input-file")
        .arg(&source)
        .arg("--out")
        .arg(&report);
    if invalid_temp_dir {
        // A regular file cannot hold the benchmark's temporary repository.
        command.env("TMPDIR", &source);
    }
    let output = command.output().unwrap();
    assert_eq!(
        output.status.success(),
        !input.is_empty() && !invalid_temp_dir
    );
    let json: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(json["params"]["file_size_bytes"], input.len());
    assert_eq!(json["params"]["range_ops"], 5);
    assert_eq!(json["params"]["range_len_bytes"], 65536);
    json["results"].clone()
}

fn check_failed(results: Value) {
    for stage in ["ingest", "verify", "decompress", "range_reads"] {
        let row = &results[stage];
        assert_eq!(row["ok"], false);
        assert!(row["error"].is_string());
        assert_eq!(row["bytes"], 0);
        assert_eq!(row["bytes_per_sec"], 0.0);
        if stage == "range_reads" {
            assert_eq!(row["skipped"], true);
            assert_eq!(row["ops"], 0);
            assert_eq!(row["ops_per_sec"], 0.0);
        } else {
            assert_eq!(row["parts"], 0);
        }
    }
}

#[test]
fn empty_ingest_does_not_credit_skipped_ranges() {
    check_failed(run(&[], false));
}

#[cfg(unix)]
#[test]
fn setup_failure_does_not_credit_requested_bytes() {
    check_failed(run(b"valid input", true));
}

#[test]
fn successful_ranges_credit_only_the_clipped_length() {
    let results = run(b"abc", false);
    for stage in ["ingest", "verify", "decompress"] {
        assert_eq!(results[stage]["ok"], true);
        assert_eq!(results[stage]["bytes"], 3);
        assert_eq!(results[stage]["parts"], 1);
    }
    assert_eq!(results["range_reads"]["ok"], true);
    assert_eq!(results["range_reads"]["ops"], 5);
    assert_eq!(results["range_reads"]["bytes"], 15);
}
