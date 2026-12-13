use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn benchmark(out: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_omnisstream_enterprise_bench"));
    cmd.arg("--out-dir").arg(out);
    cmd.args(["--range-ops", "2"]);
    cmd
}

#[test]
fn external_input_uses_exact_bytes_and_counts_partial_parts() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source.bin");
    let size = 1024 * 1024 + 17;
    fs::File::create(&source)?.set_len(size)?;

    // Force a deterministic backend failure before any kernel-specific operations.
    let out = benchmark(dir.path())
        .arg("--input")
        .arg(source)
        .args(["--part-size-mib", "1", "--uring-queue-depth", "0"])
        .output()?;
    assert!(!out.status.success());

    let pread: Value = serde_json::from_slice(&fs::read(dir.path().join("bench_pread.json"))?)?;
    assert_eq!(pread["params"]["file_size_bytes"], size);
    for stage in ["ingest", "verify"] {
        let measurement = &pread["results"][stage];
        assert_eq!(measurement["ok"], true);
        assert_eq!(measurement["bytes"], size);
        assert_eq!(measurement["parts"], 2);
        let rate = measurement["bytes_per_sec"].as_f64().unwrap();
        let time = measurement["wall_seconds"].as_f64().unwrap();
        assert!((rate * time - size as f64).abs() < 0.01);
    }
    assert_eq!(pread["results"]["range_reads"]["ok"], true);
    assert_eq!(pread["results"]["range_reads"]["bytes"], 2 * 64 * 1024);

    let uring: Value = serde_json::from_slice(&fs::read(dir.path().join("bench_uring.json"))?)?;
    for stage in ["ingest", "verify", "range_reads"] {
        let measurement = &uring["results"][stage];
        assert_eq!(measurement["ok"], false);
        assert_eq!(measurement["bytes"], 0);
        assert_eq!(measurement["bytes_per_sec"], 0.0);
    }
    Ok(())
}

#[test]
fn invalid_input_is_rejected_before_writing_reports() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source.bin");
    for (size, reason) in [(0, "empty"), (17, "does not match")] {
        fs::File::create(&source)?.set_len(size)?;
        let out = benchmark(dir.path())
            .arg("--input")
            .arg(&source)
            .args(["--file-size-mib", "1"])
            .output()?;
        assert!(!out.status.success());
        assert!(String::from_utf8(out.stderr)?.contains(reason));
        assert!(!dir.path().join("bench_pread.json").exists());
        assert!(!dir.path().join("bench_uring.json").exists());
    }
    Ok(())
}
