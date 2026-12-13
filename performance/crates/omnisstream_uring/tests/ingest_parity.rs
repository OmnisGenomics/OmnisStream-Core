#[cfg(target_os = "linux")]
#[test]
fn ingest_manifest_bytes_match_pread_backend() -> anyhow::Result<()> {
    use omnisstream_uring::{UringConfig, UringIngestBackend};

    let dir = tempfile::tempdir()?;
    let input_path = dir.path().join("input.bin");

    // Deterministic bytes; enough to span multiple parts.
    let mut bytes = Vec::new();
    for i in 0_u32..(128 * 1024) {
        bytes.push((i.wrapping_mul(31) ^ (i >> 3)) as u8);
    }
    std::fs::write(&input_path, &bytes)?;

    let repo_pread = dir.path().join("repo_pread");
    let repo_uring = dir.path().join("repo_uring");
    let part_size = 4096;

    let pread = omnisstream::ingest_file(&repo_pread, &input_path, part_size)?;

    let backend = UringIngestBackend::open(
        &input_path,
        UringConfig {
            queue_depth: 8,
            buffer_count: 8,
            buffer_size: 8 * 1024,
            max_in_flight_parts: 4,
        },
    )?;
    let uring =
        omnisstream::api::ingest_file_with_backend(&repo_uring, &input_path, part_size, backend)?;

    assert_eq!(pread.object_version, uring.object_version);
    assert_eq!(pread.manifest.to_pb_bytes(), uring.manifest.to_pb_bytes());
    Ok(())
}
