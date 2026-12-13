#![forbid(unsafe_code)]

use anyhow::Context as _;

/// Manifest `PartMeta.extensions` key for `SeekTableV1` JSON bytes.
pub const EXT_SEEK_TABLE_V1: &str = "omnisstream_adapters.seek_table.v1";

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct SeekTableV1 {
    pub schema_version: u32,
    pub frame_size: u32,
    pub frames: Vec<FrameV1>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct FrameV1 {
    pub logical_offset: u64,
    pub logical_len: u32,
    pub stored_offset: u64,
    pub stored_len: u32,
}

#[derive(Clone, Debug)]
pub struct CompressedPart {
    pub stored_bytes: Vec<u8>,
    pub seek_table: SeekTableV1,
}

#[derive(Clone, Copy, Debug)]
pub struct FrameRange {
    pub frame_index: usize,
    pub within_frame_offset: u32,
    pub len: u32,
}

pub fn seek_table_to_bytes(table: &SeekTableV1) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(table)?)
}

pub fn seek_table_from_bytes(bytes: &[u8]) -> anyhow::Result<SeekTableV1> {
    Ok(serde_json::from_slice(bytes)?)
}

pub fn compress_zstd_seekable(
    logical_bytes: &[u8],
    frame_size: usize,
    level: i32,
) -> anyhow::Result<CompressedPart> {
    anyhow::ensure!(frame_size > 0, "frame_size must be > 0");

    let mut stored = Vec::new();
    let mut frames = Vec::new();

    let mut logical_offset = 0_u64;
    let mut stored_offset = 0_u64;

    for chunk in logical_bytes.chunks(frame_size) {
        let compressed =
            zstd::stream::encode_all(chunk, level).with_context(|| "zstd encode_all failed")?;
        let stored_len = compressed
            .len()
            .try_into()
            .context("compressed frame too large")?;
        let logical_len = chunk.len().try_into().context("frame too large")?;

        stored.extend_from_slice(&compressed);
        frames.push(FrameV1 {
            logical_offset,
            logical_len,
            stored_offset,
            stored_len,
        });

        logical_offset = logical_offset.saturating_add(chunk.len() as u64);
        stored_offset = stored_offset.saturating_add(compressed.len() as u64);
    }

    Ok(CompressedPart {
        stored_bytes: stored,
        seek_table: SeekTableV1 {
            schema_version: 1,
            frame_size: frame_size
                .try_into()
                .ok()
                .filter(|v: &u32| *v > 0)
                .unwrap_or(u32::MAX),
            frames,
        },
    })
}

pub fn decompress_zstd_seekable(
    stored_bytes: &[u8],
    table: &SeekTableV1,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    for frame in &table.frames {
        let start = usize::try_from(frame.stored_offset).context("stored_offset out of range")?;
        let len = usize::try_from(frame.stored_len).context("stored_len out of range")?;
        let end = start
            .checked_add(len)
            .context("stored frame range overflow")?;
        let slice = stored_bytes
            .get(start..end)
            .context("stored frame out of range")?;

        let decoded = zstd::stream::decode_all(slice).with_context(|| "zstd decode_all failed")?;
        anyhow::ensure!(
            decoded.len() == frame.logical_len as usize,
            "decoded frame len mismatch (expected {}, got {})",
            frame.logical_len,
            decoded.len()
        );
        out.extend_from_slice(&decoded);
    }
    Ok(out)
}

pub fn frames_for_range(table: &SeekTableV1, offset: u64, len: u64) -> Vec<FrameRange> {
    if len == 0 {
        return Vec::new();
    }
    let end = offset.saturating_add(len);

    let mut out = Vec::new();
    for (i, f) in table.frames.iter().enumerate() {
        let fs = f.logical_offset;
        let fe = f.logical_offset.saturating_add(f.logical_len as u64);
        if fe <= offset || fs >= end {
            continue;
        }
        let within_start = offset.saturating_sub(fs);
        let within_end = end.min(fe).saturating_sub(fs);
        out.push(FrameRange {
            frame_index: i,
            within_frame_offset: within_start as u32,
            len: (within_end - within_start) as u32,
        });
    }
    out
}

pub fn read_range(
    stored_bytes: &[u8],
    table: &SeekTableV1,
    offset: u64,
    len: u64,
) -> anyhow::Result<Vec<u8>> {
    let plan = frames_for_range(table, offset, len);
    if plan.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(len as usize);
    for item in plan {
        let f = table
            .frames
            .get(item.frame_index)
            .context("frame index out of range")?;

        let start = usize::try_from(f.stored_offset).context("stored_offset out of range")?;
        let len = usize::try_from(f.stored_len).context("stored_len out of range")?;
        let end = start.checked_add(len).context("stored range overflow")?;
        let slice = stored_bytes
            .get(start..end)
            .context("stored frame out of range")?;

        let decoded = zstd::stream::decode_all(slice).with_context(|| "zstd decode_all failed")?;
        anyhow::ensure!(
            decoded.len() == f.logical_len as usize,
            "decoded frame len mismatch (expected {}, got {})",
            f.logical_len,
            decoded.len()
        );

        let ws = item.within_frame_offset as usize;
        let we = ws + item.len as usize;
        out.extend_from_slice(&decoded[ws..we]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_decompress_roundtrip() {
        let bytes = b"hello world\nthis is a test\n".repeat(10_000);
        let c = compress_zstd_seekable(&bytes, 64 * 1024, 3).unwrap();
        let d = decompress_zstd_seekable(&c.stored_bytes, &c.seek_table).unwrap();
        assert_eq!(d, bytes);
    }

    #[test]
    fn range_reads_decompress_only_needed_frames() {
        let bytes = b"abcdefghijklmnopqrstuvwxyz".repeat(10_000);
        let c = compress_zstd_seekable(&bytes, 1024, 3).unwrap();

        let offset = 1500_u64;
        let len = 2000_u64;

        let plan = frames_for_range(&c.seek_table, offset, len);
        assert!(!plan.is_empty());
        assert!(plan.len() < c.seek_table.frames.len());

        let got = read_range(&c.stored_bytes, &c.seek_table, offset, len).unwrap();
        assert_eq!(got, bytes[offset as usize..(offset + len) as usize]);
    }
}
