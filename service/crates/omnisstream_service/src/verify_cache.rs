use std::io;
use std::path::Path;
use std::time::Instant;

use bytes::Bytes;
use futures_util::{stream::BoxStream, StreamExt as _};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};
use tokio_util::io::ReaderStream;

use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::metrics::{Metrics, Route};

const MEMORY_BODY: u64 = 256 * 1024;

// Always hash and copy from the same stream. File metadata cannot prove
// the contents of a second open, even when length and timestamp agree.
pub(crate) async fn verify_part(
    disk: &DiskIo,
    metrics: &Metrics,
    route: Route,
    part: PartSlice<'_>,
    mut output: Option<&mut StagedBody>,
) -> Result<(), ApiError> {
    let end = part
        .offset
        .checked_add(part.len)
        .filter(|end| *end <= part.stored_len)
        .ok_or_else(|| ApiError::CorruptData("slice exceeds stored part".into()))?;
    let start = Instant::now();
    let mut stream = disk
        .stream_file_range(part.path.to_owned(), 0, part.stored_len, route)
        .await?;
    let mut digest = blake3::Hasher::new();
    let mut crc = 0;
    let mut position = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(read_error)?;
        digest.update(&chunk);
        crc = crc32c::crc32c_append(crc, &chunk);
        let n = chunk.len() as u64;
        let lo = part.offset.saturating_sub(position).min(n) as usize;
        let hi = end.saturating_sub(position).min(n) as usize;
        if let Some(out) = output.as_deref_mut() {
            if lo < hi {
                out.push(&chunk[lo..hi]).await?;
            }
        }
        position += n;
    }

    metrics.observe_part_verify_seconds(start.elapsed().as_micros().min(u64::MAX as u128) as u64);
    if position != part.stored_len
        || digest.finalize().as_bytes() != &part.digest
        || part.crc32c.is_some_and(|expected| expected != crc)
    {
        metrics.inc_part_verify_fail();
        return Err(ApiError::CorruptData(format!(
            "part digest or length mismatch for {}",
            part.path.display()
        )));
    }
    Ok(())
}

pub(crate) struct PartSlice<'a> {
    pub path: &'a Path,
    pub stored_len: u64,
    pub digest: [u8; 32],
    pub crc32c: Option<u32>,
    pub offset: u64,
    pub len: u64,
}

// A response is private until all overlapping parts pass their checks.
// Copy only the requested bytes. One unnamed file serves the entire response,
// so memory and open file counts stay bounded across large multipart reads.
pub(crate) struct StagedBody {
    data: Storage,
    remaining: u64,
}

enum Storage {
    Memory(Vec<u8>),
    File(tokio::fs::File),
}

fn read_error(e: io::Error) -> ApiError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        ApiError::CorruptData("unexpected EOF reading part".into())
    } else {
        ApiError::Io(format!("failed to read part: {e}"))
    }
}
fn stage_error(e: io::Error) -> ApiError {
    ApiError::Io(format!("failed to stage verified response: {e}"))
}

impl StagedBody {
    pub async fn new(len: u64) -> Result<Self, ApiError> {
        let data = if len <= MEMORY_BODY {
            Storage::Memory(Vec::with_capacity(len as usize))
        } else {
            let file = tokio::task::spawn_blocking(tempfile::tempfile)
                .await
                .map_err(|_| ApiError::Internal("temporary file task failed".into()))?
                .map_err(stage_error)?;
            Storage::File(tokio::fs::File::from_std(file))
        };
        Ok(Self {
            data,
            remaining: len,
        })
    }

    async fn push(&mut self, bytes: &[u8]) -> Result<(), ApiError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| ApiError::CorruptData("response exceeds expected length".into()))?;
        match &mut self.data {
            Storage::Memory(buf) => buf.extend_from_slice(bytes),
            Storage::File(file) => file.write_all(bytes).await.map_err(stage_error)?,
        }
        Ok(())
    }

    pub async fn finish(self) -> Result<BoxStream<'static, Result<Bytes, io::Error>>, ApiError> {
        if self.remaining != 0 {
            return Err(ApiError::CorruptData(
                "response shorter than expected".into(),
            ));
        }
        Ok(match self.data {
            Storage::Memory(buf) => {
                Box::pin(futures_util::stream::once(async move { Ok(buf.into()) }))
            }
            Storage::File(mut file) => {
                file.flush().await.map_err(stage_error)?;
                file.rewind().await.map_err(stage_error)?;
                Box::pin(ReaderStream::with_capacity(file, 64 * 1024))
            }
        })
    }
}
