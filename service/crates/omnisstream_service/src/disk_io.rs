use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use async_stream::try_stream;
use bytes::Bytes;
use futures_util::stream::BoxStream;
use tokio::io::AsyncWriteExt as _;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::DiskBackend;
use crate::error::ApiError;
use crate::metrics::{Metrics, Route};
use crate::storage::StorageRecommendations;
use crate::ServiceConfig;

#[derive(Clone)]
pub(crate) struct DiskIo {
    inner: Arc<DiskIoInner>,
}

struct DiskIoInner {
    backend: DiskIoBackend,
    backend_label: &'static str,
    metrics: Arc<Metrics>,
    pool: BufferPool,
    direct_io: bool,
    io_alignment_bytes: usize,
}

enum DiskIoBackend {
    Posix,
    Uring(UringBackend),
}

struct UringBackend {
    runtime: omnisstream_service_uring::UringRuntime,
}

impl DiskIo {
    pub(crate) fn new(
        cfg: &ServiceConfig,
        rec: &StorageRecommendations,
        metrics: Arc<Metrics>,
    ) -> Result<Self, ApiError> {
        let io_alignment_bytes = rec.io_alignment_bytes.max(1) as usize;

        if cfg.direct_io {
            if cfg.uring_buffer_size < io_alignment_bytes {
                return Err(ApiError::InvalidArgument(format!(
                    "uring_buffer_size must be >= io_alignment_bytes for direct_io ({} < {})",
                    cfg.uring_buffer_size, io_alignment_bytes
                )));
            }
            if !cfg.uring_buffer_size.is_multiple_of(io_alignment_bytes) {
                return Err(ApiError::InvalidArgument(format!(
                    "uring_buffer_size must be a multiple of io_alignment_bytes for direct_io ({} % {} != 0)",
                    cfg.uring_buffer_size, io_alignment_bytes
                )));
            }
        }

        let pool = BufferPool::new(
            cfg.uring_buffer_size,
            cfg.uring_buffer_count,
            io_alignment_bytes,
        )
        .map_err(|e| ApiError::Io(format!("failed to init buffer pool: {e}")))?;

        if cfg.direct_io {
            #[cfg(target_os = "linux")]
            probe_direct_io(&cfg.parts_root, io_alignment_bytes)?;
        }

        let backend = match cfg.disk_backend {
            DiskBackend::Posix => DiskIoBackend::Posix,
            DiskBackend::Uring => DiskIoBackend::Uring(UringBackend {
                runtime: omnisstream_service_uring::UringRuntime::new(
                    omnisstream_service_uring::UringConfig {
                        queue_depth: cfg.uring_queue_depth,
                    },
                )
                .map_err(|e| ApiError::Io(format!("failed to init io_uring runtime: {e}")))?,
            }),
        };

        Ok(Self {
            inner: Arc::new(DiskIoInner {
                backend,
                backend_label: cfg.disk_backend.as_str(),
                metrics,
                pool,
                direct_io: cfg.direct_io,
                io_alignment_bytes,
            }),
        })
    }

    async fn open_read(&self, path: &Path) -> Result<tokio::fs::File, ApiError> {
        #[cfg(target_os = "linux")]
        if self.inner.direct_io {
            let file = tokio::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)
                .await
                .map_err(|e| {
                    ApiError::Io(format!("failed to open file {}: {e}", path.display()))
                })?;
            return Ok(file);
        }

        tokio::fs::File::open(path)
            .await
            .map_err(|e| ApiError::Io(format!("failed to open file {}: {e}", path.display())))
    }

    pub(crate) async fn open_new_write(&self, path: &Path) -> Result<tokio::fs::File, ApiError> {
        #[cfg(target_os = "linux")]
        if self.inner.direct_io {
            return tokio::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)
                .await
                .map_err(|e| {
                    ApiError::Io(format!("failed to create file {}: {e}", path.display()))
                });
        }

        tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .await
            .map_err(|e| ApiError::Io(format!("failed to create file {}: {e}", path.display())))
    }

    pub(crate) async fn stream_file_range(
        &self,
        path: PathBuf,
        offset: u64,
        len: u64,
        route: Route,
    ) -> Result<BoxStream<'static, Result<Bytes, io::Error>>, ApiError> {
        if len == 0 {
            return Ok(Box::pin(futures_util::stream::empty::<
                Result<Bytes, io::Error>,
            >()));
        }

        match &self.inner.backend {
            DiskIoBackend::Posix => {
                let mut file = self.open_read(&path).await?;
                file.seek(std::io::SeekFrom::Start(offset))
                    .await
                    .map_err(|e| {
                        ApiError::Io(format!("failed to seek file {}: {e}", path.display()))
                    })?;

                let metrics = self.inner.metrics.clone();
                let pool = self.inner.pool.clone();
                let backend_label = self.inner.backend_label;
                let direct_io = self.inner.direct_io;
                let io_alignment_bytes = self.inner.io_alignment_bytes;

                let stream = try_stream! {
                    let mut file = file;
                    let mut remaining = len;
                    while remaining > 0 {
                        let read_len = remaining.min(pool.buf_size() as u64) as usize;
                        let req_len = if direct_io {
                            round_up_usize(read_len, io_alignment_bytes)
                        } else {
                            read_len
                        };
                        let (mut buf, wait_micros) = pool.acquire().await;
                        metrics.observe_uring_buffer_wait_seconds(wait_micros);

                        let start = Instant::now();
                        let n = file.read(&mut buf.buf_mut()[..req_len]).await?;
                        let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                        metrics.observe_disk_read_seconds(backend_label, route, micros);

                        let n = n.min(read_len);
                        if n == 0 {
                            Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("unexpected EOF while reading {}", path.display()),
                            ))?;
                        }

                        remaining = remaining.saturating_sub(n as u64);
                        yield buf.into_bytes(n);
                    }
                };

                Ok(Box::pin(stream))
            }
            DiskIoBackend::Uring(uring) => {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd as _;

                    let file = self.open_read(&path).await?;
                    let fd = file.as_raw_fd();

                    let metrics = self.inner.metrics.clone();
                    let pool = self.inner.pool.clone();
                    let backend_label = self.inner.backend_label;
                    let runtime = uring.runtime.clone();
                    let direct_io = self.inner.direct_io;
                    let io_alignment_bytes = self.inner.io_alignment_bytes;

                    let stream = try_stream! {
                        let _file = file;
                        let mut pos = offset;
                        let mut remaining = len;
                        while remaining > 0 {
                            let read_len = remaining.min(pool.buf_size() as u64) as usize;
                            let req_len = if direct_io {
                                round_up_usize(read_len, io_alignment_bytes)
                            } else {
                                read_len
                            };
                            let (mut buf, wait_micros) = pool.acquire().await;
                            metrics.observe_uring_buffer_wait_seconds(wait_micros);

                            let start = Instant::now();
                            let raw = buf.take_buf();
                            let (raw, res) = runtime.read_at(fd, pos, raw, req_len).await;
                            buf.replace_buf(raw);
                            let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                            metrics.observe_disk_read_seconds(backend_label, route, micros);
                            metrics.set_uring_inflight(runtime.inflight());
                            metrics.set_uring_queue_depth(runtime.queue_depth() as u64);

                            let n = res?;
                            let n = n.min(read_len);
                            if n == 0 {
                                Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    format!("unexpected EOF while reading {}", path.display()),
                                ))?;
                            }

                            remaining = remaining.saturating_sub(n as u64);
                            pos = pos.saturating_add(n as u64);
                            yield buf.into_bytes(n);
                        }
                        drop(_file);
                    };

                    Ok(Box::pin(stream))
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (uring, offset);
                    Err(ApiError::InvalidArgument(
                        "io_uring backend is only supported on Linux".to_string(),
                    ))
                }
            }
        }
    }

    pub(crate) fn writer<'a>(
        &'a self,
        file: &'a mut tokio::fs::File,
        route: Route,
    ) -> DiskIoWriter<'a> {
        DiskIoWriter::new(&self.inner, file, route)
    }

    pub(crate) async fn blake3_digest(
        &self,
        path: &Path,
        expected_len: u64,
        route: Route,
    ) -> Result<[u8; 32], ApiError> {
        let mut hasher = blake3::Hasher::new();
        let mut remaining = expected_len;
        let mut pos = 0_u64;
        let direct_io = self.inner.direct_io;
        let io_alignment_bytes = self.inner.io_alignment_bytes;

        match &self.inner.backend {
            DiskIoBackend::Posix => {
                let mut file = self.open_read(path).await?;

                while remaining > 0 {
                    let read_len = remaining.min(self.inner.pool.buf_size() as u64) as usize;
                    let req_len = if direct_io {
                        round_up_usize(read_len, io_alignment_bytes)
                    } else {
                        read_len
                    };
                    let (mut buf, wait_micros) = self.inner.pool.acquire().await;
                    self.inner
                        .metrics
                        .observe_uring_buffer_wait_seconds(wait_micros);

                    let start = Instant::now();
                    let n = file
                        .read(&mut buf.buf_mut()[..req_len])
                        .await
                        .map_err(|e| {
                            ApiError::Io(format!("failed to read {}: {e}", path.display()))
                        })?;
                    let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    self.inner.metrics.observe_disk_read_seconds(
                        self.inner.backend_label,
                        route,
                        micros,
                    );

                    let n = n.min(read_len);
                    if n == 0 {
                        return Err(ApiError::CorruptData(format!(
                            "unexpected EOF while reading {}",
                            path.display()
                        )));
                    }
                    hasher.update(&buf.buf_mut()[..n]);
                    remaining = remaining.saturating_sub(n as u64);
                }
            }
            DiskIoBackend::Uring(uring) => {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd as _;

                    let file = self.open_read(path).await?;
                    let fd = file.as_raw_fd();

                    while remaining > 0 {
                        let read_len = remaining.min(self.inner.pool.buf_size() as u64) as usize;
                        let req_len = if direct_io {
                            round_up_usize(read_len, io_alignment_bytes)
                        } else {
                            read_len
                        };
                        let (mut buf, wait_micros) = self.inner.pool.acquire().await;
                        self.inner
                            .metrics
                            .observe_uring_buffer_wait_seconds(wait_micros);

                        let start = Instant::now();
                        let raw = buf.take_buf();
                        let (raw, res) = uring.runtime.read_at(fd, pos, raw, req_len).await;
                        buf.replace_buf(raw);
                        let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                        self.inner.metrics.observe_disk_read_seconds(
                            self.inner.backend_label,
                            route,
                            micros,
                        );
                        self.inner
                            .metrics
                            .set_uring_inflight(uring.runtime.inflight());
                        self.inner
                            .metrics
                            .set_uring_queue_depth(uring.runtime.queue_depth() as u64);

                        let n = res.map_err(|e| {
                            ApiError::Io(format!("failed to read {}: {e}", path.display()))
                        })?;
                        let n = n.min(read_len);
                        if n == 0 {
                            return Err(ApiError::CorruptData(format!(
                                "unexpected EOF while reading {}",
                                path.display()
                            )));
                        }
                        hasher.update(&buf.buf_mut()[..n]);
                        remaining = remaining.saturating_sub(n as u64);
                        pos = pos.saturating_add(n as u64);
                    }
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (path, expected_len, pos, remaining, uring);
                    return Err(ApiError::InvalidArgument(
                        "io_uring backend is only supported on Linux".to_string(),
                    ));
                }
            }
        }

        Ok(*hasher.finalize().as_bytes())
    }
}

#[derive(Clone)]
struct BufferPool {
    inner: Arc<BufferPoolInner>,
}

struct BufferPoolInner {
    buf_size: usize,
    buf_align: usize,
    available: std::sync::Mutex<Vec<omnisstream_service_uring::AlignedBuffer>>,
    semaphore: Arc<Semaphore>,
}

impl BufferPool {
    fn new(buf_size: usize, buf_count: usize, buf_align: usize) -> io::Result<Self> {
        let mut bufs = Vec::with_capacity(buf_count);
        for _ in 0..buf_count {
            bufs.push(omnisstream_service_uring::AlignedBuffer::new_zeroed(
                buf_size, buf_align,
            )?);
        }
        Ok(Self {
            inner: Arc::new(BufferPoolInner {
                buf_size,
                buf_align,
                available: std::sync::Mutex::new(bufs),
                semaphore: Arc::new(Semaphore::new(buf_count)),
            }),
        })
    }

    fn buf_size(&self) -> usize {
        self.inner.buf_size
    }

    async fn acquire(&self) -> (PooledBuffer, u64) {
        let start = Instant::now();
        let permit = self
            .inner
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .expect("buffer pool semaphore closed");
        let wait_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;

        let buf = self
            .inner
            .available
            .lock()
            .expect("buffer pool mutex poisoned")
            .pop()
            .unwrap_or_else(|| {
                omnisstream_service_uring::AlignedBuffer::new_zeroed(
                    self.inner.buf_size,
                    self.inner.buf_align,
                )
                .unwrap_or_else(|_| {
                    omnisstream_service_uring::AlignedBuffer::new_zeroed(1, 1).unwrap()
                })
            });
        (
            PooledBuffer {
                buf: Some(buf),
                available: Arc::clone(&self.inner),
                permit: Some(permit),
            },
            wait_micros,
        )
    }
}

struct PooledBuffer {
    buf: Option<omnisstream_service_uring::AlignedBuffer>,
    available: Arc<BufferPoolInner>,
    permit: Option<OwnedSemaphorePermit>,
}

impl PooledBuffer {
    fn buf_mut(&mut self) -> &mut [u8] {
        self.buf
            .as_mut()
            .expect("pooled buffer missing backing buffer")
            .as_mut_slice()
    }

    fn take_buf(&mut self) -> omnisstream_service_uring::AlignedBuffer {
        self.buf
            .take()
            .expect("pooled buffer missing backing buffer")
    }

    fn replace_buf(&mut self, buf: omnisstream_service_uring::AlignedBuffer) {
        self.buf = Some(buf);
    }

    fn into_bytes(self, len: usize) -> Bytes {
        let mut this = self;
        Bytes::from_owner(PooledBytesOwner {
            buf: Some(this.take_buf()),
            len,
            available: Arc::clone(&this.available),
            _permit: this
                .permit
                .take()
                .expect("pooled buffer missing semaphore permit"),
        })
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else {
            return;
        };
        self.available
            .available
            .lock()
            .expect("buffer pool mutex poisoned")
            .push(buf);
    }
}

struct PooledBytesOwner {
    buf: Option<omnisstream_service_uring::AlignedBuffer>,
    len: usize,
    available: Arc<BufferPoolInner>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for PooledBytesOwner {
    fn as_ref(&self) -> &[u8] {
        let buf = self.buf.as_ref().expect("pooled bytes missing buffer");
        let len = self.len.min(buf.len());
        &buf.as_slice()[..len]
    }
}

impl Drop for PooledBytesOwner {
    fn drop(&mut self) {
        let Some(buf) = self.buf.take() else {
            return;
        };
        self.available
            .available
            .lock()
            .expect("buffer pool mutex poisoned")
            .push(buf);
    }
}

pub(crate) struct DiskIoWriter<'a> {
    inner: &'a DiskIoInner,
    file: &'a mut tokio::fs::File,
    route: Route,
    disk_offset: u64,
    logical_len: u64,
    direct_buf: Option<PooledBuffer>,
    direct_filled: usize,
}

impl<'a> DiskIoWriter<'a> {
    fn new(inner: &'a DiskIoInner, file: &'a mut tokio::fs::File, route: Route) -> Self {
        Self {
            inner,
            file,
            route,
            disk_offset: 0,
            logical_len: 0,
            direct_buf: None,
            direct_filled: 0,
        }
    }

    pub async fn write_chunk(&mut self, data: Bytes) -> io::Result<()> {
        if !self.inner.direct_io {
            return self.write_chunk_unbuffered(data).await;
        }
        self.write_chunk_direct(data).await
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        if !self.inner.direct_io {
            return Ok(());
        }

        let Some(mut buf) = self.direct_buf.take() else {
            return Ok(());
        };
        if self.direct_filled == 0 {
            return Ok(());
        }

        let align = self.inner.io_alignment_bytes.max(1);
        let padded = round_up_usize(self.direct_filled, align);
        if padded > buf.buf_mut().len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct IO buffer too small for padded flush",
            ));
        }
        buf.buf_mut()[self.direct_filled..padded].fill(0_u8);

        self.flush_buf(&mut buf, padded).await?;
        let logical_len = self.logical_len;
        self.file.set_len(logical_len).await?;

        // Return buffer to pool.
        drop(buf);
        Ok(())
    }

    async fn write_chunk_unbuffered(&mut self, data: Bytes) -> io::Result<()> {
        match &self.inner.backend {
            DiskIoBackend::Posix => {
                let start = Instant::now();
                self.file.write_all(&data).await?;
                let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                self.inner.metrics.observe_disk_write_seconds(
                    self.inner.backend_label,
                    self.route,
                    micros,
                );
                self.disk_offset = self.disk_offset.saturating_add(data.len() as u64);
                self.logical_len = self.logical_len.saturating_add(data.len() as u64);
                Ok(())
            }
            DiskIoBackend::Uring(uring) => {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd as _;

                    let fd = self.file.as_raw_fd();
                    let mut written = 0_usize;
                    while written < data.len() {
                        let chunk = data.slice(written..);
                        let start = Instant::now();
                        let n = uring
                            .runtime
                            .write_at_bytes(fd, self.disk_offset, chunk)
                            .await?;
                        let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                        self.inner.metrics.observe_disk_write_seconds(
                            self.inner.backend_label,
                            self.route,
                            micros,
                        );
                        self.inner
                            .metrics
                            .set_uring_inflight(uring.runtime.inflight());
                        self.inner
                            .metrics
                            .set_uring_queue_depth(uring.runtime.queue_depth() as u64);
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "io_uring write returned 0 bytes",
                            ));
                        }
                        self.disk_offset = self.disk_offset.saturating_add(n as u64);
                        self.logical_len = self.logical_len.saturating_add(n as u64);
                        written = written.saturating_add(n);
                    }
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (data, uring);
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "io_uring backend is only supported on Linux",
                    ))
                }
            }
        }
    }

    async fn write_chunk_direct(&mut self, mut data: Bytes) -> io::Result<()> {
        let align = self.inner.io_alignment_bytes.max(1);

        while !data.is_empty() {
            if self.direct_buf.is_none() {
                let (buf, wait_micros) = self.inner.pool.acquire().await;
                self.inner
                    .metrics
                    .observe_uring_buffer_wait_seconds(wait_micros);
                self.direct_buf = Some(buf);
                self.direct_filled = 0;
            }

            let mut buf = self
                .direct_buf
                .take()
                .expect("direct_buf missing unexpectedly");
            let cap = buf.buf_mut().len();

            if self.direct_filled == cap {
                self.flush_buf(&mut buf, cap).await?;
                self.direct_filled = 0;
            }

            let avail = cap.saturating_sub(self.direct_filled);
            let take = avail.min(data.len());
            buf.buf_mut()[self.direct_filled..self.direct_filled + take]
                .copy_from_slice(&data[..take]);
            self.direct_filled += take;
            self.logical_len = self.logical_len.saturating_add(take as u64);
            data = data.slice(take..);

            if self.direct_filled == cap {
                self.flush_buf(&mut buf, cap).await?;
                self.direct_filled = 0;
            }

            self.direct_buf = Some(buf);
        }

        // Keep any remainder buffered for finish().
        if self.direct_filled > 0 && self.direct_filled.is_multiple_of(align) {
            // If we end on an aligned boundary, flush immediately to reduce fsync latency later.
            let cap = self.direct_filled;
            let mut buf = self
                .direct_buf
                .take()
                .expect("direct_buf missing unexpectedly");
            self.flush_buf(&mut buf, cap).await?;
            self.direct_buf = Some(buf);
            self.direct_filled = 0;
        }

        Ok(())
    }

    async fn flush_buf(&mut self, buf: &mut PooledBuffer, len: usize) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }

        match &self.inner.backend {
            DiskIoBackend::Posix => {
                let start = Instant::now();
                self.file.write_all(&buf.buf_mut()[..len]).await?;
                let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                self.inner.metrics.observe_disk_write_seconds(
                    self.inner.backend_label,
                    self.route,
                    micros,
                );
                self.disk_offset = self.disk_offset.saturating_add(len as u64);
                Ok(())
            }
            DiskIoBackend::Uring(uring) => {
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd as _;

                    let fd = self.file.as_raw_fd();
                    let start = Instant::now();
                    let raw = buf.take_buf();
                    let (raw, res) = uring.runtime.write_at(fd, self.disk_offset, raw, len).await;
                    buf.replace_buf(raw);
                    let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    self.inner.metrics.observe_disk_write_seconds(
                        self.inner.backend_label,
                        self.route,
                        micros,
                    );
                    self.inner
                        .metrics
                        .set_uring_inflight(uring.runtime.inflight());
                    self.inner
                        .metrics
                        .set_uring_queue_depth(uring.runtime.queue_depth() as u64);

                    let n = res?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "io_uring write returned 0 bytes",
                        ));
                    }
                    if n != len {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("io_uring write returned short write ({n} != {len})"),
                        ));
                    }
                    self.disk_offset = self.disk_offset.saturating_add(n as u64);
                    Ok(())
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (buf, uring, len);
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "io_uring backend is only supported on Linux",
                    ))
                }
            }
        }
    }
}

fn round_up_usize(value: usize, multiple: usize) -> usize {
    if multiple == 0 {
        return value;
    }
    value.div_ceil(multiple).saturating_mul(multiple)
}

#[cfg(target_os = "linux")]
fn probe_direct_io(parts_root: &Path, alignment_bytes: usize) -> Result<(), ApiError> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if alignment_bytes == 0 || !alignment_bytes.is_power_of_two() {
        return Err(ApiError::InvalidArgument(format!(
            "direct_io requires power-of-two io_alignment_bytes, got {}",
            alignment_bytes
        )));
    }

    let tmp_dir = parts_root.join("_tmp");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| {
        ApiError::Io(format!(
            "failed to create tmp dir {}: {e}",
            tmp_dir.display()
        ))
    })?;
    let probe_path = tmp_dir.join(format!("direct_io_probe_{}", uuid::Uuid::new_v4()));

    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(&probe_path)
        .map_err(|e| {
            ApiError::InvalidArgument(format!(
                "direct_io requested but O_DIRECT open failed for {}: {e}",
                probe_path.display()
            ))
        })?;

    let mut buf =
        omnisstream_service_uring::AlignedBuffer::new_zeroed(alignment_bytes, alignment_bytes)
            .map_err(|e| {
                ApiError::Io(format!(
                    "failed to allocate direct_io probe buffer (align={}): {e}",
                    alignment_bytes
                ))
            })?;
    file.write_all(buf.as_mut_slice())
        .map_err(|e| ApiError::InvalidArgument(format!("direct_io probe write failed: {e}")))?;
    file.sync_all()
        .map_err(|e| ApiError::InvalidArgument(format!("direct_io probe fsync failed: {e}")))?;

    drop(file);
    let _ = std::fs::remove_file(&probe_path);
    Ok(())
}
