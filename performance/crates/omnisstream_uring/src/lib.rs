use std::io;
use std::path::Path;

use omnisstream_backend_api::IngestBackend;

#[derive(Clone, Copy, Debug)]
pub struct UringConfig {
    pub queue_depth: u32,
    pub buffer_count: u32,
    pub buffer_size: usize,
    pub max_in_flight_parts: u32,
}

impl Default for UringConfig {
    fn default() -> Self {
        Self {
            queue_depth: 64,
            buffer_count: 8,
            buffer_size: 8 * 1024,
            max_in_flight_parts: 4,
        }
    }
}

impl UringConfig {
    pub fn validate(self) -> anyhow::Result<Self> {
        const MAX_QUEUE_DEPTH: u32 = 4096;
        const MAX_BUFFER_COUNT: u32 = 4096;
        const MIN_BUFFER_SIZE: usize = 4 * 1024;
        const MAX_BUFFER_SIZE: usize = 64 * 1024 * 1024;
        const MAX_POOL_BYTES: usize = 1024 * 1024 * 1024; // 1 GiB

        if self.queue_depth == 0 {
            anyhow::bail!("queue_depth must be > 0");
        }
        if self.buffer_count == 0 {
            anyhow::bail!("buffer_count must be > 0");
        }
        if self.buffer_size == 0 {
            anyhow::bail!("buffer_size must be > 0");
        }
        if self.max_in_flight_parts == 0 {
            anyhow::bail!("max_in_flight_parts must be > 0");
        }

        let queue_depth = self.queue_depth.min(MAX_QUEUE_DEPTH);
        let buffer_count = self.buffer_count.min(MAX_BUFFER_COUNT);
        let buffer_size = self.buffer_size.clamp(MIN_BUFFER_SIZE, MAX_BUFFER_SIZE);
        let max_in_flight_parts = self
            .max_in_flight_parts
            .min(buffer_count)
            .min(MAX_BUFFER_COUNT);

        let pool_bytes = (buffer_count as usize)
            .checked_mul(buffer_size)
            .ok_or_else(|| anyhow::anyhow!("buffer pool size overflow"))?;
        if pool_bytes > MAX_POOL_BYTES {
            anyhow::bail!(
                "buffer pool too large: buffer_count*buffer_size={} bytes (max {} bytes)",
                pool_bytes,
                MAX_POOL_BYTES
            );
        }

        if buffer_count > u16::MAX as u32 {
            anyhow::bail!("buffer_count must be <= {}", u16::MAX);
        }

        Ok(Self {
            queue_depth,
            buffer_count,
            buffer_size,
            max_in_flight_parts,
        })
    }
}

/// io_uring-based ingest backend for Linux.
///
/// # Stability
/// This Linux backend uses the experimental OmnisStream ingest API.
#[derive(Clone)]
#[cfg(target_os = "linux")]
pub struct UringIngestBackend {
    inner: std::sync::Arc<linux::Inner>,
}

#[derive(Clone)]
#[cfg(not(target_os = "linux"))]
pub struct UringIngestBackend;

impl UringIngestBackend {
    pub fn open(path: impl AsRef<Path>, config: UringConfig) -> anyhow::Result<Self> {
        let config = config.validate()?;
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                inner: std::sync::Arc::new(linux::Inner::open(path.as_ref(), config)?),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, config);
            anyhow::bail!("io_uring backend is only supported on Linux");
        }
    }
}

impl IngestBackend for UringIngestBackend {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.inner.read_exact_at(offset, buf)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (offset, buf);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "io_uring backend is only supported on Linux",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Condvar, Mutex};
    use std::thread;

    use io_uring::opcode;
    use io_uring::types;

    use super::UringConfig;

    pub(super) struct Inner {
        tx: mpsc::Sender<DriverMsg>,
        next_id: AtomicU64,
        buffer_size: usize,
        in_flight: InFlightLimiter,
        join: Mutex<Option<thread::JoinHandle<()>>>,
    }

    impl Inner {
        pub(super) fn open(path: &Path, config: UringConfig) -> anyhow::Result<Self> {
            let buffer_size = config.buffer_size;
            let file = std::fs::File::open(path)?;
            let fd = file.as_raw_fd();

            let (tx, rx) = mpsc::channel::<DriverMsg>();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<io::Result<()>>(0);
            let join = thread::spawn(move || driver_thread(file, fd, config, rx, ready_tx));

            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let _ = join.join();
                    return Err(anyhow::anyhow!(e));
                }
                Err(_) => {
                    let _ = join.join();
                    anyhow::bail!("io_uring driver stopped during initialization");
                }
            }

            Ok(Self {
                tx,
                next_id: AtomicU64::new(1),
                buffer_size,
                in_flight: InFlightLimiter::new(config.max_in_flight_parts as usize),
                join: Mutex::new(Some(join)),
            })
        }

        pub(super) fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            if buf.is_empty() {
                return Ok(());
            }

            let _guard = self.in_flight.acquire();

            let mut done = 0_usize;
            while done < buf.len() {
                let chunk = (buf.len() - done).min(self.buffer_size);
                let (resp_tx, resp_rx) = mpsc::sync_channel::<io::Result<()>>(0);
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let msg = DriverMsg::Read(ReadReq {
                    id,
                    offset: offset.saturating_add(done as u64),
                    len: chunk,
                    dst_addr: unsafe { buf.as_mut_ptr().add(done) as usize },
                    resp: resp_tx,
                });

                self.tx
                    .send(msg)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "driver stopped"))?;

                resp_rx
                    .recv()
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "driver stopped"))??;

                done += chunk;
            }

            Ok(())
        }
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            let _ = self.tx.send(DriverMsg::Shutdown);
            if let Some(join) = self.join.lock().ok().and_then(|mut j| j.take()) {
                let _ = join.join();
            }
        }
    }

    enum DriverMsg {
        Read(ReadReq),
        Shutdown,
    }

    struct ReadReq {
        id: u64,
        offset: u64,
        len: usize,
        dst_addr: usize,
        resp: mpsc::SyncSender<io::Result<()>>,
    }

    struct Pending {
        offset: u64,
        len: usize,
        dst_addr: usize,
        buf_idx: u16,
        resp: mpsc::SyncSender<io::Result<()>>,
    }

    struct InFlightLimiter {
        max: usize,
        state: Mutex<usize>,
        cv: Condvar,
    }

    impl InFlightLimiter {
        fn new(max: usize) -> Self {
            Self {
                max: max.max(1),
                state: Mutex::new(0),
                cv: Condvar::new(),
            }
        }

        fn acquire(&self) -> InFlightGuard<'_> {
            let mut in_flight = self.state.lock().unwrap_or_else(|e| e.into_inner());
            while *in_flight >= self.max {
                in_flight = self.cv.wait(in_flight).unwrap_or_else(|e| e.into_inner());
            }
            *in_flight += 1;
            InFlightGuard { limiter: self }
        }

        fn release(&self) {
            let mut in_flight = self.state.lock().unwrap_or_else(|e| e.into_inner());
            *in_flight = in_flight.saturating_sub(1);
            self.cv.notify_one();
        }
    }

    struct InFlightGuard<'a> {
        limiter: &'a InFlightLimiter,
    }

    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            self.limiter.release();
        }
    }

    fn driver_thread(
        file: std::fs::File,
        fd: RawFd,
        config: UringConfig,
        rx: mpsc::Receiver<DriverMsg>,
        ready: mpsc::SyncSender<io::Result<()>>,
    ) {
        if let Err(e) = driver_thread_impl(file, fd, config, rx, ready) {
            eprintln!("omnisstream_uring: driver thread failed: {e}");
        }
    }

    fn driver_thread_impl(
        file: std::fs::File,
        fd: RawFd,
        config: UringConfig,
        rx: mpsc::Receiver<DriverMsg>,
        ready: mpsc::SyncSender<io::Result<()>>,
    ) -> io::Result<()> {
        let mut ring = match io_uring::IoUring::new(config.queue_depth) {
            Ok(r) => r,
            Err(e) => {
                let _ = ready.send(Err(io::Error::new(e.kind(), e.to_string())));
                return Err(e);
            }
        };

        // Fixed registered buffers.
        let mut bufs: Vec<Vec<u8>> = (0..config.buffer_count)
            .map(|_| vec![0_u8; config.buffer_size])
            .collect();
        let iovecs: Vec<libc::iovec> = bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut _,
                iov_len: b.len(),
            })
            .collect();
        // Safety: `bufs` is kept alive (and not reallocated/resized) for the lifetime of the
        // io_uring instance, so the registered iovec pointers remain valid.
        let pool_bytes = (config.buffer_count as usize).saturating_mul(config.buffer_size);
        let reg_res = unsafe { ring.submitter().register_buffers(&iovecs) };
        if let Err(e) = reg_res {
            let hint =
                "hint: increase RLIMIT_MEMLOCK (ulimit -l) or reduce buffer_count*buffer_size";
            let err = io::Error::new(
                e.kind(),
                format!("register_buffers failed (pool_bytes={pool_bytes}): {e} ({hint})"),
            );
            let _ = ready.send(Err(io::Error::new(err.kind(), err.to_string())));
            return Err(err);
        }

        let _ = ready.send(Ok(()));

        let mut free: VecDeque<u16> = (0..config.buffer_count)
            .filter_map(|i| u16::try_from(i).ok())
            .collect();

        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let mut shutdown = false;

        // Completion pump (single thread).
        loop {
            if pending.is_empty() && shutdown {
                break;
            }

            // If no in-flight operations, block waiting for at least one message.
            if pending.is_empty() {
                match rx.recv() {
                    Ok(DriverMsg::Read(r)) => {
                        submit_one_or_wait(&mut ring, fd, r, &mut bufs, &mut free, &mut pending)?
                    }
                    Ok(DriverMsg::Shutdown) => {
                        shutdown = true;
                    }
                    Err(_) => break,
                }
            }

            // Drain remaining messages without blocking.
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    DriverMsg::Read(r) => {
                        submit_one_or_wait(&mut ring, fd, r, &mut bufs, &mut free, &mut pending)?;
                    }
                    DriverMsg::Shutdown => shutdown = true,
                }
            }

            pump_completions(&mut ring, fd, &mut bufs, &mut free, &mut pending)?;
        }

        drop(file);
        Ok(())
    }

    fn submit_one_or_wait(
        ring: &mut io_uring::IoUring,
        fd: RawFd,
        req: ReadReq,
        bufs: &mut [Vec<u8>],
        free: &mut VecDeque<u16>,
        pending: &mut HashMap<u64, Pending>,
    ) -> io::Result<()> {
        if req.len == 0 {
            let _ = req.resp.send(Ok(()));
            return Ok(());
        }

        let buf_idx = loop {
            if let Some(i) = free.pop_front() {
                break i;
            }
            // No buffers available; block until at least one completion frees one.
            pump_completions(ring, fd, bufs, free, pending)?;
        };

        let idx = usize::from(buf_idx);
        let buf = bufs
            .get_mut(idx)
            .ok_or_else(|| io::Error::other("invalid buffer index"))?;
        if req.len > buf.len() {
            free.push_back(buf_idx);
            let _ = req.resp.send(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read length exceeds buffer_size",
            )));
            return Ok(());
        }

        submit_read_fixed(ring, fd, bufs, req.id, buf_idx, req.offset, req.len)?;

        pending.insert(
            req.id,
            Pending {
                offset: req.offset,
                len: req.len,
                dst_addr: req.dst_addr,
                buf_idx,
                resp: req.resp,
            },
        );

        Ok(())
    }

    fn pump_completions(
        ring: &mut io_uring::IoUring,
        fd: RawFd,
        bufs: &mut [Vec<u8>],
        free: &mut VecDeque<u16>,
        pending: &mut HashMap<u64, Pending>,
    ) -> io::Result<()> {
        // Wait for at least one completion if there are in-flight ops.
        if !pending.is_empty() {
            ring.submit_and_wait(1)?;
        }

        let mut completed = Vec::new();
        {
            let cq = ring.completion();
            for cqe in cq {
                completed.push((cqe.user_data(), cqe.result()));
            }
        }

        for (id, res) in completed {
            let Some(mut p) = pending.remove(&id) else {
                continue;
            };

            if res == -libc::EINTR {
                submit_read_fixed(ring, fd, bufs, id, p.buf_idx, p.offset, p.len)?;
                pending.insert(id, p);
                continue;
            }

            if res < 0 {
                // Release buffer back to pool.
                free.push_back(p.buf_idx);
                let err = io::Error::from_raw_os_error(-res);
                let _ = p.resp.send(Err(err));
                continue;
            }

            let n = res as usize;
            if n == 0 {
                free.push_back(p.buf_idx);
                let _ = p.resp.send(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                )));
                continue;
            }
            if n > p.len {
                free.push_back(p.buf_idx);
                let _ = p.resp.send(Err(io::Error::other(
                    "read returned more bytes than requested",
                )));
                continue;
            }

            // Copy into destination buffer. Safety: destination is owned by the blocked caller
            // for the duration of the request.
            let idx = usize::from(p.buf_idx);
            let src = &bufs[idx][..n];
            unsafe {
                std::ptr::copy_nonoverlapping(src.as_ptr(), p.dst_addr as *mut u8, n);
            }

            p.len -= n;
            p.offset = p.offset.saturating_add(n as u64);
            p.dst_addr = p.dst_addr.saturating_add(n);

            if p.len == 0 {
                free.push_back(p.buf_idx);
                let _ = p.resp.send(Ok(()));
            } else {
                // Resubmit the remainder (short reads can happen).
                submit_read_fixed(ring, fd, bufs, id, p.buf_idx, p.offset, p.len)?;
                pending.insert(id, p);
            }
        }
        Ok(())
    }

    fn submit_read_fixed(
        ring: &mut io_uring::IoUring,
        fd: RawFd,
        bufs: &mut [Vec<u8>],
        id: u64,
        buf_idx: u16,
        offset: u64,
        len: usize,
    ) -> io::Result<()> {
        let idx = usize::from(buf_idx);
        let buf = bufs
            .get_mut(idx)
            .ok_or_else(|| io::Error::other("invalid buffer index"))?;

        if len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read length exceeds buffer_size",
            ));
        }

        let entry = opcode::ReadFixed::new(types::Fd(fd), buf.as_mut_ptr(), len as _, buf_idx)
            .offset(offset as _)
            .build()
            .user_data(id);

        loop {
            let pushed = unsafe { ring.submission().push(&entry) };
            match pushed {
                Ok(()) => break,
                Err(_) => {
                    // SQ full; flush submissions then wait for at least one completion to make
                    // progress, then retry.
                    ring.submit()?;
                    ring.submit_and_wait(1)?;
                }
            }
        }

        ring.submit().map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_invalid_values() {
        assert!(UringConfig {
            queue_depth: 0,
            ..UringConfig::default()
        }
        .validate()
        .is_err());
    }
}
