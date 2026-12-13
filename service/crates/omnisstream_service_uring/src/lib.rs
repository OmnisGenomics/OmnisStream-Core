use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
#[cfg(target_os = "linux")]
use tokio::sync::oneshot;

use std::path::Path;

#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;

#[cfg(not(target_os = "linux"))]
type RawFd = i32;

#[derive(Debug)]
pub struct AlignedBuffer {
    #[cfg(unix)]
    ptr: std::ptr::NonNull<u8>,
    #[cfg(unix)]
    len: usize,
    #[cfg(unix)]
    align: usize,

    #[cfg(not(unix))]
    buf: Vec<u8>,
}

impl AlignedBuffer {
    pub fn new_zeroed(len: usize, align: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "len must be > 0",
            ));
        }

        #[cfg(unix)]
        {
            let align = align.max(std::mem::size_of::<usize>());
            if !align.is_power_of_two() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "align must be a power of two",
                ));
            }

            let mut out: *mut libc::c_void = std::ptr::null_mut();
            // posix_memalign returns the error code directly (it does not set errno).
            let rc = unsafe { libc::posix_memalign(&mut out as *mut _, align, len) };
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            let ptr = std::ptr::NonNull::new(out as *mut u8)
                .ok_or_else(|| io::Error::other("posix_memalign returned null"))?;
            unsafe {
                std::ptr::write_bytes(ptr.as_ptr(), 0_u8, len);
            }

            Ok(Self { ptr, len, align })
        }

        #[cfg(not(unix))]
        {
            let _ = align;
            Ok(Self {
                buf: vec![0_u8; len],
            })
        }
    }

    pub fn len(&self) -> usize {
        #[cfg(unix)]
        {
            self.len
        }
        #[cfg(not(unix))]
        {
            self.buf.len()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        #[cfg(unix)]
        unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr(), self.len)
        }

        #[cfg(not(unix))]
        {
            &self.buf
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(unix)]
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len)
        }

        #[cfg(not(unix))]
        {
            &mut self.buf
        }
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        #[cfg(unix)]
        {
            self.ptr.as_ptr()
        }
        #[cfg(not(unix))]
        {
            self.buf.as_mut_ptr()
        }
    }

    pub fn align(&self) -> usize {
        #[cfg(unix)]
        {
            self.align
        }
        #[cfg(not(unix))]
        {
            1
        }
    }
}

#[cfg(unix)]
unsafe impl Send for AlignedBuffer {}
#[cfg(unix)]
unsafe impl Sync for AlignedBuffer {}

#[cfg(unix)]
impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        unsafe {
            libc::free(self.ptr.as_ptr() as *mut libc::c_void);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UringConfig {
    pub queue_depth: u32,
}

#[derive(Clone, Debug)]
pub struct UringRuntime {
    #[cfg(target_os = "linux")]
    tx: std::sync::mpsc::Sender<Request>,
    inflight: Arc<AtomicU64>,
    queue_depth: u32,
}

pub fn statvfs_block_size(path: &Path) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;

        unsafe {
            let mut v: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c_path.as_ptr(), &mut v as *mut libc::statvfs) != 0 {
                return Err(io::Error::last_os_error());
            }

            #[allow(clippy::unnecessary_cast)]
            let fr = v.f_frsize as u64;
            #[allow(clippy::unnecessary_cast)]
            let bs = v.f_bsize as u64;
            Ok(fr.max(bs))
        }
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "statvfs is only supported on unix",
        ))
    }
}

impl UringRuntime {
    pub fn new(cfg: UringConfig) -> io::Result<Self> {
        if cfg.queue_depth == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "queue_depth must be > 0",
            ));
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = cfg;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "io_uring is only supported on Linux",
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let (tx, rx) = std::sync::mpsc::channel::<Request>();
            let inflight = Arc::new(AtomicU64::new(0));
            let inflight_for_thread = Arc::clone(&inflight);

            std::thread::Builder::new()
                .name("omnisstream-uring".to_string())
                .spawn(move || {
                    let _ = uring_thread(rx, inflight_for_thread, cfg.queue_depth);
                })?;

            Ok(Self {
                tx,
                inflight,
                queue_depth: cfg.queue_depth,
            })
        }
    }

    pub fn inflight(&self) -> u64 {
        self.inflight.load(Ordering::Relaxed)
    }

    pub fn queue_depth(&self) -> u32 {
        self.queue_depth
    }

    pub async fn read_at(
        &self,
        fd: RawFd,
        offset: u64,
        buf: AlignedBuffer,
        len: usize,
    ) -> (AlignedBuffer, io::Result<usize>) {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, offset, len);
            return (
                buf,
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "io_uring is only supported on Linux",
                )),
            );
        }

        #[cfg(target_os = "linux")]
        {
            let buf_len = buf.len();
            let buf_align = buf.align();
            let (tx, rx) = oneshot::channel();
            match self.tx.send(Request::Read {
                fd,
                offset,
                buf,
                len,
                resp: tx,
            }) {
                Ok(()) => {}
                Err(e) => {
                    let buf = match e.0 {
                        Request::Read { buf, .. } => buf,
                        _ => unreachable!("unexpected send error variant"),
                    };
                    return (buf, Err(io::Error::other("io_uring worker thread stopped")));
                }
            }

            match rx.await {
                Ok(r) => r,
                Err(_) => (
                    AlignedBuffer::new_zeroed(buf_len, buf_align)
                        .unwrap_or_else(|_| AlignedBuffer::new_zeroed(1, 1).unwrap()),
                    Err(io::Error::other("io_uring worker dropped response")),
                ),
            }
        }
    }

    pub async fn write_at_bytes(&self, fd: RawFd, offset: u64, data: Bytes) -> io::Result<usize> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, offset, data);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "io_uring is only supported on Linux",
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let (tx, rx) = oneshot::channel();
            self.tx
                .send(Request::Write {
                    fd,
                    offset,
                    data,
                    resp: tx,
                })
                .map_err(|_| io::Error::other("io_uring worker thread stopped"))?;

            rx.await
                .map_err(|_| io::Error::other("io_uring worker dropped response"))?
        }
    }

    pub async fn write_at(
        &self,
        fd: RawFd,
        offset: u64,
        buf: AlignedBuffer,
        len: usize,
    ) -> (AlignedBuffer, io::Result<usize>) {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, offset, len);
            return (
                buf,
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "io_uring is only supported on Linux",
                )),
            );
        }

        #[cfg(target_os = "linux")]
        {
            let buf_len = buf.len();
            let buf_align = buf.align();
            let (tx, rx) = oneshot::channel();
            match self.tx.send(Request::WriteBuf {
                fd,
                offset,
                buf,
                len,
                resp: tx,
            }) {
                Ok(()) => {}
                Err(e) => {
                    let buf = match e.0 {
                        Request::WriteBuf { buf, .. } => buf,
                        _ => unreachable!("unexpected send error variant"),
                    };
                    return (buf, Err(io::Error::other("io_uring worker thread stopped")));
                }
            }

            match rx.await {
                Ok(r) => r,
                Err(_) => (
                    AlignedBuffer::new_zeroed(buf_len, buf_align)
                        .unwrap_or_else(|_| AlignedBuffer::new_zeroed(1, 1).unwrap()),
                    Err(io::Error::other("io_uring worker dropped response")),
                ),
            }
        }
    }
}

#[cfg(target_os = "linux")]
enum Request {
    Read {
        fd: RawFd,
        offset: u64,
        buf: AlignedBuffer,
        len: usize,
        resp: oneshot::Sender<(AlignedBuffer, io::Result<usize>)>,
    },
    WriteBuf {
        fd: RawFd,
        offset: u64,
        buf: AlignedBuffer,
        len: usize,
        resp: oneshot::Sender<(AlignedBuffer, io::Result<usize>)>,
    },
    Write {
        fd: RawFd,
        offset: u64,
        data: Bytes,
        resp: oneshot::Sender<io::Result<usize>>,
    },
}

#[cfg(target_os = "linux")]
enum InFlight {
    Read {
        buf: AlignedBuffer,
        resp: oneshot::Sender<(AlignedBuffer, io::Result<usize>)>,
    },
    WriteBuf {
        buf: AlignedBuffer,
        resp: oneshot::Sender<(AlignedBuffer, io::Result<usize>)>,
    },
    Write {
        data: Bytes,
        resp: oneshot::Sender<io::Result<usize>>,
    },
}

#[cfg(target_os = "linux")]
fn uring_thread(
    rx: std::sync::mpsc::Receiver<Request>,
    inflight: Arc<AtomicU64>,
    queue_depth: u32,
) -> io::Result<()> {
    use std::collections::HashMap;

    use io_uring::cqueue;
    use io_uring::{opcode, types, IoUring};

    let mut ring = IoUring::new(queue_depth)?;
    let mut next_user_data = 1_u64;
    let mut in_flight: HashMap<u64, InFlight> = HashMap::new();

    loop {
        let mut pushed_any = false;

        while in_flight.len() < queue_depth as usize {
            let req = if in_flight.is_empty() && !pushed_any {
                match rx.recv() {
                    Ok(r) => r,
                    Err(_) => return Ok(()),
                }
            } else {
                match rx.try_recv() {
                    Ok(r) => r,
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(()),
                }
            };

            let user_data = next_user_data;
            next_user_data = next_user_data.wrapping_add(1);

            match req {
                Request::Read {
                    fd,
                    offset,
                    mut buf,
                    len,
                    resp,
                } => {
                    let len = len.min(buf.len());
                    let entry = opcode::Read::new(types::Fd(fd), buf.as_mut_ptr(), len as _)
                        .offset(offset as _)
                        .build()
                        .user_data(user_data);
                    unsafe {
                        ring.submission()
                            .push(&entry)
                            .map_err(|_| io::Error::other("io_uring submission queue full"))?;
                    }
                    in_flight.insert(user_data, InFlight::Read { buf, resp });
                }
                Request::WriteBuf {
                    fd,
                    offset,
                    mut buf,
                    len,
                    resp,
                } => {
                    let len = len.min(buf.len());
                    let entry = opcode::Write::new(types::Fd(fd), buf.as_mut_ptr(), len as _)
                        .offset(offset as _)
                        .build()
                        .user_data(user_data);
                    unsafe {
                        ring.submission()
                            .push(&entry)
                            .map_err(|_| io::Error::other("io_uring submission queue full"))?;
                    }
                    in_flight.insert(user_data, InFlight::WriteBuf { buf, resp });
                }
                Request::Write {
                    fd,
                    offset,
                    data,
                    resp,
                } => {
                    let entry = opcode::Write::new(types::Fd(fd), data.as_ptr(), data.len() as _)
                        .offset(offset as _)
                        .build()
                        .user_data(user_data);
                    unsafe {
                        ring.submission()
                            .push(&entry)
                            .map_err(|_| io::Error::other("io_uring submission queue full"))?;
                    }
                    in_flight.insert(user_data, InFlight::Write { data, resp });
                }
            }

            inflight.fetch_add(1, Ordering::Relaxed);
            pushed_any = true;
        }

        if pushed_any {
            let _ = ring.submit()?;
        }

        if in_flight.is_empty() {
            continue;
        }

        let _ = ring.submit_and_wait(1)?;
        let cq: cqueue::CompletionQueue<'_> = ring.completion();
        for cqe in cq {
            handle_cqe(cqe, &mut in_flight, &inflight);
        }
    }
}

#[cfg(target_os = "linux")]
fn handle_cqe(
    cqe: io_uring::cqueue::Entry,
    in_flight: &mut std::collections::HashMap<u64, InFlight>,
    inflight: &AtomicU64,
) {
    let user_data = cqe.user_data();
    let res = cqe.result();

    let Some(op) = in_flight.remove(&user_data) else {
        return;
    };
    inflight.fetch_sub(1, Ordering::Relaxed);

    match op {
        InFlight::Read { buf, resp } => {
            let result = if res < 0 {
                Err(io::Error::from_raw_os_error(-res))
            } else {
                Ok(res as usize)
            };
            let _ = resp.send((buf, result));
        }
        InFlight::WriteBuf { buf, resp } => {
            let result = if res < 0 {
                Err(io::Error::from_raw_os_error(-res))
            } else {
                Ok(res as usize)
            };
            let _ = resp.send((buf, result));
        }
        InFlight::Write { data, resp } => {
            drop(data);
            let result = if res < 0 {
                Err(io::Error::from_raw_os_error(-res))
            } else {
                Ok(res as usize)
            };
            let _ = resp.send(result);
        }
    }
}
