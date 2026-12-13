use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use serde::Serialize;

use omnisstream::{Manifest, PartStore, Reader};
use omnisstream_uring::{UringConfig, UringIngestBackend};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Preset {
    Default,
    Ci,
}

#[derive(Debug, Parser)]
#[command(name = "omnisstream_enterprise_bench")]
struct Args {
    /// Output directory; writes `bench_pread.json` and `bench_uring.json` inside.
    #[arg(long, default_value = "bench_out")]
    out_dir: PathBuf,

    /// Directory used for generating input + repos (defaults to `out_dir`).
    #[arg(long)]
    work_dir: Option<PathBuf>,

    /// Use an existing input file instead of generating one.
    #[arg(long)]
    input: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = Preset::Default)]
    preset: Preset,

    /// Generated size in MiB. With --input, require an exact size match.
    #[arg(long)]
    file_size_mib: Option<u64>,

    #[arg(long)]
    part_size_mib: Option<u64>,

    #[arg(long)]
    range_len_kib: Option<u64>,

    #[arg(long)]
    range_ops: Option<u64>,

    #[arg(long)]
    seed: Option<u64>,

    /// io_uring queue depth.
    #[arg(long, default_value_t = 64, env = "OMNISSTREAM_URING_QUEUE_DEPTH")]
    uring_queue_depth: u32,

    /// Number of registered buffers.
    #[arg(long, default_value_t = 8, env = "OMNISSTREAM_URING_BUFFER_COUNT")]
    uring_buffer_count: u32,

    /// Size of each registered buffer (bytes).
    #[arg(long, default_value_t = 8 * 1024, env = "OMNISSTREAM_URING_BUFFER_SIZE")]
    uring_buffer_size: usize,

    /// Maximum in-flight part reads.
    #[arg(
        long,
        default_value_t = 4,
        env = "OMNISSTREAM_URING_MAX_IN_FLIGHT_PARTS"
    )]
    uring_max_in_flight_parts: u32,
}

#[derive(Clone, Debug)]
struct BenchConfig {
    preset: Preset,
    file_size_bytes: u64,
    part_size_bytes: u64,
    range_len_bytes: u64,
    range_ops: u64,
    seed: u64,
    uring_config: UringConfig,
}

impl BenchConfig {
    fn from_args(args: &Args) -> anyhow::Result<Self> {
        let mut cfg = match args.preset {
            Preset::Default => Self {
                preset: args.preset,
                file_size_bytes: 256 * 1024 * 1024,
                part_size_bytes: 4 * 1024 * 1024,
                range_len_bytes: 64 * 1024,
                range_ops: 2000,
                seed: 1,
                uring_config: UringConfig::default(),
            },
            Preset::Ci => Self {
                preset: args.preset,
                file_size_bytes: 8 * 1024 * 1024,
                part_size_bytes: 1024 * 1024,
                range_len_bytes: 4 * 1024,
                range_ops: 200,
                seed: 1,
                uring_config: UringConfig::default(),
            },
        };

        if let Some(mib) = args.file_size_mib {
            cfg.file_size_bytes = mib
                .checked_mul(1024 * 1024)
                .filter(|size| *size > 0)
                .ok_or_else(|| anyhow::anyhow!("--file-size-mib is zero or too large"))?;
        }
        if let Some(path) = &args.input {
            let metadata = std::fs::metadata(path)?;
            anyhow::ensure!(metadata.is_file(), "--input must be a regular file");
            let size = metadata.len();
            anyhow::ensure!(size > 0, "--input must not be empty");
            anyhow::ensure!(
                args.file_size_mib.is_none() || cfg.file_size_bytes == size,
                "--file-size-mib does not match the input length of {size} bytes"
            );
            cfg.file_size_bytes = size;
        }
        if let Some(mib) = args.part_size_mib {
            cfg.part_size_bytes = mib.saturating_mul(1024 * 1024).max(1);
        }
        if let Some(kib) = args.range_len_kib {
            cfg.range_len_bytes = kib.saturating_mul(1024).max(1);
        }
        if let Some(ops) = args.range_ops {
            cfg.range_ops = ops.max(1);
        }
        if let Some(seed) = args.seed {
            cfg.seed = seed;
        }

        cfg.uring_config = UringConfig {
            queue_depth: args.uring_queue_depth,
            buffer_count: args.uring_buffer_count,
            buffer_size: args.uring_buffer_size,
            max_in_flight_parts: args.uring_max_in_flight_parts,
        };

        Ok(cfg)
    }
}

#[derive(Debug, Serialize)]
struct BenchJson {
    schema_version: u32,
    generated_unix_ms: u64,
    tool_version: String,
    git_head: Option<String>,
    spec_pin: Option<String>,
    system_fingerprint: SystemFingerprintJson,
    params: BenchParamsJson,
    results: BenchResultsJson,
}

#[derive(Clone, Debug, Serialize)]
struct SystemFingerprintJson {
    os: String,
    arch: String,
    kernel_release: String,
    kernel_version: String,
    cpu_model: String,
    cpu_cores_logical: Option<u32>,
    mem_total_bytes: Option<u64>,
    fs_type: String,
    mount_point: String,
    mount_options: String,
    mount_source: String,
    block_device: String,
    block_device_model: String,
    io_scheduler: String,
    rotational: Option<bool>,
}

#[derive(Debug, Serialize)]
struct BenchParamsJson {
    preset: String,
    file_size_bytes: u64,
    part_size_bytes: u64,
    range_len_bytes: u64,
    range_ops: u64,
    seed: u64,
}

#[derive(Debug, Serialize)]
struct BenchResultsJson {
    ingest: BytesScenarioJson,
    verify: BytesScenarioJson,
    range_reads: RangeScenarioJson,
}

#[derive(Debug, Serialize)]
struct BytesScenarioJson {
    ok: bool,
    error: Option<String>,
    wall_seconds: f64,
    bytes: u64,
    bytes_per_sec: f64,
    parts: u64,
    cpu_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    peak_rss_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RangeScenarioJson {
    ok: bool,
    error: Option<String>,
    wall_seconds: f64,
    ops: u64,
    ops_per_sec: f64,
    bytes: u64,
    bytes_per_sec: f64,
    cpu_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    peak_rss_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
struct UsageSnapshot {
    cpu_user_nanos: Option<u64>,
    cpu_sys_nanos: Option<u64>,
    peak_rss_bytes: Option<u64>,
}

impl UsageSnapshot {
    fn now() -> Self {
        unsafe {
            let mut r: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut r as *mut libc::rusage) != 0 {
                return Self {
                    cpu_user_nanos: None,
                    cpu_sys_nanos: None,
                    peak_rss_bytes: None,
                };
            }

            let user = (r.ru_utime.tv_sec as i128)
                .saturating_mul(1_000_000_000)
                .saturating_add((r.ru_utime.tv_usec as i128).saturating_mul(1_000));
            let sys = (r.ru_stime.tv_sec as i128)
                .saturating_mul(1_000_000_000)
                .saturating_add((r.ru_stime.tv_usec as i128).saturating_mul(1_000));

            let maxrss = r.ru_maxrss;
            let peak = if maxrss <= 0 {
                None
            } else {
                Some((maxrss as u64).saturating_mul(1024))
            };

            Self {
                cpu_user_nanos: Some(user.max(0) as u64),
                cpu_sys_nanos: Some(sys.max(0) as u64),
                peak_rss_bytes: peak,
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Measured {
    wall: Duration,
    cpu_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    peak_rss_bytes: Option<u64>,
}

fn measure<F, T>(f: F) -> (Measured, anyhow::Result<T>)
where
    F: FnOnce() -> anyhow::Result<T>,
{
    let start_usage = UsageSnapshot::now();
    let start = Instant::now();
    let res = f();
    let wall = start.elapsed();
    let end_usage = UsageSnapshot::now();

    let cpu_seconds = match (start_usage.cpu_user_nanos, start_usage.cpu_sys_nanos) {
        (Some(us), Some(ss)) => match (end_usage.cpu_user_nanos, end_usage.cpu_sys_nanos) {
            (Some(ue), Some(se)) => {
                let delta = ue.saturating_sub(us).saturating_add(se.saturating_sub(ss));
                Some(delta as f64 / 1_000_000_000.0)
            }
            _ => None,
        },
        _ => None,
    };

    let cpu_percent = cpu_seconds.and_then(|cpu| {
        let wall_s = wall.as_secs_f64();
        if wall_s > 0.0 {
            Some((cpu / wall_s) * 100.0)
        } else {
            None
        }
    });

    (
        Measured {
            wall,
            cpu_seconds,
            cpu_percent,
            peak_rss_bytes: end_usage.peak_rss_bytes.or(start_usage.peak_rss_bytes),
        },
        res,
    )
}

#[derive(Clone, Copy, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
}

fn generated_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_millis() as u64
}

fn read_optional_trimmed(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn git_head() -> Option<String> {
    // Works in a normal repo checkout; returns None for vendored/packaged sources.
    let head = read_optional_trimmed(".git/HEAD")?;
    if let Some(r) = head.strip_prefix("ref:") {
        let r = r.trim();
        read_optional_trimmed(Path::new(".git").join(r))
    } else {
        Some(head)
    }
}

fn system_fingerprint(path: &Path) -> SystemFingerprintJson {
    #[cfg(target_os = "linux")]
    {
        system_fingerprint_linux(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        SystemFingerprintJson {
            os: "unknown".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kernel_release: "unknown".to_string(),
            kernel_version: "unknown".to_string(),
            cpu_model: "unknown".to_string(),
            cpu_cores_logical: std::thread::available_parallelism()
                .ok()
                .map(|n| n.get() as u32),
            mem_total_bytes: None,
            fs_type: "unknown".to_string(),
            mount_point: "unknown".to_string(),
            mount_options: "unknown".to_string(),
            mount_source: "unknown".to_string(),
            block_device: "unknown".to_string(),
            block_device_model: "unknown".to_string(),
            io_scheduler: "unknown".to_string(),
            rotational: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn system_fingerprint_linux(path: &Path) -> SystemFingerprintJson {
    let os =
        read_optional_trimmed("/proc/sys/kernel/ostype").unwrap_or_else(|| "linux".to_string());
    let arch = std::env::consts::ARCH.to_string();
    let kernel_release = read_optional_trimmed("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|| "unknown".to_string());
    let kernel_version =
        read_optional_trimmed("/proc/sys/kernel/version").unwrap_or_else(|| "unknown".to_string());

    let cpu_model = read_cpu_model_linux().unwrap_or_else(|| "unknown".to_string());
    let cpu_cores_logical = std::thread::available_parallelism()
        .ok()
        .map(|n| n.get() as u32);
    let mem_total_bytes = read_mem_total_bytes_linux();

    let m = mount_info_for_path(path);
    let (block_device, block_device_model, io_scheduler, rotational) = match &m.dev_major_minor {
        Some(mm) => block_device_info_linux(mm),
        None => (
            "unknown".to_string(),
            "unknown".to_string(),
            "unknown".to_string(),
            None,
        ),
    };

    SystemFingerprintJson {
        os,
        arch,
        kernel_release,
        kernel_version,
        cpu_model,
        cpu_cores_logical,
        mem_total_bytes,
        fs_type: m.fs_type,
        mount_point: m.mount_point,
        mount_options: m.mount_options,
        mount_source: m.mount_source,
        block_device,
        block_device_model,
        io_scheduler,
        rotational,
    }
}

#[cfg(target_os = "linux")]
fn read_cpu_model_linux() -> Option<String> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in cpuinfo.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim() == "model name" {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_mem_total_bytes_linux() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let rest = rest.trim();
        let mut it = rest.split_whitespace();
        let kb = it.next()?.parse::<u64>().ok()?;
        return Some(kb.saturating_mul(1024));
    }
    None
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct MountInfo {
    dev_major_minor: Option<String>,
    mount_point: String,
    mount_options: String,
    fs_type: String,
    mount_source: String,
}

#[cfg(target_os = "linux")]
fn mount_info_for_path(path: &Path) -> MountInfo {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path_str = path.to_string_lossy();

    let raw = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut best: Option<(usize, MountInfo)> = None;

    for line in raw.lines() {
        let Some(mi) = parse_mountinfo_line(line) else {
            continue;
        };
        // Pick the most specific (longest) mount point prefix.
        let mp = &mi.mount_point;
        if mp == "/"
            || path_str.starts_with(mp)
                && (mp == "/"
                    || path_str.as_bytes().get(mp.len()) == Some(&b'/')
                    || path_str.len() == mp.len())
        {
            let score = mp.len();
            if best.as_ref().map(|(s, _)| *s).unwrap_or(0) <= score {
                best = Some((score, mi));
            }
        }
    }

    best.map(|(_, mi)| mi).unwrap_or(MountInfo {
        dev_major_minor: None,
        mount_point: "unknown".to_string(),
        mount_options: "unknown".to_string(),
        fs_type: "unknown".to_string(),
        mount_source: "unknown".to_string(),
    })
}

#[cfg(target_os = "linux")]
fn parse_mountinfo_line(line: &str) -> Option<MountInfo> {
    // See `man proc` for /proc/<pid>/mountinfo.
    let mut parts = line.split_whitespace();
    let _id = parts.next()?;
    let _parent = parts.next()?;
    let dev = parts.next()?.to_string(); // major:minor
    let _root = decode_mountinfo_field(parts.next()?);
    let mount_point = decode_mountinfo_field(parts.next()?);
    let mount_options = parts.next()?.to_string();

    // Skip optional fields until the separator "-".
    loop {
        let p = parts.next()?;
        if p == "-" {
            break;
        }
    }

    let fs_type = parts.next()?.to_string();
    let mount_source = parts
        .next()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let super_options = parts.next().map(|s| s.to_string()).unwrap_or_default();

    let mut opts = mount_options;
    if !super_options.is_empty() {
        opts.push(',');
        opts.push_str(&super_options);
    }

    Some(MountInfo {
        dev_major_minor: Some(dev),
        mount_point,
        mount_options: opts,
        fs_type,
        mount_source,
    })
}

#[cfg(target_os = "linux")]
fn decode_mountinfo_field(s: &str) -> String {
    // mountinfo uses octal escapes like `\040` for space.
    let mut out = String::with_capacity(s.len());
    let mut bytes = s.as_bytes().iter().copied().peekable();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b as char);
            continue;
        }
        let Some(b1) = bytes.next() else {
            out.push('\\');
            break;
        };
        let Some(b2) = bytes.next() else {
            out.push('\\');
            out.push(b1 as char);
            break;
        };
        let Some(b3) = bytes.next() else {
            out.push('\\');
            out.push(b1 as char);
            out.push(b2 as char);
            break;
        };
        let oct = [b1, b2, b3];
        if oct.iter().all(|c| c.is_ascii_digit()) {
            let v = ((oct[0] - b'0') as u32) * 64
                + ((oct[1] - b'0') as u32) * 8
                + ((oct[2] - b'0') as u32);
            if let Some(ch) = char::from_u32(v) {
                out.push(ch);
            }
        } else {
            out.push('\\');
            out.push(b1 as char);
            out.push(b2 as char);
            out.push(b3 as char);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn block_device_info_linux(major_minor: &str) -> (String, String, String, Option<bool>) {
    let sys = Path::new("/sys/dev/block").join(major_minor);
    let link = std::fs::read_link(&sys).ok();
    let Some(link) = link else {
        return (
            "unknown".to_string(),
            "unknown".to_string(),
            "unknown".to_string(),
            None,
        );
    };

    let link_str = link.to_string_lossy();
    let mut parts = link_str.split('/');
    let mut block_dev: Option<String> = None;
    while let Some(p) = parts.next() {
        if p == "block" {
            block_dev = parts.next().map(|s| s.to_string());
            break;
        }
    }
    let block_dev = block_dev.unwrap_or_else(|| "unknown".to_string());

    let model = read_optional_trimmed(format!("/sys/block/{block_dev}/device/model"))
        .unwrap_or_else(|| "unknown".to_string());
    let sched = read_optional_trimmed(format!("/sys/block/{block_dev}/queue/scheduler"))
        .unwrap_or_else(|| "unknown".to_string());
    let rotational = read_optional_trimmed(format!("/sys/block/{block_dev}/queue/rotational"))
        .and_then(|s| match s.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        });

    (block_dev, model, sched, rotational)
}

fn throughput(bytes: u64, wall: Duration) -> f64 {
    let wall_s = wall.as_secs_f64();
    if wall_s > 0.0 {
        bytes as f64 / wall_s
    } else {
        0.0
    }
}

fn qps(ops: u64, wall: Duration) -> f64 {
    let wall_s = wall.as_secs_f64();
    if wall_s > 0.0 {
        ops as f64 / wall_s
    } else {
        0.0
    }
}

fn write_deterministic_file(path: &Path, size: u64) -> io::Result<()> {
    let mut f = File::create(path)?;
    let mut rng = SplitMix64::new(0x4f6d_6e69_7353_7472);
    let mut remaining = size;
    let mut buf = vec![0_u8; 1024 * 1024];

    while remaining > 0 {
        for chunk in buf.as_chunks_mut::<8>().0 {
            *chunk = rng.next_u64().to_le_bytes();
        }
        let n = (buf.len() as u64).min(remaining) as usize;
        f.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    f.sync_all()?;
    Ok(())
}

fn verify_manifest(
    repo_root: &Path,
    manifest: &Manifest,
) -> anyhow::Result<omnisstream::api::VerifySummary> {
    let mut reader = Reader::new(manifest.clone(), repo_root);
    if reader.manifest().needs_part_store() {
        let store = PartStore::new(repo_root.join("parts"))?;
        reader = reader.with_part_store(store);
    }
    Ok(reader.verify()?)
}

fn range_reads(
    repo_root: &Path,
    manifest: &Manifest,
    cfg: &BenchConfig,
) -> anyhow::Result<(u64, u64)> {
    let mut reader = Reader::new(manifest.clone(), repo_root);
    if reader.manifest().needs_part_store() {
        let store = PartStore::new(repo_root.join("parts"))?;
        reader = reader.with_part_store(store);
    }

    let obj_len = cfg.file_size_bytes;
    let len = cfg.range_len_bytes.min(obj_len).max(1);
    let max_offset = obj_len.saturating_sub(len);

    let mut rng = SplitMix64::new(cfg.seed);
    let mut sink = io::sink();
    for _ in 0..cfg.range_ops {
        let offset = if max_offset == 0 {
            0
        } else {
            rng.next_u64() % (max_offset + 1)
        };
        reader.range(offset, len, &mut sink)?;
    }

    Ok((cfg.range_ops, cfg.range_ops.saturating_mul(len)))
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let cfg = BenchConfig::from_args(&args)?;
    let out_dir = args.out_dir;
    let work_dir = args.work_dir.unwrap_or_else(|| out_dir.clone());
    let input = args.input;

    let spec_pin = read_optional_trimmed("SPEC_PIN.txt");
    let git_head = git_head();
    let tool_version = env!("CARGO_PKG_VERSION").to_string();

    std::fs::create_dir_all(&out_dir)?;

    std::fs::create_dir_all(&work_dir)?;
    let fingerprint = system_fingerprint(&work_dir);

    let ctx = RunContext {
        out_dir: &out_dir,
        work_dir: &work_dir,
        input: input.as_deref(),
        cfg: &cfg,
        tool_version: tool_version.as_str(),
        git_head: git_head.as_deref(),
        spec_pin: spec_pin.as_deref(),
        fingerprint: &fingerprint,
    };

    let pread_ok = run_one(&ctx, "bench_pread.json", Backend::Pread)?;
    let uring_ok = run_one(&ctx, "bench_uring.json", Backend::Uring)?;
    anyhow::ensure!(
        pread_ok && uring_ok,
        "incomplete benchmark, see per-stage results in the output directory"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Backend {
    Pread,
    Uring,
}

struct RunContext<'a> {
    out_dir: &'a Path,
    work_dir: &'a Path,
    input: Option<&'a Path>,
    cfg: &'a BenchConfig,
    tool_version: &'a str,
    git_head: Option<&'a str>,
    spec_pin: Option<&'a str>,
    fingerprint: &'a SystemFingerprintJson,
}

fn run_one(ctx: &RunContext<'_>, out_name: &str, backend: Backend) -> anyhow::Result<bool> {
    let tmp = tempfile::tempdir_in(ctx.work_dir)?;
    let input_path = match ctx.input {
        Some(p) => p.to_path_buf(),
        None => {
            let p = tmp.path().join("input.bin");
            write_deterministic_file(&p, ctx.cfg.file_size_bytes)?;
            p
        }
    };

    let repo_root = tmp.path().join(match backend {
        Backend::Pread => "repo_pread",
        Backend::Uring => "repo_uring",
    });

    let (ingest_measured, ingest_res) = measure(|| match backend {
        Backend::Pread => {
            omnisstream::ingest_file(&repo_root, &input_path, ctx.cfg.part_size_bytes)
                .map_err(|e| anyhow::anyhow!(e))
        }
        Backend::Uring => {
            let backend = UringIngestBackend::open(&input_path, ctx.cfg.uring_config)?;
            omnisstream::api::ingest_file_with_backend(
                &repo_root,
                &input_path,
                ctx.cfg.part_size_bytes,
                backend,
            )
            .map_err(|e| anyhow::anyhow!(e))
        }
    });

    let manifest = match ingest_res {
        Ok(r) => r.manifest,
        Err(e) => {
            let out = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version: ctx.tool_version.to_string(),
                git_head: ctx.git_head.map(|s| s.to_string()),
                spec_pin: ctx.spec_pin.map(|s| s.to_string()),
                system_fingerprint: ctx.fingerprint.clone(),
                params: BenchParamsJson {
                    preset: format!("{:?}", ctx.cfg.preset).to_lowercase(),
                    file_size_bytes: ctx.cfg.file_size_bytes,
                    part_size_bytes: ctx.cfg.part_size_bytes,
                    range_len_bytes: ctx.cfg.range_len_bytes,
                    range_ops: ctx.cfg.range_ops,
                    seed: ctx.cfg.seed,
                },
                results: BenchResultsJson {
                    ingest: BytesScenarioJson {
                        ok: false,
                        error: Some(e.to_string()),
                        wall_seconds: ingest_measured.wall.as_secs_f64(),
                        bytes: 0,
                        bytes_per_sec: 0.0,
                        parts: 0,
                        cpu_seconds: ingest_measured.cpu_seconds,
                        cpu_percent: ingest_measured.cpu_percent,
                        peak_rss_bytes: ingest_measured.peak_rss_bytes,
                    },
                    verify: BytesScenarioJson {
                        ok: false,
                        error: Some("skipped due to ingest failure".to_string()),
                        wall_seconds: 0.0,
                        bytes: 0,
                        bytes_per_sec: 0.0,
                        parts: 0,
                        cpu_seconds: None,
                        cpu_percent: None,
                        peak_rss_bytes: None,
                    },
                    range_reads: RangeScenarioJson {
                        ok: false,
                        error: Some("skipped due to ingest failure".to_string()),
                        wall_seconds: 0.0,
                        ops: 0,
                        ops_per_sec: 0.0,
                        bytes: 0,
                        bytes_per_sec: 0.0,
                        cpu_seconds: None,
                        cpu_percent: None,
                        peak_rss_bytes: None,
                    },
                },
            };
            let out_path = ctx.out_dir.join(out_name);
            std::fs::write(out_path, serde_json::to_string_pretty(&out)?)?;
            return Ok(false);
        }
    };

    let mut ingest = BytesScenarioJson {
        ok: true,
        error: None,
        wall_seconds: ingest_measured.wall.as_secs_f64(),
        bytes: ctx.cfg.file_size_bytes,
        bytes_per_sec: throughput(ctx.cfg.file_size_bytes, ingest_measured.wall),
        parts: ctx
            .cfg
            .file_size_bytes
            .div_ceil(ctx.cfg.part_size_bytes.max(1)),
        cpu_seconds: ingest_measured.cpu_seconds,
        cpu_percent: ingest_measured.cpu_percent,
        peak_rss_bytes: ingest_measured.peak_rss_bytes,
    };

    let (verify_measured, verify_res) = measure(|| verify_manifest(&repo_root, &manifest));
    let verify = match verify_res {
        Ok(summary) if summary.bytes != ingest.bytes || summary.parts as u64 != ingest.parts => {
            let error = "verified bytes or part count differ from the expected input";
            ingest.ok = false;
            ingest.error = Some(error.to_owned());
            ingest.bytes_per_sec = 0.0;
            BytesScenarioJson {
                ok: false,
                error: Some(error.to_owned()),
                wall_seconds: verify_measured.wall.as_secs_f64(),
                bytes: summary.bytes,
                bytes_per_sec: 0.0,
                parts: summary.parts as u64,
                cpu_seconds: verify_measured.cpu_seconds,
                cpu_percent: verify_measured.cpu_percent,
                peak_rss_bytes: verify_measured.peak_rss_bytes,
            }
        }
        Ok(summary) => BytesScenarioJson {
            ok: true,
            error: None,
            wall_seconds: verify_measured.wall.as_secs_f64(),
            bytes: summary.bytes,
            bytes_per_sec: throughput(summary.bytes, verify_measured.wall),
            parts: summary.parts as u64,
            cpu_seconds: verify_measured.cpu_seconds,
            cpu_percent: verify_measured.cpu_percent,
            peak_rss_bytes: verify_measured.peak_rss_bytes,
        },
        Err(e) => BytesScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: verify_measured.wall.as_secs_f64(),
            bytes: 0,
            bytes_per_sec: 0.0,
            parts: 0,
            cpu_seconds: verify_measured.cpu_seconds,
            cpu_percent: verify_measured.cpu_percent,
            peak_rss_bytes: verify_measured.peak_rss_bytes,
        },
    };

    let (range_measured, range_res) = measure(|| range_reads(&repo_root, &manifest, ctx.cfg));
    let range_reads = match range_res {
        Ok((ops, bytes)) => RangeScenarioJson {
            ok: true,
            error: None,
            wall_seconds: range_measured.wall.as_secs_f64(),
            ops,
            ops_per_sec: qps(ops, range_measured.wall),
            bytes,
            bytes_per_sec: throughput(bytes, range_measured.wall),
            cpu_seconds: range_measured.cpu_seconds,
            cpu_percent: range_measured.cpu_percent,
            peak_rss_bytes: range_measured.peak_rss_bytes,
        },
        Err(e) => RangeScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: range_measured.wall.as_secs_f64(),
            ops: 0,
            ops_per_sec: 0.0,
            bytes: 0,
            bytes_per_sec: 0.0,
            cpu_seconds: range_measured.cpu_seconds,
            cpu_percent: range_measured.cpu_percent,
            peak_rss_bytes: range_measured.peak_rss_bytes,
        },
    };

    let complete = ingest.ok && verify.ok && range_reads.ok;
    let out = BenchJson {
        schema_version: 1,
        generated_unix_ms: generated_unix_ms(),
        tool_version: ctx.tool_version.to_string(),
        git_head: ctx.git_head.map(|s| s.to_string()),
        spec_pin: ctx.spec_pin.map(|s| s.to_string()),
        system_fingerprint: ctx.fingerprint.clone(),
        params: BenchParamsJson {
            preset: format!("{:?}", ctx.cfg.preset).to_lowercase(),
            file_size_bytes: ctx.cfg.file_size_bytes,
            part_size_bytes: ctx.cfg.part_size_bytes,
            range_len_bytes: ctx.cfg.range_len_bytes,
            range_ops: ctx.cfg.range_ops,
            seed: ctx.cfg.seed,
        },
        results: BenchResultsJson {
            ingest,
            verify,
            range_reads,
        },
    };

    let out_path = ctx.out_dir.join(out_name);
    std::fs::write(out_path, serde_json::to_string_pretty(&out)?)?;
    Ok(complete)
}
