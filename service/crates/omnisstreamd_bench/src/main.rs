// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 OmnisGenomics

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt as _;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use omnisstream_service::pb::omnisstream::v1 as pbv1;
use omnisstream_service::{serve_with_shutdown, DiskBackend, RetentionMode, ServiceConfig};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Preset {
    Default,
    Ci,
}

#[derive(Debug, Parser)]
#[command(name = "omnisstreamd_bench")]
struct Args {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a single benchmark against the given disk backend.
    Run(RunArgs),

    /// Run both backends (posix, uring) and print a diff table.
    Compare(CompareArgs),

    /// Compare `uring` vs `uring` with Direct IO enabled.
    CompareDirectIo(CompareArgs),
}

#[derive(Clone, Debug, Parser)]
struct CommonArgs {
    /// Predefined size/runtime settings.
    #[arg(long, value_enum, default_value_t = Preset::Default)]
    preset: Preset,

    /// Input size (MiB) for upload/cat scenarios.
    #[arg(long)]
    file_size_mib: Option<u64>,

    /// Part size (MiB) for upload.
    #[arg(long)]
    part_size_mib: Option<u64>,

    /// Range read length (KiB) for random range scenarios.
    #[arg(long)]
    range_len_kib: Option<u64>,

    /// Number of random range read operations.
    #[arg(long)]
    range_ops: Option<u64>,

    /// RNG seed for range offsets (deterministic).
    #[arg(long)]
    seed: Option<u64>,

    /// io_uring submission queue depth (Linux only).
    #[arg(long)]
    uring_queue_depth: Option<u32>,

    /// io_uring read buffer size (bytes).
    #[arg(long)]
    uring_buffer_size: Option<usize>,

    /// io_uring global read buffer count.
    #[arg(long)]
    uring_buffer_count: Option<usize>,

    /// Max in-flight read chunks per request (backpressure).
    #[arg(long)]
    max_inflight_reads_per_request: Option<usize>,

    /// HTTP client concurrency for multi-request scenarios.
    #[arg(long)]
    http_concurrency: Option<usize>,
}

#[derive(Debug, Parser)]
struct RunArgs {
    /// Output JSON path.
    #[arg(long, default_value = "bench.json")]
    out: PathBuf,

    /// Disk backend to benchmark.
    #[arg(long, default_value = "posix")]
    backend: String,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Parser)]
struct CompareArgs {
    /// Output directory for `posix.json` and `uring.json`.
    #[arg(long, default_value = "bench_out")]
    out_dir: PathBuf,

    /// Fail if any regression exceeds this percent (e.g. 5.0).
    #[arg(long)]
    threshold_percent: Option<f64>,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Clone, Debug)]
struct BenchConfig {
    preset: Preset,
    file_size_bytes: u64,
    part_size_bytes: u64,
    range_len_bytes: u64,
    range_ops: u64,
    seed: u64,
    warmup_runs: u32,
    runs: u32,
    http_concurrency: usize,
    uring_queue_depth: u32,
    uring_buffer_size: usize,
    uring_buffer_count: usize,
    max_inflight_reads_per_request: usize,
}

impl BenchConfig {
    fn from_args(args: &CommonArgs) -> Self {
        let mut cfg = match args.preset {
            Preset::Default => Self {
                preset: args.preset,
                file_size_bytes: 256 * 1024 * 1024,
                part_size_bytes: 4 * 1024 * 1024,
                range_len_bytes: 64 * 1024,
                range_ops: 2000,
                seed: 1,
                warmup_runs: 1,
                runs: 3,
                http_concurrency: 16,
                uring_queue_depth: 256,
                uring_buffer_size: 128 * 1024,
                uring_buffer_count: 64,
                max_inflight_reads_per_request: 2,
            },
            Preset::Ci => Self {
                preset: args.preset,
                file_size_bytes: 8 * 1024 * 1024,
                part_size_bytes: 1024 * 1024,
                range_len_bytes: 4 * 1024,
                range_ops: 200,
                seed: 1,
                warmup_runs: 0,
                runs: 1,
                http_concurrency: 4,
                uring_queue_depth: 64,
                uring_buffer_size: 64 * 1024,
                uring_buffer_count: 16,
                max_inflight_reads_per_request: 1,
            },
        };

        if let Some(mib) = args.file_size_mib {
            cfg.file_size_bytes = mib.saturating_mul(1024 * 1024).max(1);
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
        if let Some(v) = args.http_concurrency {
            cfg.http_concurrency = v.clamp(1, 1024);
        }
        if let Some(v) = args.uring_queue_depth {
            cfg.uring_queue_depth = v.clamp(1, 4096);
        }
        if let Some(v) = args.uring_buffer_size {
            cfg.uring_buffer_size = v.clamp(4 * 1024, 16 * 1024 * 1024);
        }
        if let Some(v) = args.uring_buffer_count {
            cfg.uring_buffer_count = v.clamp(1, 1024);
        }
        if let Some(v) = args.max_inflight_reads_per_request {
            cfg.max_inflight_reads_per_request = v.clamp(1, 128);
        }

        cfg
    }
}

#[derive(Debug, Serialize)]
struct BenchJson {
    schema_version: u32,
    generated_unix_ms: u64,
    tool_version: String,
    git_head: Option<String>,
    spec_pin: Option<String>,
    fingerprint: Option<SystemFingerprint>,
    params: BenchParamsJson,
    results: BenchResultsJson,

    /// Service-specific scenario details. Not consumed by `omnisstream_benchdiff`.
    service: ServiceBenchJson,
}

#[derive(Debug, Serialize, Deserialize)]
struct SystemFingerprint {
    runner_name: Option<String>,
    os: Option<String>,
    kernel: Option<String>,
    cpu_model: Option<String>,
    ram_bytes: Option<u64>,
    disk: Option<String>,
    rustc: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BenchParamsJson {
    preset: String,
    file_size_bytes: u64,
    part_size_bytes: u64,
    range_len_bytes: u64,
    range_ops: u64,
    seed: u64,
    #[serde(default)]
    http_concurrency: Option<u64>,
    #[serde(default)]
    uring_queue_depth: Option<u32>,
    #[serde(default)]
    uring_buffer_size: Option<usize>,
    #[serde(default)]
    uring_buffer_count: Option<usize>,
    #[serde(default)]
    max_inflight_reads_per_request: Option<usize>,
    #[serde(default)]
    warmup_runs: Option<u32>,
    #[serde(default)]
    runs: Option<u32>,
}

#[derive(Debug, Serialize, Clone)]
struct BenchResultsJson {
    ingest: BytesScenarioJson,
    verify: BytesScenarioJson,
    range_reads: RangeScenarioJson,
}

#[derive(Debug, Serialize, Clone)]
struct ServiceBenchJson {
    disk_backend: String,
    upload: BytesScenarioJson,
    parts_full: BytesScenarioJson,
    parts_range: RangeScenarioJson,
    cat_full: BytesScenarioJson,
    cat_range: RangeScenarioJson,
    mixed: MixedScenarioJson,
}

#[derive(Debug, Serialize, Clone)]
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

#[derive(Debug, Serialize, Clone)]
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
    latency_p50_ms: Option<f64>,
    latency_p95_ms: Option<f64>,
    latency_max_ms: Option<f64>,
}

#[derive(Debug, Serialize, Clone)]
struct MixedScenarioJson {
    ok: bool,
    error: Option<String>,
    wall_seconds: f64,
    requests: u64,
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
        #[cfg(unix)]
        {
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
                    let v = maxrss as u64;
                    #[cfg(target_os = "macos")]
                    {
                        Some(v)
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        Some(v.saturating_mul(1024))
                    }
                };

                Self {
                    cpu_user_nanos: Some(user.max(0) as u64),
                    cpu_sys_nanos: Some(sys.max(0) as u64),
                    peak_rss_bytes: peak,
                }
            }
        }

        #[cfg(not(unix))]
        {
            Self {
                cpu_user_nanos: None,
                cpu_sys_nanos: None,
                peak_rss_bytes: None,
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

async fn measure_async<F, Fut, T>(f: F) -> (Measured, anyhow::Result<T>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let start_usage = UsageSnapshot::now();
    let start = Instant::now();
    let res = f().await;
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

fn latency_stats(samples: &[Duration]) -> (Option<f64>, Option<f64>, Option<f64>) {
    if samples.is_empty() {
        return (None, None, None);
    }
    let mut ms: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = |pct: f64| -> usize {
        let pct = pct.clamp(0.0, 100.0);
        let pos = (pct / 100.0) * ((ms.len() - 1) as f64);
        pos.round().clamp(0.0, (ms.len() - 1) as f64) as usize
    };
    let p50 = ms[idx(50.0)];
    let p95 = ms[idx(95.0)];
    let max = *ms.last().unwrap_or(&p95);
    (Some(p50), Some(p95), Some(max))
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

fn read_env_string(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_env_u64(key: &str) -> Option<u64> {
    read_env_string(key).and_then(|s| s.parse::<u64>().ok())
}

fn bench_fingerprint() -> Option<SystemFingerprint> {
    let fp = SystemFingerprint {
        runner_name: read_env_string("OMNIS_BENCH_RUNNER"),
        os: read_env_string("OMNIS_BENCH_OS"),
        kernel: read_env_string("OMNIS_BENCH_KERNEL"),
        cpu_model: read_env_string("OMNIS_BENCH_CPU_MODEL"),
        ram_bytes: read_env_u64("OMNIS_BENCH_RAM_BYTES"),
        disk: read_env_string("OMNIS_BENCH_DISK"),
        rustc: read_env_string("OMNIS_BENCH_RUSTC"),
    };

    if fp.runner_name.is_none()
        && fp.os.is_none()
        && fp.kernel.is_none()
        && fp.cpu_model.is_none()
        && fp.ram_bytes.is_none()
        && fp.disk.is_none()
        && fp.rustc.is_none()
    {
        None
    } else {
        Some(fp)
    }
}

fn git_head() -> Option<String> {
    let head = read_optional_trimmed(".git/HEAD")?;
    if let Some(r) = head.strip_prefix("ref:") {
        let r = r.trim();
        read_optional_trimmed(Path::new(".git").join(r))
    } else {
        Some(head)
    }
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

#[derive(Clone, Debug)]
struct PartInfo {
    digest_hex: String,
    stored_length: u64,
}

#[derive(Clone, Debug)]
struct ObjectInfo {
    object_id: String,
    object_version: String,
    object_length: u64,
    parts: Vec<PartInfo>,
}

struct ServerHandle {
    base: String,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}

impl ServerHandle {
    async fn shutdown(self) {
        self.shutdown_tx.send(()).ok();
        let _ = self.join.await;
    }
}

fn gen_part_bytes(seed: u64, part_number: u32, len: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed ^ (part_number as u64).wrapping_mul(0x4f6d_6e69_7353_7472));
    let mut out = vec![0_u8; len];
    let (chunks, remainder) = out.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = rng.next_u64().to_le_bytes();
    }
    if !remainder.is_empty() {
        let v = rng.next_u64().to_le_bytes();
        remainder.copy_from_slice(&v[..remainder.len()]);
    }
    out
}

async fn start_server(
    repo_root: &Path,
    cfg: &BenchConfig,
    backend: DiskBackend,
    direct_io: bool,
) -> anyhow::Result<ServerHandle> {
    std::fs::create_dir_all(repo_root)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base = format!("http://{addr}");

    let svc_cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.to_path_buf(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: direct_io,
        direct_io,
        direct_io_range_compat: direct_io,
        catalog_enabled: true,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 128 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 3600,
        max_concurrent_requests: cfg.http_concurrency.saturating_mul(8).max(32),
        max_range_bytes: cfg.range_len_bytes.max(1024 * 1024),
        disk_backend: backend,
        uring_queue_depth: cfg.uring_queue_depth,
        uring_buffer_size: cfg.uring_buffer_size,
        uring_buffer_count: cfg.uring_buffer_count,
        max_inflight_reads_per_request: cfg.max_inflight_reads_per_request,
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 0,
        read_through_fetch_max_concurrent: 0,
        verify_cache_max_entries: 16_384,
        verify_cache_ttl_seconds: 3600,
        max_part_bytes: cfg.part_size_bytes.max(1),
        max_pending_uploads: 1024,
        max_concurrent_writes: 64,
        max_write_concurrent_per_ip: 64,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: true,
        admin_auth_token: Some("bench-admin".to_string()),
        replication_auth_token: None,
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 20,
        replication_base_backoff_seconds: 5,
        replication_max_backoff_seconds: 300,
        replication_poll_interval_ms: 250,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, svc_cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    wait_ready(&base).await?;

    Ok(ServerHandle {
        base,
        shutdown_tx,
        join,
    })
}

async fn wait_ready(base: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("{base}/healthz");
    for _ in 0..200 {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("timed out waiting for /healthz");
}

#[derive(Debug, Serialize)]
struct ApiCreateUploadRequest {
    object_id: String,
    part_size: u64,
    object_tags: Option<BTreeMap<String, String>>,
    expected_length: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ApiCreateUploadResponse {
    upload_id: String,
}

#[derive(Debug, Deserialize)]
struct ApiPutPartResponse {}

#[derive(Debug, Serialize)]
struct ApiCompleteUploadRequest {
    part_numbers: Vec<u32>,
    final_tags: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct ApiCompleteUploadResponse {
    object_id: String,
    object_version: String,
    manifest_url: String,
}

async fn upload_object(
    client: &reqwest::Client,
    base: &str,
    cfg: &BenchConfig,
    object_id: String,
) -> anyhow::Result<ApiCompleteUploadResponse> {
    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id,
            part_size: cfg.part_size_bytes,
            object_tags: None,
            expected_length: Some(cfg.file_size_bytes),
        })?)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("create upload failed with status {}", resp.status());
    }
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let parts = cfg.file_size_bytes.div_ceil(cfg.part_size_bytes.max(1)) as u32;
    for part_number in 1..=parts {
        let offset = (part_number as u64 - 1).saturating_mul(cfg.part_size_bytes);
        let remaining = cfg.file_size_bytes.saturating_sub(offset);
        let len = (cfg.part_size_bytes).min(remaining) as usize;
        let bytes = gen_part_bytes(cfg.seed, part_number, len);

        let put_url = format!(
            "{base}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&put_url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "put part {part_number} failed with status {}",
                resp.status()
            );
        }
        let _put: ApiPutPartResponse = serde_json::from_slice(&resp.bytes().await?)?;
    }

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: (1..=parts).collect(),
            final_tags: None,
        })?)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("complete upload failed with status {}", resp.status());
    }
    Ok(serde_json::from_slice(&resp.bytes().await?)?)
}

fn parse_manifest(manifest_bytes: &[u8]) -> anyhow::Result<(u64, Vec<PartInfo>)> {
    let pb = pbv1::ObjectManifest::decode(manifest_bytes)
        .context("failed to decode manifest protobuf")?;

    let mut parts = Vec::with_capacity(pb.parts.len());
    for part in pb.parts {
        let digest = part
            .hashes
            .into_iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("manifest part missing blake3 digest")?
            .digest;
        parts.push(PartInfo {
            digest_hex: hex::encode(digest),
            stored_length: part.stored_length,
        });
    }
    Ok((pb.object_length, parts))
}

async fn drain_response_bytes(resp: reqwest::Response) -> anyhow::Result<u64> {
    let mut total = 0_u64;
    let mut stream = resp.bytes_stream();
    while let Some(next) = stream.next().await {
        let chunk = next?;
        total = total.saturating_add(chunk.len() as u64);
    }
    Ok(total)
}

async fn get_bytes(
    client: &reqwest::Client,
    url: &str,
    range: Option<(u64, u64)>,
) -> anyhow::Result<u64> {
    let mut req = client.get(url);
    let expect_status = if let Some((offset, len)) = range {
        let end = offset.saturating_add(len.saturating_sub(1));
        req = req.header(reqwest::header::RANGE, format!("bytes={offset}-{end}"));
        reqwest::StatusCode::PARTIAL_CONTENT
    } else {
        reqwest::StatusCode::OK
    };

    let resp = req.send().await?;
    if resp.status() != expect_status {
        anyhow::bail!(
            "GET {url} failed (status {}, expected {})",
            resp.status(),
            expect_status
        );
    }
    drain_response_bytes(resp).await
}

async fn service_bench_once(
    cfg: &BenchConfig,
    backend: DiskBackend,
    direct_io: bool,
) -> anyhow::Result<(Measured, ServiceBenchJson, BenchResultsJson)> {
    let tmp = tempfile::tempdir()?;
    let repo_root = tmp.path().join("repo");

    let server = start_server(&repo_root, cfg, backend, direct_io).await?;
    let client = reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let object_id = format!("bench-{}", uuid::Uuid::new_v4());

    let (upload_measured, upload_res) =
        measure_async(|| async { upload_object(&client, &server.base, cfg, object_id).await })
            .await;
    let upload_completed = match upload_res {
        Ok(v) => v,
        Err(e) => {
            server.shutdown().await;
            return Err(e);
        }
    };

    let upload_s = BytesScenarioJson {
        ok: true,
        error: None,
        wall_seconds: upload_measured.wall.as_secs_f64(),
        bytes: cfg.file_size_bytes,
        bytes_per_sec: throughput(cfg.file_size_bytes, upload_measured.wall),
        parts: cfg.file_size_bytes.div_ceil(cfg.part_size_bytes.max(1)),
        cpu_seconds: upload_measured.cpu_seconds,
        cpu_percent: upload_measured.cpu_percent,
        peak_rss_bytes: upload_measured.peak_rss_bytes,
    };

    let manifest_url = if upload_completed.manifest_url.starts_with("http://")
        || upload_completed.manifest_url.starts_with("https://")
    {
        upload_completed.manifest_url.clone()
    } else {
        format!("{}{}", server.base, upload_completed.manifest_url)
    };
    let manifest_bytes = client
        .get(&manifest_url)
        .send()
        .await?
        .bytes()
        .await?
        .to_vec();
    let (object_length, parts) = parse_manifest(&manifest_bytes)?;
    let obj = ObjectInfo {
        object_id: upload_completed.object_id,
        object_version: upload_completed.object_version,
        object_length,
        parts,
    };

    let (parts_full_measured, parts_full_res) = measure_async(|| async {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.http_concurrency));
        let mut join_set = tokio::task::JoinSet::<anyhow::Result<u64>>::new();
        for part in &obj.parts {
            let permit = sem.clone().acquire_owned().await?;
            let client = client.clone();
            let url = format!("{}/v1/parts/{}", server.base, part.digest_hex);
            join_set.spawn(async move {
                let _permit = permit;
                get_bytes(&client, &url, None).await
            });
        }
        let mut total = 0_u64;
        while let Some(res) = join_set.join_next().await {
            total = total.saturating_add(res??);
        }
        Ok(total)
    })
    .await;
    let parts_full = match parts_full_res {
        Ok(bytes) => BytesScenarioJson {
            ok: true,
            error: None,
            wall_seconds: parts_full_measured.wall.as_secs_f64(),
            bytes,
            bytes_per_sec: throughput(bytes, parts_full_measured.wall),
            parts: obj.parts.len() as u64,
            cpu_seconds: parts_full_measured.cpu_seconds,
            cpu_percent: parts_full_measured.cpu_percent,
            peak_rss_bytes: parts_full_measured.peak_rss_bytes,
        },
        Err(e) => BytesScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: parts_full_measured.wall.as_secs_f64(),
            bytes: obj.object_length,
            bytes_per_sec: throughput(obj.object_length, parts_full_measured.wall),
            parts: obj.parts.len() as u64,
            cpu_seconds: parts_full_measured.cpu_seconds,
            cpu_percent: parts_full_measured.cpu_percent,
            peak_rss_bytes: parts_full_measured.peak_rss_bytes,
        },
    };

    let (parts_range_measured, parts_range_res) = measure_async(|| async {
        let mut rng = SplitMix64::new(cfg.seed ^ 0xA5A5_5A5A_0123_4567);
        let mut ops = Vec::with_capacity(cfg.range_ops as usize);
        for _ in 0..cfg.range_ops {
            let idx = if obj.parts.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % obj.parts.len()
            };
            let p = &obj.parts[idx];
            let plen = p.stored_length.max(1);
            let len = cfg.range_len_bytes.min(plen).max(1);
            let max_offset = plen.saturating_sub(len);
            let offset = if max_offset == 0 {
                0
            } else {
                rng.next_u64() % (max_offset + 1)
            };
            ops.push((p.digest_hex.clone(), offset, len));
        }

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.http_concurrency));
        let mut join_set = tokio::task::JoinSet::<anyhow::Result<(u64, Duration)>>::new();
        for (digest, offset, len) in ops {
            let permit = sem.clone().acquire_owned().await?;
            let client = client.clone();
            let url = format!("{}/v1/parts/{digest}", server.base);
            join_set.spawn(async move {
                let _permit = permit;
                let start = Instant::now();
                let bytes = get_bytes(&client, &url, Some((offset, len))).await?;
                Ok((bytes, start.elapsed()))
            });
        }

        let mut total = 0_u64;
        let mut latencies = Vec::with_capacity(cfg.range_ops as usize);
        while let Some(res) = join_set.join_next().await {
            let (bytes, latency) = res??;
            total = total.saturating_add(bytes);
            latencies.push(latency);
        }
        Ok((total, latencies))
    })
    .await;
    let parts_range = match parts_range_res {
        Ok((bytes, latencies)) => {
            let (p50, p95, pmax) = latency_stats(&latencies);
            RangeScenarioJson {
                ok: true,
                error: None,
                wall_seconds: parts_range_measured.wall.as_secs_f64(),
                ops: cfg.range_ops,
                ops_per_sec: qps(cfg.range_ops, parts_range_measured.wall),
                bytes,
                bytes_per_sec: throughput(bytes, parts_range_measured.wall),
                cpu_seconds: parts_range_measured.cpu_seconds,
                cpu_percent: parts_range_measured.cpu_percent,
                peak_rss_bytes: parts_range_measured.peak_rss_bytes,
                latency_p50_ms: p50,
                latency_p95_ms: p95,
                latency_max_ms: pmax,
            }
        }
        Err(e) => RangeScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: parts_range_measured.wall.as_secs_f64(),
            ops: cfg.range_ops,
            ops_per_sec: qps(cfg.range_ops, parts_range_measured.wall),
            bytes: cfg.range_ops.saturating_mul(cfg.range_len_bytes),
            bytes_per_sec: throughput(
                cfg.range_ops.saturating_mul(cfg.range_len_bytes),
                parts_range_measured.wall,
            ),
            cpu_seconds: parts_range_measured.cpu_seconds,
            cpu_percent: parts_range_measured.cpu_percent,
            peak_rss_bytes: parts_range_measured.peak_rss_bytes,
            latency_p50_ms: None,
            latency_p95_ms: None,
            latency_max_ms: None,
        },
    };

    let cat_url = format!(
        "{}/v1/objects/{}/versions/{}/cat",
        server.base, obj.object_id, obj.object_version
    );
    let (cat_full_measured, cat_full_res) =
        measure_async(|| async { get_bytes(&client, &cat_url, None).await }).await;
    let cat_full = match cat_full_res {
        Ok(bytes) => BytesScenarioJson {
            ok: true,
            error: None,
            wall_seconds: cat_full_measured.wall.as_secs_f64(),
            bytes,
            bytes_per_sec: throughput(bytes, cat_full_measured.wall),
            parts: obj.parts.len() as u64,
            cpu_seconds: cat_full_measured.cpu_seconds,
            cpu_percent: cat_full_measured.cpu_percent,
            peak_rss_bytes: cat_full_measured.peak_rss_bytes,
        },
        Err(e) => BytesScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: cat_full_measured.wall.as_secs_f64(),
            bytes: obj.object_length,
            bytes_per_sec: throughput(obj.object_length, cat_full_measured.wall),
            parts: obj.parts.len() as u64,
            cpu_seconds: cat_full_measured.cpu_seconds,
            cpu_percent: cat_full_measured.cpu_percent,
            peak_rss_bytes: cat_full_measured.peak_rss_bytes,
        },
    };

    let (cat_range_measured, cat_range_res) = measure_async(|| async {
        let len = cfg.range_len_bytes.min(obj.object_length.max(1)).max(1);
        let max_offset = obj.object_length.saturating_sub(len);

        let mut rng = SplitMix64::new(cfg.seed);
        let mut ops = Vec::with_capacity(cfg.range_ops as usize);
        for _ in 0..cfg.range_ops {
            let offset = if max_offset == 0 {
                0
            } else {
                rng.next_u64() % (max_offset + 1)
            };
            ops.push((offset, len));
        }

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.http_concurrency));
        let mut join_set = tokio::task::JoinSet::<anyhow::Result<(u64, Duration)>>::new();
        for (offset, len) in ops {
            let permit = sem.clone().acquire_owned().await?;
            let client = client.clone();
            let url = cat_url.clone();
            join_set.spawn(async move {
                let _permit = permit;
                let start = Instant::now();
                let bytes = get_bytes(&client, &url, Some((offset, len))).await?;
                Ok((bytes, start.elapsed()))
            });
        }

        let mut total = 0_u64;
        let mut latencies = Vec::with_capacity(cfg.range_ops as usize);
        while let Some(res) = join_set.join_next().await {
            let (bytes, latency) = res??;
            total = total.saturating_add(bytes);
            latencies.push(latency);
        }
        Ok((total, latencies))
    })
    .await;
    let cat_range = match cat_range_res {
        Ok((bytes, latencies)) => {
            let (p50, p95, pmax) = latency_stats(&latencies);
            RangeScenarioJson {
                ok: true,
                error: None,
                wall_seconds: cat_range_measured.wall.as_secs_f64(),
                ops: cfg.range_ops,
                ops_per_sec: qps(cfg.range_ops, cat_range_measured.wall),
                bytes,
                bytes_per_sec: throughput(bytes, cat_range_measured.wall),
                cpu_seconds: cat_range_measured.cpu_seconds,
                cpu_percent: cat_range_measured.cpu_percent,
                peak_rss_bytes: cat_range_measured.peak_rss_bytes,
                latency_p50_ms: p50,
                latency_p95_ms: p95,
                latency_max_ms: pmax,
            }
        }
        Err(e) => RangeScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: cat_range_measured.wall.as_secs_f64(),
            ops: cfg.range_ops,
            ops_per_sec: qps(cfg.range_ops, cat_range_measured.wall),
            bytes: cfg.range_ops.saturating_mul(cfg.range_len_bytes),
            bytes_per_sec: throughput(
                cfg.range_ops.saturating_mul(cfg.range_len_bytes),
                cat_range_measured.wall,
            ),
            cpu_seconds: cat_range_measured.cpu_seconds,
            cpu_percent: cat_range_measured.cpu_percent,
            peak_rss_bytes: cat_range_measured.peak_rss_bytes,
            latency_p50_ms: None,
            latency_p95_ms: None,
            latency_max_ms: None,
        },
    };

    let (mixed_measured, mixed_res) = measure_async(|| async {
        let mut rng = SplitMix64::new(cfg.seed ^ 0xDEAD_BEEF_CAFE_BABE);

        let mixed_uploads = match cfg.preset {
            Preset::Default => 5_u64,
            Preset::Ci => 1_u64,
        };
        let mixed_range_ops = (cfg.range_ops / 10).max(1);
        let total_ops = mixed_uploads
            .saturating_add(mixed_range_ops)
            .saturating_add(mixed_range_ops);

        enum Op {
            CatRange(u64, u64),
            PartRange(String, u64, u64),
            Upload(String, u32, Vec<u8>),
        }

        let mut ops = Vec::with_capacity(total_ops as usize);

        for i in 0..mixed_uploads {
            let object_id = format!("bench-mixed-{}-{}", obj.object_id, i);
            let len = cfg.part_size_bytes.clamp(1, 4_u64 * 1024 * 1024) as usize;
            let bytes = gen_part_bytes(cfg.seed ^ 0x1234_5678, i as u32 + 1, len);
            ops.push(Op::Upload(object_id, 1, bytes));
        }

        for _ in 0..mixed_range_ops {
            let len = cfg.range_len_bytes.min(obj.object_length.max(1)).max(1);
            let max_offset = obj.object_length.saturating_sub(len);
            let offset = if max_offset == 0 {
                0
            } else {
                rng.next_u64() % (max_offset + 1)
            };
            ops.push(Op::CatRange(offset, len));
        }

        for _ in 0..mixed_range_ops {
            let idx = if obj.parts.is_empty() {
                0
            } else {
                (rng.next_u64() as usize) % obj.parts.len()
            };
            let p = &obj.parts[idx];
            let plen = p.stored_length.max(1);
            let len = cfg.range_len_bytes.min(plen).max(1);
            let max_offset = plen.saturating_sub(len);
            let offset = if max_offset == 0 {
                0
            } else {
                rng.next_u64() % (max_offset + 1)
            };
            ops.push(Op::PartRange(p.digest_hex.clone(), offset, len));
        }

        for i in (1..ops.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            ops.swap(i, j);
        }

        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.http_concurrency));
        let mut join_set = tokio::task::JoinSet::<anyhow::Result<(u64, u64)>>::new();
        for op in ops {
            let permit = sem.clone().acquire_owned().await?;
            let client = client.clone();
            let base = server.base.clone();
            let cat_url = cat_url.clone();
            join_set.spawn(async move {
                let _permit = permit;
                match op {
                    Op::CatRange(offset, len) => {
                        let bytes = get_bytes(&client, &cat_url, Some((offset, len))).await?;
                        Ok((1, bytes))
                    }
                    Op::PartRange(digest, offset, len) => {
                        let url = format!("{base}/v1/parts/{digest}");
                        let bytes = get_bytes(&client, &url, Some((offset, len))).await?;
                        Ok((1, bytes))
                    }
                    Op::Upload(object_id, part_number, bytes) => {
                        let len_u64 = bytes.len() as u64;
                        let create_url = format!("{base}/v1/uploads");
                        let resp = client
                            .post(&create_url)
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .body(serde_json::to_vec(&ApiCreateUploadRequest {
                                object_id,
                                part_size: len_u64,
                                object_tags: None,
                                expected_length: Some(len_u64),
                            })?)
                            .send()
                            .await?;
                        if !resp.status().is_success() {
                            anyhow::bail!(
                                "mixed create upload failed with status {}",
                                resp.status()
                            );
                        }
                        let created: ApiCreateUploadResponse =
                            serde_json::from_slice(&resp.bytes().await?)?;

                        let put_url = format!(
                            "{base}/v1/uploads/{}/parts/{part_number}",
                            created.upload_id
                        );
                        let resp = client
                            .put(&put_url)
                            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                            .body(bytes)
                            .send()
                            .await?;
                        if !resp.status().is_success() {
                            anyhow::bail!("mixed put part failed with status {}", resp.status());
                        }
                        let _put: ApiPutPartResponse =
                            serde_json::from_slice(&resp.bytes().await?)?;

                        let complete_url =
                            format!("{base}/v1/uploads/{}/complete", created.upload_id);
                        let resp = client
                            .post(&complete_url)
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .body(serde_json::to_vec(&ApiCompleteUploadRequest {
                                part_numbers: vec![part_number],
                                final_tags: None,
                            })?)
                            .send()
                            .await?;
                        if !resp.status().is_success() {
                            anyhow::bail!("mixed complete failed with status {}", resp.status());
                        }
                        let _completed: ApiCompleteUploadResponse =
                            serde_json::from_slice(&resp.bytes().await?)?;

                        Ok((3, len_u64))
                    }
                }
            });
        }

        let mut requests = 0_u64;
        let mut bytes = 0_u64;
        while let Some(res) = join_set.join_next().await {
            let (reqs, b) = res??;
            requests = requests.saturating_add(reqs);
            bytes = bytes.saturating_add(b);
        }
        Ok((requests, bytes))
    })
    .await;
    let mixed = match mixed_res {
        Ok((requests, bytes)) => MixedScenarioJson {
            ok: true,
            error: None,
            wall_seconds: mixed_measured.wall.as_secs_f64(),
            requests,
            bytes,
            bytes_per_sec: throughput(bytes, mixed_measured.wall),
            cpu_seconds: mixed_measured.cpu_seconds,
            cpu_percent: mixed_measured.cpu_percent,
            peak_rss_bytes: mixed_measured.peak_rss_bytes,
        },
        Err(e) => MixedScenarioJson {
            ok: false,
            error: Some(e.to_string()),
            wall_seconds: mixed_measured.wall.as_secs_f64(),
            requests: 0,
            bytes: 0,
            bytes_per_sec: 0.0,
            cpu_seconds: mixed_measured.cpu_seconds,
            cpu_percent: mixed_measured.cpu_percent,
            peak_rss_bytes: mixed_measured.peak_rss_bytes,
        },
    };

    server.shutdown().await;
    drop(tmp);

    let service = ServiceBenchJson {
        disk_backend: if direct_io {
            format!("{}_direct_io", backend.as_str())
        } else {
            backend.as_str().to_string()
        },
        upload: upload_s,
        parts_full: parts_full.clone(),
        parts_range: parts_range.clone(),
        cat_full: cat_full.clone(),
        cat_range: cat_range.clone(),
        mixed: mixed.clone(),
    };

    // Benchdiff compatibility mapping:
    // - ingest: upload
    // - verify: cat_full
    // - range_reads: cat_range
    let mapped = BenchResultsJson {
        ingest: service.upload.clone(),
        verify: service.cat_full.clone(),
        range_reads: service.cat_range.clone(),
    };

    Ok((upload_measured, service, mapped))
}

async fn service_bench(
    cfg: &BenchConfig,
    backend: DiskBackend,
    direct_io: bool,
) -> anyhow::Result<(Measured, ServiceBenchJson, BenchResultsJson)> {
    for _ in 0..cfg.warmup_runs {
        let _ = service_bench_once(cfg, backend, direct_io).await?;
    }

    let mut samples = Vec::new();
    for _ in 0..cfg.runs {
        let (measured, service, mapped) = service_bench_once(cfg, backend, direct_io).await?;
        samples.push(RunSample {
            measured,
            service,
            mapped,
        });
    }

    let median = pick_median_sample(&samples)?;
    Ok((median.measured, median.service, median.mapped))
}

fn parse_backend(s: &str) -> anyhow::Result<DiskBackend> {
    DiskBackend::parse(s).map_err(|e| anyhow::anyhow!(e.to_string()))
}

fn write_json(path: &Path, bench: &BenchJson) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, serde_json::to_string_pretty(bench)?)?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

#[derive(Debug, Deserialize)]
struct DiffBenchJson {
    schema_version: u32,
    params: BenchParamsJson,
    results: DiffBenchResultsJson,
}

#[derive(Debug, Deserialize)]
struct DiffBenchResultsJson {
    ingest: DiffBytesScenarioJson,
    verify: DiffBytesScenarioJson,
    range_reads: DiffRangeScenarioJson,
}

#[derive(Debug, Deserialize)]
struct DiffBytesScenarioJson {
    ok: bool,
    wall_seconds: f64,
    bytes_per_sec: f64,
    cpu_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    peak_rss_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DiffRangeScenarioJson {
    ok: bool,
    wall_seconds: f64,
    ops_per_sec: f64,
    bytes_per_sec: f64,
    cpu_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    peak_rss_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum Better {
    Higher,
    Lower,
}

#[derive(Clone, Copy, Debug)]
struct MetricRow {
    key: &'static str,
    better: Better,
    base: f64,
    new: f64,
}

impl MetricRow {
    fn delta_pct(self) -> Option<f64> {
        if self.base == 0.0 {
            return None;
        }
        Some(((self.new - self.base) / self.base) * 100.0)
    }

    fn is_regression(self, threshold_pct: f64) -> bool {
        let Some(d) = self.delta_pct() else {
            return false;
        };
        match self.better {
            Better::Higher => d < -threshold_pct,
            Better::Lower => d > threshold_pct,
        }
    }
}

fn bytes_rows(
    prefix: &'static str,
    base: DiffBytesScenarioJson,
    new: DiffBytesScenarioJson,
) -> Vec<MetricRow> {
    let mut out = Vec::new();
    out.push(MetricRow {
        key: concat_key(prefix, "bytes_per_sec"),
        better: Better::Higher,
        base: base.bytes_per_sec,
        new: new.bytes_per_sec,
    });
    out.push(MetricRow {
        key: concat_key(prefix, "wall_seconds"),
        better: Better::Lower,
        base: base.wall_seconds,
        new: new.wall_seconds,
    });
    if let (Some(b), Some(n)) = (base.cpu_seconds, new.cpu_seconds) {
        out.push(MetricRow {
            key: concat_key(prefix, "cpu_seconds"),
            better: Better::Lower,
            base: b,
            new: n,
        });
    }
    if let (Some(b), Some(n)) = (base.cpu_percent, new.cpu_percent) {
        out.push(MetricRow {
            key: concat_key(prefix, "cpu_percent"),
            better: Better::Lower,
            base: b,
            new: n,
        });
    }
    if let (Some(b), Some(n)) = (base.peak_rss_bytes, new.peak_rss_bytes) {
        out.push(MetricRow {
            key: concat_key(prefix, "peak_rss_bytes"),
            better: Better::Lower,
            base: b as f64,
            new: n as f64,
        });
    }
    out
}

fn range_rows(
    prefix: &'static str,
    base: DiffRangeScenarioJson,
    new: DiffRangeScenarioJson,
) -> Vec<MetricRow> {
    let mut out = Vec::new();
    out.push(MetricRow {
        key: concat_key(prefix, "ops_per_sec"),
        better: Better::Higher,
        base: base.ops_per_sec,
        new: new.ops_per_sec,
    });
    out.push(MetricRow {
        key: concat_key(prefix, "bytes_per_sec"),
        better: Better::Higher,
        base: base.bytes_per_sec,
        new: new.bytes_per_sec,
    });
    out.push(MetricRow {
        key: concat_key(prefix, "wall_seconds"),
        better: Better::Lower,
        base: base.wall_seconds,
        new: new.wall_seconds,
    });
    if let (Some(b), Some(n)) = (base.cpu_seconds, new.cpu_seconds) {
        out.push(MetricRow {
            key: concat_key(prefix, "cpu_seconds"),
            better: Better::Lower,
            base: b,
            new: n,
        });
    }
    if let (Some(b), Some(n)) = (base.cpu_percent, new.cpu_percent) {
        out.push(MetricRow {
            key: concat_key(prefix, "cpu_percent"),
            better: Better::Lower,
            base: b,
            new: n,
        });
    }
    if let (Some(b), Some(n)) = (base.peak_rss_bytes, new.peak_rss_bytes) {
        out.push(MetricRow {
            key: concat_key(prefix, "peak_rss_bytes"),
            better: Better::Lower,
            base: b as f64,
            new: n as f64,
        });
    }
    out
}

fn concat_key(prefix: &'static str, metric: &'static str) -> &'static str {
    match (prefix, metric) {
        ("ingest", "bytes_per_sec") => "ingest.bytes_per_sec",
        ("ingest", "wall_seconds") => "ingest.wall_seconds",
        ("ingest", "cpu_seconds") => "ingest.cpu_seconds",
        ("ingest", "cpu_percent") => "ingest.cpu_percent",
        ("ingest", "peak_rss_bytes") => "ingest.peak_rss_bytes",

        ("verify", "bytes_per_sec") => "verify.bytes_per_sec",
        ("verify", "wall_seconds") => "verify.wall_seconds",
        ("verify", "cpu_seconds") => "verify.cpu_seconds",
        ("verify", "cpu_percent") => "verify.cpu_percent",
        ("verify", "peak_rss_bytes") => "verify.peak_rss_bytes",

        ("range_reads", "ops_per_sec") => "range_reads.ops_per_sec",
        ("range_reads", "bytes_per_sec") => "range_reads.bytes_per_sec",
        ("range_reads", "wall_seconds") => "range_reads.wall_seconds",
        ("range_reads", "cpu_seconds") => "range_reads.cpu_seconds",
        ("range_reads", "cpu_percent") => "range_reads.cpu_percent",
        ("range_reads", "peak_rss_bytes") => "range_reads.peak_rss_bytes",
        _ => "unknown",
    }
}

fn print_table(rows: &[MetricRow]) {
    println!(
        "{:<28} {:>14} {:>14} {:>10}",
        "metric", "base", "new", "delta%"
    );
    for r in rows {
        let delta = r
            .delta_pct()
            .map(|d| format!("{d:+.2}%"))
            .unwrap_or_else(|| "n/a".to_string());
        println!(
            "{:<28} {:>14.4} {:>14.4} {:>10}",
            r.key, r.base, r.new, delta
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.cmd {
        Command::Run(args) => {
            let cfg = BenchConfig::from_args(&args.common);
            let backend = parse_backend(&args.backend)?;

            let spec_pin = read_optional_trimmed("SPEC_PIN.txt");
            let git_head = git_head();
            let tool_version = env!("CARGO_PKG_VERSION").to_string();

            let (_measured, service, mapped) = service_bench(&cfg, backend, false).await?;

            let bench = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version,
                git_head,
                spec_pin,
                fingerprint: bench_fingerprint(),
                params: BenchParamsJson {
                    preset: format!("{:?}", cfg.preset).to_lowercase(),
                    file_size_bytes: cfg.file_size_bytes,
                    part_size_bytes: cfg.part_size_bytes,
                    range_len_bytes: cfg.range_len_bytes,
                    range_ops: cfg.range_ops,
                    seed: cfg.seed,
                    http_concurrency: Some(cfg.http_concurrency as u64),
                    uring_queue_depth: Some(cfg.uring_queue_depth),
                    uring_buffer_size: Some(cfg.uring_buffer_size),
                    uring_buffer_count: Some(cfg.uring_buffer_count),
                    max_inflight_reads_per_request: Some(cfg.max_inflight_reads_per_request),
                    warmup_runs: Some(cfg.warmup_runs),
                    runs: Some(cfg.runs),
                },
                results: mapped,
                service,
            };

            write_json(&args.out, &bench)?;
            if !bench.results.ingest.ok || !bench.results.verify.ok || !bench.results.range_reads.ok
            {
                anyhow::bail!("one or more benchmark scenarios failed");
            }
            Ok(())
        }
        Command::Compare(args) => {
            let cfg = BenchConfig::from_args(&args.common);
            std::fs::create_dir_all(&args.out_dir)?;
            let posix_path = args.out_dir.join("posix.json");
            let uring_path = args.out_dir.join("uring.json");

            let spec_pin = read_optional_trimmed("SPEC_PIN.txt");
            let git_head = git_head();
            let tool_version = env!("CARGO_PKG_VERSION").to_string();

            let (_measured, posix_service, posix_mapped) =
                service_bench(&cfg, DiskBackend::Posix, false).await?;
            let posix = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version: tool_version.clone(),
                git_head: git_head.clone(),
                spec_pin: spec_pin.clone(),
                fingerprint: bench_fingerprint(),
                params: BenchParamsJson {
                    preset: format!("{:?}", cfg.preset).to_lowercase(),
                    file_size_bytes: cfg.file_size_bytes,
                    part_size_bytes: cfg.part_size_bytes,
                    range_len_bytes: cfg.range_len_bytes,
                    range_ops: cfg.range_ops,
                    seed: cfg.seed,
                    http_concurrency: Some(cfg.http_concurrency as u64),
                    uring_queue_depth: Some(cfg.uring_queue_depth),
                    uring_buffer_size: Some(cfg.uring_buffer_size),
                    uring_buffer_count: Some(cfg.uring_buffer_count),
                    max_inflight_reads_per_request: Some(cfg.max_inflight_reads_per_request),
                    warmup_runs: Some(cfg.warmup_runs),
                    runs: Some(cfg.runs),
                },
                results: posix_mapped,
                service: posix_service,
            };
            write_json(&posix_path, &posix)?;

            let (_measured, uring_service, uring_mapped) =
                service_bench(&cfg, DiskBackend::Uring, false).await?;
            let uring = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version,
                git_head,
                spec_pin,
                fingerprint: bench_fingerprint(),
                params: BenchParamsJson {
                    preset: format!("{:?}", cfg.preset).to_lowercase(),
                    file_size_bytes: cfg.file_size_bytes,
                    part_size_bytes: cfg.part_size_bytes,
                    range_len_bytes: cfg.range_len_bytes,
                    range_ops: cfg.range_ops,
                    seed: cfg.seed,
                    http_concurrency: Some(cfg.http_concurrency as u64),
                    uring_queue_depth: Some(cfg.uring_queue_depth),
                    uring_buffer_size: Some(cfg.uring_buffer_size),
                    uring_buffer_count: Some(cfg.uring_buffer_count),
                    max_inflight_reads_per_request: Some(cfg.max_inflight_reads_per_request),
                    warmup_runs: Some(cfg.warmup_runs),
                    runs: Some(cfg.runs),
                },
                results: uring_mapped,
                service: uring_service,
            };
            write_json(&uring_path, &uring)?;

            let base: DiffBenchJson = serde_json::from_slice(&std::fs::read(&posix_path)?)?;
            let new: DiffBenchJson = serde_json::from_slice(&std::fs::read(&uring_path)?)?;

            if base.schema_version != 1 || new.schema_version != 1 {
                anyhow::bail!(
                    "unsupported schema_version (base={}, new={})",
                    base.schema_version,
                    new.schema_version
                );
            }
            if base.params.preset != new.params.preset
                || base.params.file_size_bytes != new.params.file_size_bytes
                || base.params.part_size_bytes != new.params.part_size_bytes
                || base.params.range_len_bytes != new.params.range_len_bytes
                || base.params.range_ops != new.params.range_ops
                || base.params.seed != new.params.seed
                || base.params.http_concurrency != new.params.http_concurrency
                || base.params.uring_queue_depth != new.params.uring_queue_depth
                || base.params.uring_buffer_size != new.params.uring_buffer_size
                || base.params.uring_buffer_count != new.params.uring_buffer_count
                || base.params.max_inflight_reads_per_request
                    != new.params.max_inflight_reads_per_request
                || base.params.warmup_runs != new.params.warmup_runs
                || base.params.runs != new.params.runs
            {
                anyhow::bail!("bench params differ; refuse to diff different scenarios");
            }
            if !base.results.ingest.ok || !base.results.verify.ok || !base.results.range_reads.ok {
                anyhow::bail!("posix bench contains failed scenario(s)");
            }
            if !new.results.ingest.ok || !new.results.verify.ok || !new.results.range_reads.ok {
                anyhow::bail!("uring bench contains failed scenario(s)");
            }

            let mut rows = Vec::new();
            rows.extend(bytes_rows(
                "ingest",
                base.results.ingest,
                new.results.ingest,
            ));
            rows.extend(bytes_rows(
                "verify",
                base.results.verify,
                new.results.verify,
            ));
            rows.extend(range_rows(
                "range_reads",
                base.results.range_reads,
                new.results.range_reads,
            ));

            print_table(&rows);

            if let Some(threshold) = args.threshold_percent {
                if threshold < 0.0 {
                    anyhow::bail!("threshold_percent must be >= 0");
                }

                let mut bad = Vec::new();
                for row in rows {
                    if row.is_regression(threshold) {
                        bad.push(row.key);
                    }
                }

                if !bad.is_empty() {
                    anyhow::bail!(
                        "regression over threshold ({threshold}%): {}",
                        bad.join(", ")
                    );
                }
            }

            Ok(())
        }
        Command::CompareDirectIo(args) => {
            let cfg = BenchConfig::from_args(&args.common);
            std::fs::create_dir_all(&args.out_dir)?;
            let base_path = args.out_dir.join("uring.json");
            let new_path = args.out_dir.join("uring_direct_io.json");

            let spec_pin = read_optional_trimmed("SPEC_PIN.txt");
            let git_head = git_head();
            let tool_version = env!("CARGO_PKG_VERSION").to_string();

            let (_measured, base_service, base_mapped) =
                service_bench(&cfg, DiskBackend::Uring, false).await?;
            let base = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version: tool_version.clone(),
                git_head: git_head.clone(),
                spec_pin: spec_pin.clone(),
                fingerprint: bench_fingerprint(),
                params: BenchParamsJson {
                    preset: format!("{:?}", cfg.preset).to_lowercase(),
                    file_size_bytes: cfg.file_size_bytes,
                    part_size_bytes: cfg.part_size_bytes,
                    range_len_bytes: cfg.range_len_bytes,
                    range_ops: cfg.range_ops,
                    seed: cfg.seed,
                    http_concurrency: Some(cfg.http_concurrency as u64),
                    uring_queue_depth: Some(cfg.uring_queue_depth),
                    uring_buffer_size: Some(cfg.uring_buffer_size),
                    uring_buffer_count: Some(cfg.uring_buffer_count),
                    max_inflight_reads_per_request: Some(cfg.max_inflight_reads_per_request),
                    warmup_runs: Some(cfg.warmup_runs),
                    runs: Some(cfg.runs),
                },
                results: base_mapped,
                service: base_service,
            };
            write_json(&base_path, &base)?;

            let (_measured, new_service, new_mapped) =
                service_bench(&cfg, DiskBackend::Uring, true).await?;
            let new = BenchJson {
                schema_version: 1,
                generated_unix_ms: generated_unix_ms(),
                tool_version,
                git_head,
                spec_pin,
                fingerprint: bench_fingerprint(),
                params: BenchParamsJson {
                    preset: format!("{:?}", cfg.preset).to_lowercase(),
                    file_size_bytes: cfg.file_size_bytes,
                    part_size_bytes: cfg.part_size_bytes,
                    range_len_bytes: cfg.range_len_bytes,
                    range_ops: cfg.range_ops,
                    seed: cfg.seed,
                    http_concurrency: Some(cfg.http_concurrency as u64),
                    uring_queue_depth: Some(cfg.uring_queue_depth),
                    uring_buffer_size: Some(cfg.uring_buffer_size),
                    uring_buffer_count: Some(cfg.uring_buffer_count),
                    max_inflight_reads_per_request: Some(cfg.max_inflight_reads_per_request),
                    warmup_runs: Some(cfg.warmup_runs),
                    runs: Some(cfg.runs),
                },
                results: new_mapped,
                service: new_service,
            };
            write_json(&new_path, &new)?;

            let base: DiffBenchJson = serde_json::from_slice(&std::fs::read(&base_path)?)?;
            let new: DiffBenchJson = serde_json::from_slice(&std::fs::read(&new_path)?)?;

            if base.schema_version != 1 || new.schema_version != 1 {
                anyhow::bail!(
                    "unsupported schema_version (base={}, new={})",
                    base.schema_version,
                    new.schema_version
                );
            }
            if base.params.preset != new.params.preset
                || base.params.file_size_bytes != new.params.file_size_bytes
                || base.params.part_size_bytes != new.params.part_size_bytes
                || base.params.range_len_bytes != new.params.range_len_bytes
                || base.params.range_ops != new.params.range_ops
                || base.params.seed != new.params.seed
                || base.params.http_concurrency != new.params.http_concurrency
                || base.params.uring_queue_depth != new.params.uring_queue_depth
                || base.params.uring_buffer_size != new.params.uring_buffer_size
                || base.params.uring_buffer_count != new.params.uring_buffer_count
                || base.params.max_inflight_reads_per_request
                    != new.params.max_inflight_reads_per_request
                || base.params.warmup_runs != new.params.warmup_runs
                || base.params.runs != new.params.runs
            {
                anyhow::bail!("bench params differ; refuse to diff different scenarios");
            }
            if !base.results.ingest.ok || !base.results.verify.ok || !base.results.range_reads.ok {
                anyhow::bail!("uring bench contains failed scenario(s)");
            }
            if !new.results.ingest.ok || !new.results.verify.ok || !new.results.range_reads.ok {
                anyhow::bail!("direct-io bench contains failed scenario(s)");
            }

            let mut rows = Vec::new();
            rows.extend(bytes_rows(
                "ingest",
                base.results.ingest,
                new.results.ingest,
            ));
            rows.extend(bytes_rows(
                "verify",
                base.results.verify,
                new.results.verify,
            ));
            rows.extend(range_rows(
                "range_reads",
                base.results.range_reads,
                new.results.range_reads,
            ));

            print_table(&rows);

            if let Some(threshold) = args.threshold_percent {
                if threshold < 0.0 {
                    anyhow::bail!("threshold_percent must be >= 0");
                }

                let mut bad = Vec::new();
                for row in rows {
                    if row.is_regression(threshold) {
                        bad.push(row.key);
                    }
                }

                if !bad.is_empty() {
                    anyhow::bail!(
                        "regression over threshold ({threshold}%): {}",
                        bad.join(", ")
                    );
                }
            }

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_schema_has_stable_top_level_fields() {
        let bench = BenchJson {
            schema_version: 1,
            generated_unix_ms: 0,
            tool_version: "0.0.0".to_string(),
            git_head: None,
            spec_pin: None,
            fingerprint: None,
            params: BenchParamsJson {
                preset: "ci".to_string(),
                file_size_bytes: 1,
                part_size_bytes: 1,
                range_len_bytes: 1,
                range_ops: 1,
                seed: 1,
                http_concurrency: Some(1),
                uring_queue_depth: Some(1),
                uring_buffer_size: Some(1),
                uring_buffer_count: Some(1),
                max_inflight_reads_per_request: Some(1),
                warmup_runs: Some(0),
                runs: Some(1),
            },
            results: BenchResultsJson {
                ingest: BytesScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    parts: 0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
                verify: BytesScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    parts: 0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
                range_reads: RangeScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    ops: 0,
                    ops_per_sec: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                    latency_p50_ms: None,
                    latency_p95_ms: None,
                    latency_max_ms: None,
                },
            },
            service: ServiceBenchJson {
                disk_backend: "posix".to_string(),
                upload: BytesScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    parts: 0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
                parts_full: BytesScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    parts: 0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
                parts_range: RangeScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    ops: 0,
                    ops_per_sec: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                    latency_p50_ms: None,
                    latency_p95_ms: None,
                    latency_max_ms: None,
                },
                cat_full: BytesScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    parts: 0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
                cat_range: RangeScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    ops: 0,
                    ops_per_sec: 0.0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                    latency_p50_ms: None,
                    latency_p95_ms: None,
                    latency_max_ms: None,
                },
                mixed: MixedScenarioJson {
                    ok: true,
                    error: None,
                    wall_seconds: 0.0,
                    requests: 0,
                    bytes: 0,
                    bytes_per_sec: 0.0,
                    cpu_seconds: None,
                    cpu_percent: None,
                    peak_rss_bytes: None,
                },
            },
        };

        let v = serde_json::to_value(&bench).unwrap();
        let o = v.as_object().unwrap();
        for k in [
            "schema_version",
            "generated_unix_ms",
            "tool_version",
            "git_head",
            "spec_pin",
            "fingerprint",
            "params",
            "results",
        ] {
            assert!(o.contains_key(k), "missing key {k}");
        }
    }
}
#[derive(Clone)]
struct RunSample {
    measured: Measured,
    service: ServiceBenchJson,
    mapped: BenchResultsJson,
}

#[derive(Clone)]
struct MedianResult {
    measured: Measured,
    service: ServiceBenchJson,
    mapped: BenchResultsJson,
}

fn scenario_throughput(sample: &RunSample) -> f64 {
    let mut vals = [
        sample.service.upload.bytes_per_sec,
        sample.service.parts_full.bytes_per_sec,
        sample.service.parts_range.bytes_per_sec,
        sample.service.cat_full.bytes_per_sec,
        sample.service.cat_range.bytes_per_sec,
        sample.service.mixed.bytes_per_sec,
    ];
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    vals[vals.len() / 2]
}

fn pick_median_sample(samples: &[RunSample]) -> anyhow::Result<MedianResult> {
    if samples.is_empty() {
        anyhow::bail!("no benchmark samples collected");
    }
    let mut pairs: Vec<(usize, f64)> = samples
        .iter()
        .enumerate()
        .map(|(i, s)| (i, scenario_throughput(s)))
        .collect();
    pairs.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    let idx = pairs[pairs.len() / 2].0;
    let sample = samples[idx].clone();
    Ok(MedianResult {
        measured: sample.measured,
        service: sample.service,
        mapped: sample.mapped,
    })
}
