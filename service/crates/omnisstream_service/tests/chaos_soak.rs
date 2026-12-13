use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use tokio::net::TcpSocket;

use omnisstream_service::pb::omnisstream::v1 as pbv1;
use omnisstream_service::{
    serve_with_shutdown, DiskBackend, ReplicationPeer, RetentionMode, ServiceConfig,
};

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[derive(Debug, Serialize)]
struct ApiCreateUploadRequest {
    object_id: String,
    part_size: u64,
    object_tags: Option<std::collections::BTreeMap<String, String>>,
    expected_length: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ApiCreateUploadResponse {
    upload_id: String,
}

#[derive(Debug, Serialize)]
struct ApiCompleteUploadRequest {
    part_numbers: Vec<u32>,
    final_tags: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct ApiCompleteUploadResponse {
    object_id: String,
    object_version: String,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    error: String,
}

fn split_into_parts(bytes: &[u8], part_size: usize) -> Vec<Vec<u8>> {
    bytes.chunks(part_size).map(|c| c.to_vec()).collect()
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

fn manifest_part_digests(manifest_bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    let pb = pbv1::ObjectManifest::decode(manifest_bytes)
        .context("failed to decode manifest protobuf")?;
    let mut out = Vec::with_capacity(pb.parts.len());
    for part in pb.parts {
        let digest = part
            .hashes
            .into_iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("manifest part missing blake3 digest")?
            .digest;
        out.push(hex::encode(digest));
    }
    Ok(out)
}

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self { state: seed.max(1) }
    }

    fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn gen_range(&mut self, max_exclusive: u64) -> u64 {
        if max_exclusive == 0 {
            return 0;
        }
        self.next_u64() % max_exclusive
    }
}

fn random_bytes(rng: &mut XorShift64, len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for chunk in out.chunks_mut(8) {
        let v = rng.next_u64().to_le_bytes();
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = v[i];
        }
    }
    out
}

fn test_disk_backend() -> DiskBackend {
    let v = std::env::var("OMNISSTREAM_TEST_DISK_BACKEND").unwrap_or_else(|_| "posix".to_string());
    DiskBackend::parse(&v).expect("invalid OMNISSTREAM_TEST_DISK_BACKEND")
}

fn test_uring_queue_depth() -> u32 {
    std::env::var("OMNISSTREAM_TEST_URING_QUEUE_DEPTH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64)
}

fn test_uring_buffer_size() -> usize {
    std::env::var("OMNISSTREAM_TEST_URING_BUFFER_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64 * 1024)
}

fn test_uring_buffer_count() -> usize {
    std::env::var("OMNISSTREAM_TEST_URING_BUFFER_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16)
}

fn test_max_inflight_reads_per_request() -> usize {
    std::env::var("OMNISSTREAM_TEST_MAX_INFLIGHT_READS_PER_REQUEST")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2)
}

struct ServerStop {
    signal: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    addr: SocketAddr,
}

impl ServerStop {
    async fn stop(self) -> anyhow::Result<()> {
        let signalled = self.signal.send(()).is_ok();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .with_context(|| format!("shutdown timed out for {}", self.addr))?
            .context("server task failed")?
            .with_context(|| format!("server error at {}", self.addr))?;
        anyhow::ensure!(signalled, "server {} exited before shutdown", self.addr);
        Ok(())
    }
}

async fn start_server_with_cfg_on_port(
    cfg: ServiceConfig,
    port: u16,
) -> anyhow::Result<(SocketAddr, ServerStop)> {
    cfg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
    let listener = socket.listen(1024)?;
    let addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_with_shutdown(listener, cfg, async move {
        let _ = rx.await;
    }));
    Ok((
        addr,
        ServerStop {
            signal: tx,
            task,
            addr,
        },
    ))
}

async fn create_upload(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    object_id: &str,
    part_size: usize,
    expected_len: usize,
) -> anyhow::Result<ApiCreateUploadResponse> {
    let url = format!("{base}/v1/uploads");
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: object_id.to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(expected_len.min(u64::MAX as usize) as u64),
        })?)
        .send()
        .await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "create upload failed: {}",
        resp.status()
    );
    Ok(serde_json::from_slice(&resp.bytes().await?)?)
}

async fn put_part(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    upload_id: &str,
    part_number: u32,
    bytes: Vec<u8>,
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/uploads/{upload_id}/parts/{part_number}");
    let resp = client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(bytes)
        .send()
        .await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "put part failed: {}",
        resp.status()
    );
    Ok(())
}

async fn complete_upload(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    upload_id: &str,
    part_numbers: Vec<u32>,
) -> anyhow::Result<ApiCompleteUploadResponse> {
    let url = format!("{base}/v1/uploads/{upload_id}/complete");
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers,
            final_tags: None,
        })?)
        .send()
        .await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "complete upload failed: {}",
        resp.status()
    );
    Ok(serde_json::from_slice(&resp.bytes().await?)?)
}

async fn wait_for_cat_ok(
    base: &str,
    object_id: &str,
    version: &str,
    expected: &[u8],
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for cat OK: {url}");
        }
        let resp = reqwest::get(&url).await?;
        if resp.status() == reqwest::StatusCode::OK {
            let got = resp.bytes().await?.to_vec();
            anyhow::ensure!(got == expected, "cat bytes mismatch");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn cat_range_and_check(
    client: &reqwest::Client,
    base: &str,
    object_id: &str,
    version: &str,
    expected: &[u8],
    offset: usize,
    len: usize,
) -> anyhow::Result<()> {
    let end_inclusive = offset + len - 1;
    let url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = client
        .get(&url)
        .header(
            reqwest::header::RANGE,
            format!("bytes={offset}-{end_inclusive}"),
        )
        .send()
        .await?;
    anyhow::ensure!(
        resp.status() == reqwest::StatusCode::PARTIAL_CONTENT,
        "expected 206, got {}",
        resp.status()
    );
    let got = resp.bytes().await?.to_vec();
    anyhow::ensure!(
        got == expected[offset..offset + len],
        "range bytes mismatch"
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ApiGcStatusResponse {
    running: bool,
    last_end_unix_ms: Option<i64>,
    last_error: Option<String>,
}

async fn gc_run_and_wait(client: &reqwest::Client, base: &str, token: &str) -> anyhow::Result<()> {
    // POST starts asynchronous work. Check the outcome before a restart or the next GC.
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut req = client.post(format!("{base}/v1/admin/gc/run"));
        loop {
            let resp = req
                .header(reqwest::header::AUTHORIZATION, bearer(token))
                .send()
                .await?;
            anyhow::ensure!(
                resp.status().is_success(),
                "GC request failed: {}",
                resp.status()
            );
            let status: ApiGcStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
            if !status.running {
                if let Some(error) = status.last_error {
                    anyhow::bail!("GC failed: {error}");
                }
                anyhow::ensure!(status.last_end_unix_ms.is_some(), "GC never completed");
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            req = client.get(format!("{base}/v1/admin/gc/status"));
        }
    })
    .await
    .context("timed out waiting for GC to finish")?
}

async fn run_quota_smoke() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    let token = "quota-token";

    let cfg = ServiceConfig {
        parts_root: repo.join("parts"),
        manifests_root: repo.clone(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 64,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 128,
        max_concurrent_writes: 16,
        max_write_concurrent_per_ip: 16,
        read_auth_token: None,
        write_auth_token: Some(token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(token.to_string()),
        replication_auth_token: None,
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 1,
        replication_max_concurrent_jobs_per_peer: 1,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 1,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 1,
        replication_poll_interval_ms: 1000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: Some(1024),
        gc_delete_files_per_second: 10_000,
    };

    let (addr, shutdown) = start_server_with_cfg_on_port(cfg, 0).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let created = create_upload(&client, &base, token, "quota-obj", 512, 2048).await?;
    let url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(vec![0_u8; 2048])
        .send()
        .await?;
    anyhow::ensure!(resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // A second immediate run catches missing synchronization in the fixture.
    gc_run_and_wait(&client, &base, token).await?;
    gc_run_and_wait(&client, &base, token).await?;
    shutdown.stop().await?;
    Ok(())
}

#[tokio::test]
async fn soak_fixture_quota_and_sequential_gc() -> anyhow::Result<()> {
    run_quota_smoke().await
}

#[tokio::test]
#[ignore]
async fn chaos_soak_nightly() -> anyhow::Result<()> {
    let duration_seconds = std::env::var("OMNISSTREAM_SOAK_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(60);
    let concurrency = std::env::var("OMNISSTREAM_SOAK_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(32);
    let seed = std::env::var("OMNISSTREAM_SOAK_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0x6f6d6e6973737472_u64);

    anyhow::ensure!(duration_seconds > 0, "soak duration must be positive");
    anyhow::ensure!(concurrency > 0, "soak concurrency must be positive");
    run_quota_smoke().await?;

    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
    let admin_token = "admin-token";
    let repl_token = "repl-token";

    let cfg_b = ServiceConfig {
        parts_root: repo_b.join("parts"),
        manifests_root: repo_b.clone(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo_b.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 128,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 2048,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 1024,
        max_concurrent_writes: 64,
        max_write_concurrent_per_ip: 64,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(admin_token.to_string()),
        replication_auth_token: Some(repl_token.to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 1,
        replication_max_concurrent_jobs_per_peer: 1,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 1,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 1,
        replication_poll_interval_ms: 1000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_b, shutdown_b0) = start_server_with_cfg_on_port(cfg_b.clone(), 0).await?;
    let b_port = addr_b.port();
    let base_b = format!("http://{addr_b}");
    let mut shutdown_b = Some(shutdown_b0);

    let cfg_a = ServiceConfig {
        parts_root: repo_a.join("parts"),
        manifests_root: repo_a.clone(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo_a.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 128,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 2048,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 1024,
        max_concurrent_writes: 64,
        max_write_concurrent_per_ip: 64,
        read_auth_token: None,
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(admin_token.to_string()),
        replication_auth_token: None,
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: vec![ReplicationPeer {
            peer_id: "b".to_string(),
            base_url: base_b.clone(),
            auth_token: repl_token.to_string(),
            set_latest: true,
            server_cert_sha256_hex: Vec::new(),
            server_spki_sha256_hex: Vec::new(),
        }],
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 50,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 10,
        replication_poll_interval_ms: 50,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_a, shutdown_a0) = start_server_with_cfg_on_port(cfg_a.clone(), 0).await?;
    let a_port = addr_a.port();
    let base_a = format!("http://{addr_a}");
    let mut shutdown_a = Some(shutdown_a0);

    let mut client = reqwest::Client::new();
    let mut rng = XorShift64::new(seed);

    struct Obj {
        object_id: String,
        version: String,
        bytes: Vec<u8>,
    }
    let mut objects: Vec<Obj> = Vec::new();

    let deadline = Instant::now() + Duration::from_secs(duration_seconds);
    let mut b_up = true;
    let mut iterations = 0_u64;
    let mut action_counts = [0_u64; 6];
    let mut generation = 0_u64;
    eprintln!(
        "backend={:?} seed={seed} concurrency={concurrency} duration={duration_seconds}s",
        cfg_a.disk_backend
    );

    while Instant::now() < deadline {
        iterations += 1;
        let action = rng.gen_range(6);

        match action {
            // Create an object (new version).
            0 => {
                let obj_slot = rng.gen_range(8);
                let object_id = format!("soak-obj-{obj_slot}");
                let len = 512 + rng.gen_range(16 * 1024) as usize;
                let part_size = 128 + rng.gen_range(2048) as usize;
                let bytes = random_bytes(&mut rng, len);

                let created = create_upload(
                    &client,
                    &base_a,
                    write_token,
                    &object_id,
                    part_size,
                    bytes.len(),
                )
                .await?;
                let parts = split_into_parts(&bytes, part_size);

                // Out-of-order puts.
                for idx in (0..parts.len()).rev() {
                    let part_number = (idx + 1) as u32;
                    put_part(
                        &client,
                        &base_a,
                        write_token,
                        &created.upload_id,
                        part_number,
                        parts[idx].clone(),
                    )
                    .await?;
                }

                let completed = complete_upload(
                    &client,
                    &base_a,
                    write_token,
                    &created.upload_id,
                    (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
                )
                .await?;

                wait_for_cat_ok(
                    &base_a,
                    &completed.object_id,
                    &completed.object_version,
                    &bytes,
                )
                .await?;
                if b_up {
                    wait_for_cat_ok(
                        &base_b,
                        &completed.object_id,
                        &completed.object_version,
                        &bytes,
                    )
                    .await?;
                }

                objects.push(Obj {
                    object_id: completed.object_id,
                    version: completed.object_version,
                    bytes,
                });
            }

            // Kill mid-upload and resume.
            1 => {
                let object_id = format!("soak-resume-{}", rng.gen_range(8));
                let len = 1024 + rng.gen_range(8 * 1024) as usize;
                let part_size = 256 + rng.gen_range(1024) as usize;
                let bytes = random_bytes(&mut rng, len);

                let created = create_upload(
                    &client,
                    &base_a,
                    write_token,
                    &object_id,
                    part_size,
                    bytes.len(),
                )
                .await?;
                let parts = split_into_parts(&bytes, part_size);
                let half = parts.len().max(1) / 2;

                for (idx, data) in parts.iter().take(half).enumerate() {
                    put_part(
                        &client,
                        &base_a,
                        write_token,
                        &created.upload_id,
                        (idx + 1) as u32,
                        data.clone(),
                    )
                    .await?;
                }

                if let Some(shutdown) = shutdown_a.take() {
                    shutdown.stop().await?;
                }
                let (addr_a2, shutdown_a2) =
                    start_server_with_cfg_on_port(cfg_a.clone(), a_port).await?;
                anyhow::ensure!(addr_a2.port() == a_port);
                shutdown_a = Some(shutdown_a2);
                generation += 1;
                // Reconnect after intentionally replacing the listener. A pooled
                // socket can still be connected to the previous server.
                client = reqwest::Client::new();

                for (idx, data) in parts.iter().skip(half).enumerate() {
                    let part_number = (half + idx + 1) as u32;
                    put_part(
                        &client,
                        &base_a,
                        write_token,
                        &created.upload_id,
                        part_number,
                        data.clone(),
                    )
                    .await.with_context(||format!("resume failed at iteration {iterations}, listener generation {generation}, part {part_number}"))?;
                }

                let completed = complete_upload(
                    &client,
                    &base_a,
                    write_token,
                    &created.upload_id,
                    (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
                )
                .await?;

                wait_for_cat_ok(
                    &base_a,
                    &completed.object_id,
                    &completed.object_version,
                    &bytes,
                )
                .await?;
                if b_up {
                    wait_for_cat_ok(
                        &base_b,
                        &completed.object_id,
                        &completed.object_version,
                        &bytes,
                    )
                    .await?;
                }
            }

            // Peer flap: bring B down, write on A, bring B back, ensure replication catches up.
            2 => {
                if b_up {
                    if let Some(shutdown) = shutdown_b.take() {
                        shutdown.stop().await?;
                    }
                    b_up = false;
                }

                let object_id = format!("soak-flap-{}", rng.gen_range(8));
                let len = 1024 + rng.gen_range(8 * 1024) as usize;
                let part_size = 256 + rng.gen_range(1024) as usize;
                let bytes = random_bytes(&mut rng, len);

                let created = create_upload(
                    &client,
                    &base_a,
                    write_token,
                    &object_id,
                    part_size,
                    bytes.len(),
                )
                .await?;
                let parts = split_into_parts(&bytes, part_size);
                for (idx, data) in parts.iter().enumerate() {
                    put_part(
                        &client,
                        &base_a,
                        write_token,
                        &created.upload_id,
                        (idx + 1) as u32,
                        data.clone(),
                    )
                    .await?;
                }
                let completed = complete_upload(
                    &client,
                    &base_a,
                    write_token,
                    &created.upload_id,
                    (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
                )
                .await?;
                wait_for_cat_ok(
                    &base_a,
                    &completed.object_id,
                    &completed.object_version,
                    &bytes,
                )
                .await?;

                if !b_up {
                    let (_addr_b2, shutdown_b2) =
                        start_server_with_cfg_on_port(cfg_b.clone(), b_port).await?;
                    shutdown_b = Some(shutdown_b2);
                    client = reqwest::Client::new();
                    b_up = true;
                }

                wait_for_cat_ok(
                    &base_b,
                    &completed.object_id,
                    &completed.object_version,
                    &bytes,
                )
                .await?;
            }

            // Corrupt a part on B; ensure import fails; repair by re-pushing digest and re-importing manifest.
            3 => {
                let Some(obj) = objects.get(rng.gen_range(objects.len() as u64) as usize) else {
                    continue;
                };
                if !b_up {
                    continue;
                }

                // Ensure replicated.
                wait_for_cat_ok(&base_b, &obj.object_id, &obj.version, &obj.bytes).await?;

                let manifest_url = format!(
                    "{base_a}/v1/objects/{}/versions/{}/manifest",
                    obj.object_id, obj.version
                );
                let manifest_bytes = reqwest::get(&manifest_url).await?.bytes().await?.to_vec();
                let digests = manifest_part_digests(&manifest_bytes)?;
                let digest = digests.first().context("manifest missing digests")?.clone();

                // Corrupt on disk.
                let p = part_path(&repo_b.join("parts"), &digest);
                let mut bytes = std::fs::read(&p)?;
                bytes[0] ^= 0xFF;
                std::fs::write(&p, &bytes)?;

                // Verify cat now fails (and should not stream bytes).
                let cat_url = format!(
                    "{base_b}/v1/objects/{}/versions/{}/cat",
                    obj.object_id, obj.version
                );
                let resp = reqwest::get(&cat_url).await?;
                anyhow::ensure!(
                    !resp.status().is_success(),
                    "expected cat to fail after corruption"
                );

                // Manifest import should fail because part exists but is corrupt.
                let put_manifest_url = format!(
                    "{base_b}/v1/replication/objects/{}/versions/{}/manifest",
                    obj.object_id, obj.version
                );
                let resp = client
                    .put(&put_manifest_url)
                    .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(manifest_bytes.clone())
                    .send()
                    .await?;
                anyhow::ensure!(
                    resp.status() == reqwest::StatusCode::CONFLICT,
                    "expected 409 on corrupt manifest import, got {}",
                    resp.status()
                );
                let err: ApiErrorBody = serde_json::from_slice(&resp.bytes().await?)?;
                anyhow::ensure!(
                    err.error == "CorruptData",
                    "expected CorruptData, got {:?}",
                    err
                );

                // Force re-push digest and retry import.
                let part_url = format!("{base_a}/v1/parts/{digest}");
                let part_bytes = reqwest::get(&part_url).await?.bytes().await?.to_vec();
                let put_part_url = format!("{base_b}/v1/replication/parts/{digest}");
                let resp = client
                    .put(&put_part_url)
                    .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
                    .body(part_bytes)
                    .send()
                    .await?;
                anyhow::ensure!(resp.status().is_success(), "replication put part failed");

                let resp = client
                    .put(&put_manifest_url)
                    .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(manifest_bytes)
                    .send()
                    .await?;
                anyhow::ensure!(
                    resp.status().is_success(),
                    "replication put manifest failed"
                );

                wait_for_cat_ok(&base_b, &obj.object_id, &obj.version, &obj.bytes).await?;
            }

            // Concurrency storm: many range reads for cat, validate slices.
            4 => {
                let Some(obj) = objects.get(rng.gen_range(objects.len() as u64) as usize) else {
                    continue;
                };
                let base = if b_up && rng.gen_range(2) == 0 {
                    &base_b
                } else {
                    &base_a
                };

                let mut set = tokio::task::JoinSet::new();
                for _ in 0..concurrency {
                    let client = client.clone();
                    let base = base.to_string();
                    let object_id = obj.object_id.clone();
                    let version = obj.version.clone();
                    let expected = obj.bytes.clone();
                    let offset = (rng.gen_range(expected.len().saturating_sub(1) as u64) as usize)
                        .min(expected.len().saturating_sub(1));
                    let max_len = expected.len() - offset;
                    let len = (1 + rng.gen_range(max_len.min(4096) as u64) as usize).min(max_len);
                    set.spawn(async move {
                        cat_range_and_check(
                            &client, &base, &object_id, &version, &expected, offset, len,
                        )
                        .await
                    });
                }
                while let Some(res) = set.join_next().await {
                    res??;
                }
            }

            // GC run on A and B (idempotence / safety).
            _ => {
                for base in [&base_a, &base_b] {
                    if base == &base_b && !b_up {
                        continue;
                    }
                    gc_run_and_wait(&client, base, admin_token).await?;
                }
            }
        }
        action_counts[action as usize] += 1;
        if iterations.is_multiple_of(500) {
            eprintln!("iteration={iterations} generation={generation} actions={action_counts:?}");
        }
    }

    eprintln!("soak iterations: {iterations}");
    eprintln!(
        "completed actions [create, resume, peer flap, repair, range batch, GC]: {action_counts:?}"
    );
    eprintln!("checked ranges: {}", action_counts[4] * concurrency as u64);

    if let Some(shutdown) = shutdown_a.take() {
        shutdown.stop().await?;
    }
    if b_up {
        if let Some(shutdown) = shutdown_b.take() {
            shutdown.stop().await?;
        }
    }
    Ok(())
}
