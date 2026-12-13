use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bytes::Bytes;
use prost::Message as _;
use rcgen::{CertificateParams, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tempfile::TempDir;
use tokio::net::TcpListener;

use omnisstream_service::pb::omnisstream::v1 as pbv1;
use omnisstream_service::{
    serve_with_shutdown, serve_with_shutdown_tls, DiskBackend, ReplicationPeer, RetentionMode,
    ServiceConfig, TlsConfig,
};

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
        .unwrap_or(1)
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

async fn start_server(
    repo_root: &Path,
    write_auth_token: Option<String>,
    allow_unauthenticated_writes: bool,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let admin_auth_token = write_auth_token.clone();
    let cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.to_path_buf(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 32,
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
        write_auth_token,
        allow_unauthenticated_writes,
        admin_auth_token,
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

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    Ok((addr, tx))
}

async fn start_server_with_cfg(
    cfg: ServiceConfig,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_shutdown(listener, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    Ok((addr, tx))
}

fn write_self_signed_tls_files(dir: &Path) -> anyhow::Result<(Vec<u8>, PathBuf, PathBuf)> {
    let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;

    let cert_der = cert.der().to_vec();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    let cert_path = dir.join("tls.crt");
    let key_path = dir.join("tls.key");
    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;

    Ok((cert_der, cert_path, key_path))
}

async fn start_tls_server_with_cfg(
    cfg: ServiceConfig,
    cert_path: PathBuf,
    key_path: PathBuf,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_shutdown_tls(
            listener,
            cfg,
            TlsConfig {
                cert_path,
                key_path,
                request_client_cert: false,
            },
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });

    Ok((addr, tx))
}

async fn start_readonly_tls_server(
    repo_root: &Path,
) -> anyhow::Result<(SocketAddr, Vec<u8>, tokio::sync::oneshot::Sender<()>)> {
    let (cert_der, cert_path, key_path) = write_self_signed_tls_files(repo_root)?;
    let (addr, shutdown) = start_tls_server_with_cfg(
        ServiceConfig {
            parts_root: repo_root.join("parts"),
            manifests_root: repo_root.to_path_buf(),
            sysfs_root: PathBuf::from("/sys"),
            mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
            align_io: false,
            direct_io: false,
            direct_io_range_compat: false,
            catalog_enabled: true,
            catalog_db_path: repo_root.join("catalog.sqlite"),
            scrub_enabled: false,
            scrub_interval_seconds: 0,
            scrub_bytes_per_second: 10 * 1024 * 1024,
            scrub_max_bytes_per_run: 0,
            scrub_verify_ttl_seconds: 60,
            max_concurrent_requests: 32,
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
            write_auth_token: None,
            allow_unauthenticated_writes: false,
            admin_auth_token: None,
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
        },
        cert_path,
        key_path,
    )
    .await?;

    Ok((addr, cert_der, shutdown))
}

async fn start_static_parts_tls_server(
    part_bytes: Vec<u8>,
) -> anyhow::Result<(SocketAddr, Vec<u8>, tokio::sync::oneshot::Sender<()>)> {
    use std::sync::Arc;

    use futures_util::future::poll_fn;
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::task::JoinSet;
    use tokio_rustls::TlsAcceptor;
    use tower::ServiceExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let cert_der = cert.der().to_vec();
    let key_der = key.serialize_der();

    let cert_chain = vec![CertificateDer::from(cert_der.clone())];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der));

    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| anyhow::anyhow!("failed to configure tls cert/key: {e}"))?;
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let payload = Bytes::from(part_bytes);
    let app = axum::Router::new().route(
        "/v1/parts/:digest_hex",
        axum::routing::get(
            move |axum::extract::Path(_digest_hex): axum::extract::Path<String>| {
                let payload = payload.clone();
                async move {
                    (
                        axum::http::StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                        payload,
                    )
                }
            },
        ),
    );

    let (tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut join_set = JoinSet::<()>::new();

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                Some(_res) = join_set.join_next() => {},
                accept = listener.accept() => {
                    let (tcp_stream, _remote_addr) = match accept {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let acceptor = acceptor.clone();
                    let app = app.clone();

                    join_set.spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                            return;
                        };

                        let mut tower_service = app
                            .map_request(|req: hyper::Request<Incoming>| req.map(axum::body::Body::new));
                        poll_fn(|cx| {
                            <_ as tower::Service<hyper::Request<Incoming>>>::poll_ready(&mut tower_service, cx)
                        })
                        .await
                        .ok();

                        let hyper_service = TowerToHyperService::new(tower_service);
                        let io = TokioIo::new(tls_stream);
                        let _ = Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, hyper_service)
                            .await;
                    });
                }
            }
        }

        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
    });

    Ok((addr, cert_der, tx))
}

async fn start_readonly_server(
    repo_root: &Path,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    start_server(repo_root, None, false).await
}

async fn start_upload_server(
    repo_root: &Path,
    token: &str,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    start_server(repo_root, Some(token.to_string()), false).await
}

fn setup_repo_with_object(dir: &TempDir) -> anyhow::Result<(PathBuf, PathBuf, String, String)> {
    let repo_root = dir.path().join("repo");
    let input_path = dir.path().join("input.bin");

    let input_bytes: Vec<u8> = (0_u8..=255).cycle().take(10_000).collect();
    std::fs::write(&input_path, &input_bytes)?;

    let res = omnisstream::ingest_file(&repo_root, &input_path, 1024)?;
    let object_id = res.object_id;
    let version = res.object_version;
    let manifest_path = res.manifest_path;

    Ok((repo_root, manifest_path, object_id, version))
}

const VECTOR_MINIMAL_VERSION: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const VECTOR_MINIMAL_MANIFEST_PB_HEX: &str = concat!(
    "0a05302e312e30120e766563746f722d6d696e696d616c180d224d080118052005",
    "2801322408021220fbc2b0516ee8744d293b980779178a3508850fdcfe96598578",
    "2c39601b65794f32080801120481d90e1b3a1370617274732f706172742d303030",
    "312e62696e224f08021005180120012801322408021220295192ea1ec8566d563b",
    "1a7587e5f0198580cdbd043842f5090a4c197c20c67a320808011204399f7b693a",
    "1370617274732f706172742d303030322e62696e224f0803100618072007280132",
    "2408021220699488aae7aa922fe15d425e03fb9393d9c03a3ea039dfe79ac1d2e5",
    "81a5d36232080801120409945f983a1370617274732f706172742d303030332e62",
    "696e"
);

fn setup_repo_vector_minimal(
    dir: &TempDir,
) -> anyhow::Result<(PathBuf, PathBuf, String, String, Vec<u8>)> {
    let repo_root = dir.path().join("repo");
    let object_id = "vector-minimal".to_string();
    let version = VECTOR_MINIMAL_VERSION.to_string();

    let version_dir = repo_root
        .join("objects")
        .join(&object_id)
        .join("versions")
        .join(&version);
    let parts_dir = version_dir.join("parts");
    std::fs::create_dir_all(&parts_dir)?;

    let manifest_bytes = hex::decode(VECTOR_MINIMAL_MANIFEST_PB_HEX)?;
    let manifest_path = version_dir.join("manifest.pb");
    std::fs::write(&manifest_path, &manifest_bytes)?;

    std::fs::write(parts_dir.join("part-0001.bin"), b"Hello")?;
    std::fs::write(parts_dir.join("part-0002.bin"), b"\n")?;
    std::fs::write(parts_dir.join("part-0003.bin"), b"World!!")?;

    let expected = b"Hello\nWorld!!".to_vec();
    Ok((repo_root, manifest_path, object_id, version, expected))
}

#[tokio::test]
async fn manifest_and_parts_roundtrip_equals_core_cat() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, manifest_path, object_id, version) = setup_repo_with_object(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let manifest_url = format!("{base}/v1/objects/{object_id}/versions/{version}/manifest");
    let resp = reqwest::get(&manifest_url).await?;
    assert!(resp.status().is_success());
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "application/octet-stream"
    );
    let manifest_bytes = resp.bytes().await?.to_vec();

    let disk_manifest_bytes = std::fs::read(&manifest_path)?;
    assert_eq!(manifest_bytes, disk_manifest_bytes);

    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())?;
    let parts_root = repo_root.join("parts");

    let mut fetched = Vec::new();
    for part in pb.parts {
        let digest = part
            .hashes
            .iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("missing blake3 hash")?
            .digest
            .clone();
        let digest_hex = hex::encode(digest);

        let url = format!("{base}/v1/parts/{digest_hex}");
        let resp = reqwest::get(&url).await?;
        assert!(resp.status().is_success());
        assert_eq!(
            resp.headers()
                .get(reqwest::header::ACCEPT_RANGES)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "bytes"
        );
        assert!(
            resp.headers().get(reqwest::header::ETAG).is_some(),
            "expected ETag header"
        );
        let bytes = resp.bytes().await?.to_vec();

        let expected_part_bytes = std::fs::read(part_path(&parts_root, &digest_hex))?;
        assert_eq!(bytes, expected_part_bytes);
        fetched.extend_from_slice(&bytes);
    }

    let m = omnisstream::Manifest::from_pb_bytes(&disk_manifest_bytes)?;
    let reader = omnisstream::Reader::new(
        m,
        manifest_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(".")),
    )
    .with_part_store(omnisstream::PartStore::new(parts_root)?);
    let mut cat = Vec::new();
    reader.cat(&mut cat)?;

    assert_eq!(fetched, cat);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn cat_full_equals_core_cat_bytes_for_minimal_vector() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, manifest_path, object_id, version, expected_bytes) =
        setup_repo_vector_minimal(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "bytes"
    );
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        expected_bytes.len().to_string()
    );
    let bytes = resp.bytes().await?.to_vec();
    assert_eq!(bytes, expected_bytes);

    let disk_manifest_bytes = std::fs::read(&manifest_path)?;
    let m = omnisstream::Manifest::from_pb_bytes(&disk_manifest_bytes)?;
    let reader = omnisstream::Reader::new(
        m,
        manifest_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(".")),
    );
    let mut cat = Vec::new();
    reader.cat(&mut cat)?;
    assert_eq!(bytes, cat);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn cat_range_spanning_three_parts_returns_correct_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, _manifest_path, object_id, version, expected_bytes) =
        setup_repo_vector_minimal(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let offset = 4_u64;
    let len = 5_u64;
    let end_inclusive = offset + len - 1;

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let client = reqwest::Client::new();
    let resp = client
        .get(&cat_url)
        .header(
            reqwest::header::RANGE,
            format!("bytes={offset}-{end_inclusive}"),
        )
        .send()
        .await?;

    assert_eq!(resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        format!("bytes {offset}-{end_inclusive}/{}", expected_bytes.len())
    );
    let bytes = resp.bytes().await?.to_vec();
    assert_eq!(
        bytes,
        expected_bytes[offset as usize..(offset + len) as usize]
    );

    shutdown.send(()).ok();
    Ok(())
}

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
    part_size: u64,
}

#[derive(Debug, Deserialize)]
struct ApiPutPartResponse {
    idempotent: bool,
    blake3_256_hex: String,
}

#[derive(Debug, Serialize)]
struct ApiCompleteUploadRequest {
    part_numbers: Vec<u32>,
    final_tags: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Serialize)]
struct ApiCompleteUploadRequestWithDurability {
    part_numbers: Vec<u32>,
    final_tags: Option<std::collections::BTreeMap<String, String>>,
    durability: Option<String>,
    timeout_seconds: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ApiCompleteUploadResponse {
    object_id: String,
    object_version: String,
    manifest_url: String,
}

#[derive(Debug, Deserialize)]
struct ApiUploadStatusResponse {
    state: String,
    part_size: u64,
    parts: std::collections::BTreeMap<u32, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    error: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ApiGcStatusResponse {
    running: bool,
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiCatalogStatusResponse {
    running: bool,
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiScrubStatusResponse {
    running: bool,
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiReplicationVersionStatusResponse {
    fully_acked: bool,
}

#[derive(Debug, Deserialize)]
struct ApiPartHealthResponse {
    digest: String,
    last_result: Option<String>,
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiExpireUploadsResponse {
    expired_uploads: u64,
    cleaned_aborted_uploads: u64,
    cleaned_tmp_files: u64,
}

#[derive(Debug, Deserialize)]
struct ApiListObjectsResponse {
    items: Vec<ApiObjectItem>,
}

#[derive(Debug, Deserialize)]
struct ApiObjectItem {
    object_id: String,
    latest_version: String,
}

#[derive(Debug, Deserialize)]
struct ApiLatestResponse {
    latest_version: String,
}

#[derive(Debug, Deserialize)]
struct ApiListVersionsResponse {
    items: Vec<ApiVersionItem>,
}

#[derive(Debug, Deserialize)]
struct ApiVersionItem {
    version: String,
}

#[derive(Debug, Deserialize)]
struct ApiTagQueryResponse {
    items: Vec<ApiTagHit>,
}

#[derive(Debug, Deserialize)]
struct ApiTagHit {
    object_id: String,
    version: String,
}

fn split_into_parts(bytes: &[u8], part_size: usize) -> Vec<Vec<u8>> {
    bytes
        .chunks(part_size)
        .map(|chunk| chunk.to_vec())
        .collect()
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

fn metric_value(text: &str, metric_prefix: &str) -> Option<u64> {
    text.lines()
        .find(|line| line.starts_with(metric_prefix))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
}

async fn gc_run_and_wait(client: &reqwest::Client, base: &str, token: &str) -> anyhow::Result<()> {
    let url = format!("{base}/v1/admin/gc/run");
    let resp = client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());

    gc_wait_idle(client, base, token).await
}

async fn gc_wait_idle(client: &reqwest::Client, base: &str, token: &str) -> anyhow::Result<()> {
    let status_url = format!("{base}/v1/admin/gc/status");
    for _ in 0..200 {
        let resp = client
            .get(&status_url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .send()
            .await?;
        assert!(resp.status().is_success());
        let status: ApiGcStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
        if !status.running {
            if let Some(e) = status.last_error {
                anyhow::bail!("gc failed: {e}");
            }
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    anyhow::bail!("timed out waiting for gc to finish")
}

async fn catalog_rebuild_run_and_wait(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/admin/catalog/rebuild");
    let resp = client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());

    catalog_wait_idle(client, base, token).await
}

async fn catalog_wait_idle(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> anyhow::Result<()> {
    let status_url = format!("{base}/v1/admin/catalog/status");
    for _ in 0..200 {
        let resp = client
            .get(&status_url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .send()
            .await?;
        assert!(resp.status().is_success());
        let status: ApiCatalogStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
        if !status.running {
            if let Some(e) = status.last_error {
                anyhow::bail!("catalog rebuild failed: {e}");
            }
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    anyhow::bail!("timed out waiting for catalog rebuild to finish")
}

async fn scrub_run_and_wait(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/admin/scrub/run");
    let resp = client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());

    scrub_wait_idle(client, base, token).await
}

async fn scrub_wait_idle(client: &reqwest::Client, base: &str, token: &str) -> anyhow::Result<()> {
    let status_url = format!("{base}/v1/admin/scrub/status");
    for _ in 0..200 {
        let resp = client
            .get(&status_url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .send()
            .await?;
        assert!(resp.status().is_success());
        let status: ApiScrubStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
        if !status.running {
            if let Some(e) = status.last_error {
                anyhow::bail!("scrub failed: {e}");
            }
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    anyhow::bail!("timed out waiting for scrub to finish")
}

async fn part_health_get(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    digest_hex: &str,
) -> anyhow::Result<ApiPartHealthResponse> {
    let url = format!("{base}/v1/admin/parts/{digest_hex}/health");
    let resp = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());
    Ok(serde_json::from_slice(&resp.bytes().await?)?)
}

#[tokio::test]
async fn upload_requires_bearer_token() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");

    let client = reqwest::Client::new();
    let url = format!("{base}/v1/uploads");
    let body = serde_json::to_vec(&ApiCreateUploadRequest {
        object_id: "obj".to_string(),
        part_size: 5,
        object_tags: None,
        expected_length: None,
    })?;

    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "Bearer"
    );

    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(body)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn upload_out_of_order_then_complete_then_cat_equals_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let object_id = "upload-vector";
    let expected = b"Hello\nWorld!!".to_vec();
    let part_size = 5_usize;
    let parts = split_into_parts(&expected, part_size);
    assert_eq!(parts.len(), 3);

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: object_id.to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(expected.len() as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    // Put parts out of order: 2, 1, 3.
    for (part_number, data) in [(2_u32, &parts[1]), (1_u32, &parts[0]), (3_u32, &parts[2])] {
        let url = format!(
            "{base}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: vec![1, 2, 3],
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(completed.object_id, object_id);

    let cat_url = format!(
        "{base}/v1/objects/{}/versions/{}/cat",
        completed.object_id, completed.object_version
    );
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let bytes = resp.bytes().await?.to_vec();
    assert_eq!(bytes, expected);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn put_part_idempotent_and_conflict_behave_deterministically() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "obj".to_string(),
            part_size: 8,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);

    let resp = client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let r: ApiPutPartResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(!r.idempotent);

    let resp = client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let r: ApiPutPartResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(r.idempotent);

    let resp = client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"HELLO".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let err: ApiErrorBody = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(err.error, "Conflict");
    assert!(!err.message.is_empty());

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn upload_resume_after_restart_completes_successfully() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let expected = b"The quick brown fox jumps over the lazy dog.\n".to_vec();
    let parts = split_into_parts(&expected, 10);

    let (addr1, shutdown1) = start_upload_server(&repo_root, token).await?;
    let base1 = format!("http://{addr1}");
    let client = reqwest::Client::new();

    let create_url = format!("{base1}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "resume-obj".to_string(),
            part_size: 10,
            object_tags: None,
            expected_length: Some(expected.len() as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let part1_url = format!("{base1}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&part1_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(parts[0].clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    shutdown1.send(()).ok();

    let (addr2, shutdown2) = start_upload_server(&repo_root, token).await?;
    let base2 = format!("http://{addr2}");

    let status_url = format!("{base2}/v1/uploads/{}", created.upload_id);
    let resp = client
        .get(&status_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let status: ApiUploadStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(status.state, "pending");
    assert!(status.parts.contains_key(&1));

    for (idx, data) in parts.iter().enumerate().skip(1) {
        let part_number = (idx + 1) as u32;
        let url = format!(
            "{base2}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base2}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: (1..=parts.len() as u32).collect(),
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let cat_url = format!(
        "{base2}/v1/objects/{}/versions/{}/cat",
        completed.object_id, completed.object_version
    );
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let bytes = resp.bytes().await?.to_vec();
    assert_eq!(bytes, expected);

    shutdown2.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn corrupt_part_makes_cat_return_conflict_and_no_object_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let expected = b"Hello\nWorld!!".to_vec();
    let part_size = 5_usize;
    let parts = split_into_parts(&expected, part_size);

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "corrupt-obj".to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(expected.len() as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    for (idx, data) in parts.iter().enumerate() {
        let part_number = (idx + 1) as u32;
        let url = format!(
            "{base}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: vec![1, 2, 3],
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    // Fetch manifest to locate one of the part digests on disk.
    let manifest_url = format!("{base}{}", completed.manifest_url);
    let manifest_bytes = reqwest::get(&manifest_url).await?.bytes().await?.to_vec();
    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())?;
    let first = pb.parts.first().context("expected at least one part")?;
    let digest = first
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .context("missing blake3 hash")?
        .digest
        .clone();
    let digest_hex = hex::encode(digest);

    let path = part_path(&repo_root.join("parts"), &digest_hex);
    let mut bytes = std::fs::read(&path)?;
    bytes[0] ^= 0xff;
    std::fs::write(&path, &bytes)?;

    let cat_url = format!(
        "{base}/v1/objects/{}/versions/{}/cat",
        completed.object_id, completed.object_version
    );
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "application/json"
    );
    let err: ApiErrorBody = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(err.error, "CorruptData");
    assert!(!err.message.is_empty());

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn cat_invalid_range_returns_416() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, _manifest_path, object_id, version, _expected_bytes) =
        setup_repo_vector_minimal(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let client = reqwest::Client::new();
    let resp = client
        .get(&cat_url)
        .header(reqwest::header::RANGE, "bytes=999-1000")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::RANGE_NOT_SATISFIABLE);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn corrupt_part_makes_cat_fail_and_never_stream_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, manifest_path, object_id, version, expected_bytes) =
        setup_repo_vector_minimal(&dir)?;

    let version_dir = manifest_path.parent().context("manifest has parent")?;
    let part_path = version_dir.join("parts").join("part-0002.bin");
    let mut b = std::fs::read(&part_path)?;
    b[0] ^= 0x01;
    std::fs::write(&part_path, &b)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let text = resp.text().await?;
    assert!(
        text.contains("CorruptData") || text.contains("corrupt"),
        "expected corruption error, got: {text}"
    );
    assert!(!text.contains("Hello"), "should not stream object bytes");
    assert!(expected_bytes.starts_with(b"Hello"));

    shutdown.send(()).ok();
    Ok(())
}

async fn part_verify_count(base: &str) -> anyhow::Result<u64> {
    let url = format!("{base}/metrics");
    let text = reqwest::get(&url).await?.text().await?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("omnisstream_part_verify_seconds_count ") {
            return Ok(v.trim().parse::<u64>()?);
        }
    }
    anyhow::bail!("missing omnisstream_part_verify_seconds_count in /metrics")
}

#[tokio::test]
async fn repeated_cat_range_requests_do_not_reverify_parts_when_cached() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, _manifest_path, object_id, version, expected_bytes) =
        setup_repo_vector_minimal(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let offset = 4_u64;
    let len = 5_u64;
    let end_inclusive = offset + len - 1;
    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");

    let before = part_verify_count(&base).await?;

    let client = reqwest::Client::new();
    let resp1 = client
        .get(&cat_url)
        .header(
            reqwest::header::RANGE,
            format!("bytes={offset}-{end_inclusive}"),
        )
        .send()
        .await?;
    assert_eq!(resp1.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    let bytes1 = resp1.bytes().await?.to_vec();
    assert_eq!(
        bytes1,
        expected_bytes[offset as usize..(offset + len) as usize]
    );

    let after1 = part_verify_count(&base).await?;
    assert_eq!(after1, before + 3, "expected one verify per part");

    let resp2 = client
        .get(&cat_url)
        .header(
            reqwest::header::RANGE,
            format!("bytes={offset}-{end_inclusive}"),
        )
        .send()
        .await?;
    assert_eq!(resp2.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    let bytes2 = resp2.bytes().await?.to_vec();
    assert_eq!(bytes2, bytes1);

    let after2 = part_verify_count(&base).await?;
    assert_eq!(after2, after1, "expected verify cache to hit");

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn head_endpoints_return_metadata_without_body() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, manifest_path, object_id, version) = setup_repo_with_object(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let manifest_url = format!("{base}/v1/objects/{object_id}/versions/{version}/manifest");
    let client = reqwest::Client::new();
    let resp = client.head(&manifest_url).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "bytes"
    );
    let manifest_len = std::fs::metadata(&manifest_path)?.len();
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        manifest_len.to_string()
    );
    let body = resp.bytes().await?.to_vec();
    assert!(body.is_empty());

    let disk_manifest_bytes = std::fs::read(&manifest_path)?;
    let pb = pbv1::ObjectManifest::decode(disk_manifest_bytes.as_slice())?;
    let first = pb.parts.first().context("expected at least one part")?;
    let digest = first
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .context("missing blake3 hash")?
        .digest
        .clone();
    let digest_hex = hex::encode(digest);

    let part_url = format!("{base}/v1/parts/{digest_hex}");
    let resp = client.head(&part_url).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "bytes"
    );
    assert!(
        resp.headers().get(reqwest::header::ETAG).is_some(),
        "expected ETag"
    );
    let part_len = std::fs::metadata(part_path(&repo_root.join("parts"), &digest_hex))?.len();
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        part_len.to_string()
    );
    let body = resp.bytes().await?.to_vec();
    assert!(body.is_empty());

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = client.head(&cat_url).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "bytes"
    );
    let full = std::fs::read(dir.path().join("input.bin"))?;
    assert_eq!(full.len(), 10_000);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        full.len().to_string()
    );
    let body = resp.bytes().await?.to_vec();
    assert!(body.is_empty());

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn part_range_requests_work_across_part_boundaries() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, manifest_path, object_id, version) = setup_repo_with_object(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let manifest_url = format!("{base}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = reqwest::get(&manifest_url).await?.bytes().await?.to_vec();
    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())?;

    let object_offset = 900_u64;
    let object_len = 800_u64;

    let parts = pb.parts;
    let mut got = Vec::new();

    for part in parts {
        let part_start = part.offset;
        let part_end = part.offset + part.length;

        let want_start = object_offset.max(part_start);
        let want_end = (object_offset + object_len).min(part_end);
        if want_start >= want_end {
            continue;
        }

        let rel_start = want_start - part_start;
        let rel_end_inclusive = (want_end - part_start) - 1;

        let digest = part
            .hashes
            .iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("missing blake3 hash")?
            .digest
            .clone();
        let digest_hex = hex::encode(digest);

        let url = format!("{base}/v1/parts/{digest_hex}");
        let client = reqwest::Client::new();
        let resp = client
            .get(&url)
            .header(
                reqwest::header::RANGE,
                format!("bytes={rel_start}-{rel_end_inclusive}"),
            )
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
        let bytes = resp.bytes().await?.to_vec();
        got.extend_from_slice(&bytes);
    }

    let reader_manifest = omnisstream::Manifest::from_pb_bytes(&manifest_bytes)?;
    let reader = omnisstream::Reader::new(
        reader_manifest,
        manifest_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(".")),
    )
    .with_part_store(omnisstream::PartStore::new(repo_root.join("parts"))?);
    let mut full = Vec::new();
    reader.cat(&mut full)?;

    let expected = &full[object_offset as usize..(object_offset + object_len) as usize];
    assert_eq!(got, expected);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn corrupt_part_returns_non_success_with_message() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, _manifest_path, object_id, version) = setup_repo_with_object(&dir)?;

    let (addr, shutdown) = start_readonly_server(&repo_root).await?;
    let base = format!("http://{addr}");

    let manifest_url = format!("{base}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = reqwest::get(&manifest_url).await?.bytes().await?.to_vec();
    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())?;

    let first = pb.parts.first().context("expected at least one part")?;
    let digest = first
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .context("missing blake3 hash")?
        .digest
        .clone();
    let digest_hex = hex::encode(digest);

    let part_path = part_path(&repo_root.join("parts"), &digest_hex);
    let mut bytes = std::fs::read(&part_path)?;
    bytes[0] ^= 0x01;
    std::fs::write(&part_path, &bytes)?;

    let url = format!("{base}/v1/parts/{digest_hex}");
    let resp = reqwest::get(&url).await?;
    assert!(!resp.status().is_success());
    let text = resp.text().await?;
    assert!(
        text.contains("CorruptData") || text.contains("corrupt"),
        "expected a clear corruption error, got: {text}"
    );

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn gc_keeps_committed_parts_and_object_remains_readable() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let (repo_root, _manifest_path, object_id, version) = setup_repo_with_object(&dir)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    gc_run_and_wait(&client, &base, token).await?;

    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let gc_success = metric_value(
        &metrics_text,
        "omnisstream_gc_runs_total{result=\"success\"}",
    )
    .context("missing gc success metric")?;
    assert_eq!(gc_success, 1);

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let bytes = reqwest::get(&cat_url).await?.bytes().await?.to_vec();
    assert!(!bytes.is_empty());

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn ack_gated_retention_keeps_unacked_versions_until_acked() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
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
    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let cfg_a1 = ServiceConfig {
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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::AckGated,
        retention_min_seconds: 0,
        retention_required_peers: vec!["b".to_string()],
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_a1, shutdown_a1) = start_server_with_cfg(cfg_a1).await?;
    let base_a1 = format!("http://{addr_a1}");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    let object_id = "retention-ack";
    let bytes_v1 = b"Hello\nWorld!!".to_vec();
    let bytes_v2 = b"Hello\nWorld??".to_vec();

    let version_v1 =
        create_object_via_upload(&client, &base_a1, write_token, object_id, &bytes_v1, 5).await?;
    let version_v2 =
        create_object_via_upload(&client, &base_a1, write_token, object_id, &bytes_v2, 5).await?;
    assert_ne!(version_v1, version_v2);

    let manifest_v1_url =
        format!("{base_a1}/v1/objects/{object_id}/versions/{version_v1}/manifest");
    let manifest_v1 = reqwest::get(&manifest_v1_url)
        .await?
        .bytes()
        .await?
        .to_vec();
    let digests_v1 = manifest_part_digests(&manifest_v1)?;

    let manifest_v2_url =
        format!("{base_a1}/v1/objects/{object_id}/versions/{version_v2}/manifest");
    let manifest_v2 = reqwest::get(&manifest_v2_url)
        .await?
        .bytes()
        .await?
        .to_vec();
    let digests_v2 = manifest_part_digests(&manifest_v2)?;

    let unique_v1 = digests_v1
        .iter()
        .find(|d| !digests_v2.contains(d))
        .context("expected at least one digest unique to v1")?
        .to_string();
    let unique_part_path = part_path(&repo_a.join("parts"), &unique_v1);

    gc_run_and_wait(&client, &base_a1, write_token).await?;
    assert!(
        unique_part_path.exists(),
        "expected unacked part to remain on disk"
    );

    shutdown_a1.send(()).ok();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let cfg_a2 = ServiceConfig {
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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 50,
        retention_mode: RetentionMode::AckGated,
        retention_min_seconds: 0,
        retention_required_peers: vec!["b".to_string()],
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_a2, shutdown_a2) = start_server_with_cfg(cfg_a2).await?;
    let base_a2 = format!("http://{addr_a2}");

    let status_url =
        format!("{base_a2}/v1/admin/objects/{object_id}/versions/{version_v1}/replication");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for ack on version_v1");
        }

        let resp = client
            .get(&status_url)
            .header(reqwest::header::AUTHORIZATION, bearer(write_token))
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let st: ApiReplicationVersionStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
        if st.fully_acked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    gc_run_and_wait(&client, &base_a2, write_token).await?;
    assert!(
        !unique_part_path.exists(),
        "expected old version part to be removed after ack"
    );

    wait_for_cat_ok(&base_a2, object_id, &version_v2, &bytes_v2).await?;

    shutdown_a2.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn expire_abandoned_upload_then_gc_removes_orphan_parts() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "expire-me".to_string(),
            part_size: 16,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let put: ApiPutPartResponse = serde_json::from_slice(&resp.bytes().await?)?;

    // Force the session to look stale without sleeping: set updated_unix_ms far in the past.
    let session_path = repo_root
        .join("uploads")
        .join(&created.upload_id)
        .join("session.json");
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&session_path)?)?;
    v["updated_unix_ms"] = serde_json::Value::from(0);
    std::fs::write(&session_path, serde_json::to_vec_pretty(&v)?)?;

    let expire_url = format!("{base}/v1/admin/uploads/expire");
    let resp = client
        .post(&expire_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());
    let expire: ApiExpireUploadsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        expire.expired_uploads >= 1,
        "expected at least 1 expired upload, got {:?}",
        expire
    );
    let _ = (expire.cleaned_aborted_uploads, expire.cleaned_tmp_files);

    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let expired = metric_value(&metrics_text, "omnisstream_uploads_expired_total")
        .context("missing uploads expired metric")?;
    assert!(expired >= 1);

    gc_run_and_wait(&client, &base, token).await?;

    let part_on_disk = part_path(&repo_root.join("parts"), &put.blake3_256_hex);
    assert!(
        !part_on_disk.exists(),
        "expected orphan part to be deleted: {}",
        part_on_disk.display()
    );

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn hard_cap_rejects_put_part_with_413() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.clone(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 32,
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
        parts_hard_limit_bytes: Some(4),
        gc_delete_files_per_second: 10_000,
    };

    let (addr, shutdown) = start_server_with_cfg(cfg.clone()).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "quota".to_string(),
            part_size: 16,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let err: ApiErrorBody = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(err.error, "PayloadTooLarge");

    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let rejects = metric_value(&metrics_text, "omnisstream_quota_reject_total")
        .context("missing quota reject metric")?;
    assert_eq!(rejects, 1);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn admin_storage_geometry_returns_json_with_injected_sysfs() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let fake_sys = dir.path().join("sys");
    std::fs::create_dir_all(fake_sys.join("dev/block"))?;
    std::fs::create_dir_all(fake_sys.join("block/sda/queue"))?;
    std::fs::create_dir_all(fake_sys.join("block/sda/sda1"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("../../block/sda/sda1", fake_sys.join("dev/block/8:1"))?;
    }

    std::fs::write(fake_sys.join("block/sda/queue/logical_block_size"), "512\n")?;
    std::fs::write(
        fake_sys.join("block/sda/queue/physical_block_size"),
        "4096\n",
    )?;
    std::fs::write(fake_sys.join("block/sda/queue/minimum_io_size"), "4096\n")?;
    std::fs::write(fake_sys.join("block/sda/queue/optimal_io_size"), "262144\n")?;
    std::fs::write(fake_sys.join("block/sda/queue/rotational"), "0\n")?;

    let mountinfo_path = dir.path().join("mountinfo");
    std::fs::write(
        &mountinfo_path,
        format!(
            "24 0 8:1 / {} rw,relatime - ext4 /dev/sda1 rw\n",
            repo_root.display()
        ),
    )?;

    let token = "admin-token";
    let cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.clone(),
        sysfs_root: fake_sys,
        mountinfo_path,
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: false,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 32,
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

    let (addr, shutdown) = start_server_with_cfg(cfg.clone()).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let url = format!("{base}/v1/admin/storage/geometry");
    let resp = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let v: serde_json::Value = serde_json::from_slice(&resp.bytes().await?)?;
    let parts = v
        .get("parts_root")
        .and_then(|p| p.get("device"))
        .context("missing parts_root.device")?;
    assert_eq!(
        parts.get("device_name").and_then(|v| v.as_str()),
        Some("sda")
    );
    assert_eq!(
        parts.get("logical_block_size").and_then(|v| v.as_u64()),
        Some(512)
    );

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn create_upload_rounds_part_size_when_align_io_enabled() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let fake_sys = dir.path().join("sys");
    std::fs::create_dir_all(fake_sys.join("dev/block"))?;
    std::fs::create_dir_all(fake_sys.join("block/md0/queue"))?;
    std::fs::create_dir_all(fake_sys.join("block/md0/md"))?;
    std::fs::create_dir_all(fake_sys.join("block/md0/md0p1"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("../../block/md0/md0p1", fake_sys.join("dev/block/9:1"))?;
    }

    std::fs::write(fake_sys.join("block/md0/queue/logical_block_size"), "512\n")?;
    std::fs::write(
        fake_sys.join("block/md0/queue/physical_block_size"),
        "4096\n",
    )?;
    std::fs::write(fake_sys.join("block/md0/queue/minimum_io_size"), "4096\n")?;
    std::fs::write(fake_sys.join("block/md0/queue/optimal_io_size"), "0\n")?;
    std::fs::write(fake_sys.join("block/md0/queue/rotational"), "0\n")?;

    std::fs::write(fake_sys.join("block/md0/md/level"), "raid5\n")?;
    std::fs::write(fake_sys.join("block/md0/md/raid_disks"), "6\n")?;
    std::fs::write(fake_sys.join("block/md0/md/chunk_size"), "65536\n")?;

    let mountinfo_path = dir.path().join("mountinfo");
    std::fs::write(
        &mountinfo_path,
        format!(
            "24 0 9:1 / {} rw,relatime - ext4 /dev/md0p1 rw\n",
            repo_root.display()
        ),
    )?;

    let stripe_bytes = 65536_u64 * 5;
    let token = "write-token";
    let cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.clone(),
        sysfs_root: fake_sys,
        mountinfo_path,
        align_io: true,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: false,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 32,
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

    let (addr, shutdown) = start_server_with_cfg(cfg.clone()).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "align-io".to_string(),
            part_size: 1234,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(created.part_size, stripe_bytes);

    let status_url = format!("{base}/v1/uploads/{}", created.upload_id);
    let resp = client
        .get(&status_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let status: ApiUploadStatusResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(status.part_size, stripe_bytes);

    shutdown.send(()).ok();
    Ok(())
}

async fn create_object_via_upload(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    object_id: &str,
    bytes: &[u8],
    part_size: usize,
) -> anyhow::Result<String> {
    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: object_id.to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(bytes.len().min(u64::MAX as usize) as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let parts = split_into_parts(bytes, part_size);
    for (idx, data) in parts.iter().enumerate() {
        let part_number = (idx + 1).min(u32::MAX as usize) as u32;
        let url = format!(
            "{base}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(token))
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;
    Ok(completed.object_version)
}

async fn replicate_object_version(
    client: &reqwest::Client,
    src: &str,
    dst: &str,
    repl_token: &str,
    object_id: &str,
    version: &str,
) -> anyhow::Result<usize> {
    let manifest_url = format!("{src}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = client
        .get(&manifest_url)
        .send()
        .await?
        .bytes()
        .await?
        .to_vec();
    let digests = manifest_part_digests(&manifest_bytes)?;

    let mut pushed = 0_usize;
    for digest in &digests {
        let head_url = format!("{dst}/v1/parts/{digest}");
        let head = client.head(&head_url).send().await?;
        if head.status() == reqwest::StatusCode::OK {
            continue;
        }
        assert_eq!(head.status(), reqwest::StatusCode::NOT_FOUND);

        let part_url = format!("{src}/v1/parts/{digest}");
        let part_bytes = client.get(&part_url).send().await?.bytes().await?.to_vec();

        let put_url = format!("{dst}/v1/replication/parts/{digest}");
        let resp = client
            .put(&put_url)
            .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(part_bytes)
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        pushed += 1;
    }

    let put_manifest_url =
        format!("{dst}/v1/replication/objects/{object_id}/versions/{version}/manifest");
    let resp = client
        .put(&put_manifest_url)
        .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(manifest_bytes)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    Ok(pushed)
}

async fn wait_for_cat_ok(
    base: &str,
    object_id: &str,
    version: &str,
    expected: &[u8],
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for cat: {url}");
        }

        let resp = reqwest::get(&url).await?;
        if resp.status() == reqwest::StatusCode::OK {
            let bytes = resp.bytes().await?.to_vec();
            assert_eq!(bytes, expected);
            return Ok(());
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_latest_ok(
    base: &str,
    object_id: &str,
    expected_version: &str,
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/objects/{object_id}/latest");
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for latest: {url}");
        }

        let resp = reqwest::get(&url).await?;
        if resp.status() == reqwest::StatusCode::OK {
            let latest: ApiLatestResponse = serde_json::from_slice(&resp.bytes().await?)?;
            assert_eq!(latest.latest_version, expected_version);
            return Ok(());
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_version_durability_state(
    base: &str,
    object_id: &str,
    version: &str,
    expected_state: &str,
) -> anyhow::Result<()> {
    let url = format!("{base}/v1/objects/{object_id}/versions?limit=1000");
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for durability_state={expected_state} on {url}");
        }

        let resp = reqwest::get(&url).await?;
        if resp.status() == reqwest::StatusCode::OK {
            let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await?)?;
            let items = body
                .get("items")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            for item in items {
                let Some(v) = item.get("version").and_then(|v| v.as_str()) else {
                    continue;
                };
                if v != version {
                    continue;
                }
                let state = item
                    .get("durability_state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if state == expected_state {
                    return Ok(());
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn replication_worker_auto_replicates_to_peer() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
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
    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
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
    let (addr_a, shutdown_a) = start_server_with_cfg(cfg_a).await?;
    let base_a = format!("http://{addr_a}");

    let client = reqwest::Client::new();
    let object_id = "auto-repl";
    let expected = b"Hello\nWorld!!".to_vec();
    let version =
        create_object_via_upload(&client, &base_a, write_token, object_id, &expected, 5).await?;

    wait_for_cat_ok(&base_b, object_id, &version, &expected).await?;
    wait_for_latest_ok(&base_b, object_id, &version).await?;

    let want_queue = "omnisstream_replication_queue_depth{peer=\"b\"}";
    let want_success = "omnisstream_replication_job_total{peer=\"b\",result=\"success\"}";
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Instant::now() > deadline {
            anyhow::bail!("timed out waiting for replication metrics");
        }

        let metrics_text = reqwest::get(format!("{base_a}/metrics"))
            .await?
            .text()
            .await?;
        if metrics_text.contains(want_queue) && metrics_text.contains(want_success) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn read_through_fetch_heals_missing_part_and_cat_succeeds() -> anyhow::Result<()> {
    let dir_a = TempDir::new()?;
    let (repo_a, manifest_path_a, object_id, version) = setup_repo_with_object(&dir_a)?;
    let expected: Vec<u8> = (0_u8..=255).cycle().take(10_000).collect();

    let (addr_a, cert_der_a, shutdown_a) = start_readonly_tls_server(&repo_a).await?;
    let base_a = format!("https://{addr_a}");
    let a_cert_sha256_hex = hex::encode(sha2::Sha256::digest(&cert_der_a));

    let dir_b = TempDir::new()?;
    let repo_b = dir_b.path().join("repo");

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
        max_concurrent_requests: 32,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: true,
        read_through_fetch_max_bytes_per_request: 10 * 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 128,
        max_concurrent_writes: 16,
        max_write_concurrent_per_ip: 16,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: vec![ReplicationPeer {
            peer_id: "a".to_string(),
            base_url: base_a.clone(),
            auth_token: "ignored".to_string(),
            set_latest: false,
            server_cert_sha256_hex: vec![a_cert_sha256_hex],
            server_spki_sha256_hex: Vec::new(),
        }],
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let root_cert = reqwest::Certificate::from_der(&cert_der_a)?;
    let client = reqwest::Client::builder()
        .http1_only()
        .add_root_certificate(root_cert)
        .build()?;
    replicate_object_version(&client, &base_a, &base_b, repl_token, &object_id, &version).await?;

    let manifest_bytes = std::fs::read(&manifest_path_a)?;
    let digests = manifest_part_digests(&manifest_bytes)?;
    let digest = digests.first().context("manifest has no parts")?.clone();

    let victim = part_path(&repo_b.join("parts"), &digest);
    std::fs::remove_file(&victim)?;
    assert!(!victim.is_file());

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let got = resp.bytes().await?.to_vec();
    assert_eq!(got, expected);

    assert!(victim.is_file(), "missing part should be healed to disk");

    let metrics_text = reqwest::get(format!("{base_b}/metrics"))
        .await?
        .text()
        .await?;
    let healed_parts = metric_value(&metrics_text, "omnisstream_healed_parts_total")
        .context("missing healed parts metric")?;
    assert_eq!(healed_parts, 1);
    let healed_bytes = metric_value(&metrics_text, "omnisstream_healed_bytes_total")
        .context("missing healed bytes metric")?;
    let healed_len = std::fs::metadata(&victim)?.len();
    assert_eq!(healed_bytes, healed_len);

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn read_through_fetch_rejects_digest_mismatch_and_does_not_poison_store() -> anyhow::Result<()>
{
    let dir_a = TempDir::new()?;
    let (repo_a, manifest_path_a, object_id, version) = setup_repo_with_object(&dir_a)?;

    let (addr_a, shutdown_a) = start_readonly_server(&repo_a).await?;
    let base_a = format!("http://{addr_a}");

    let manifest_bytes = std::fs::read(&manifest_path_a)?;
    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())
        .context("failed to decode manifest protobuf")?;
    let first_part = pb.parts.first().context("manifest has no parts")?;
    let digest = hex::encode(
        first_part
            .hashes
            .iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .context("missing blake3 digest")?
            .digest
            .as_slice(),
    );
    let part_len = first_part.length as usize;
    let wrong_bytes = vec![0x42_u8; part_len];

    let (dummy_addr, dummy_cert_der, dummy_shutdown) =
        start_static_parts_tls_server(wrong_bytes).await?;
    let base_dummy = format!("https://{dummy_addr}");
    let dummy_cert_sha256_hex = hex::encode(sha2::Sha256::digest(&dummy_cert_der));

    let dir_b = TempDir::new()?;
    let repo_b = dir_b.path().join("repo");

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
        max_concurrent_requests: 32,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: true,
        read_through_fetch_max_bytes_per_request: 10 * 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 128,
        max_concurrent_writes: 16,
        max_write_concurrent_per_ip: 16,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: vec![ReplicationPeer {
            peer_id: "dummy".to_string(),
            base_url: base_dummy,
            auth_token: "ignored".to_string(),
            set_latest: false,
            server_cert_sha256_hex: vec![dummy_cert_sha256_hex],
            server_spki_sha256_hex: Vec::new(),
        }],
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let client = reqwest::Client::new();
    replicate_object_version(&client, &base_a, &base_b, repl_token, &object_id, &version).await?;

    let victim = part_path(&repo_b.join("parts"), &digest);
    std::fs::remove_file(&victim)?;
    assert!(!victim.is_file());

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);

    assert!(
        !victim.is_file(),
        "digest mismatch should not write corrupt bytes to disk"
    );

    let metrics_text = reqwest::get(format!("{base_b}/metrics"))
        .await?
        .text()
        .await?;
    let healed_parts = metric_value(&metrics_text, "omnisstream_healed_parts_total")
        .context("missing healed parts metric")?;
    assert_eq!(healed_parts, 0);
    let healed_bytes = metric_value(&metrics_text, "omnisstream_healed_bytes_total")
        .context("missing healed bytes metric")?;
    assert_eq!(healed_bytes, 0);
    let healed_fail_digest_mismatch = metric_value(
        &metrics_text,
        "omnisstream_healed_fail_total{reason=\"digest_mismatch\"}",
    )
    .context("missing healed_fail_total digest_mismatch metric")?;
    assert_eq!(healed_fail_digest_mismatch, 1);
    let healed_seconds_count = metric_value(&metrics_text, "omnisstream_healed_seconds_count")
        .context("missing healed_seconds_count metric")?;
    assert!(
        healed_seconds_count >= 1,
        "expected healed_seconds_count >= 1"
    );

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    dummy_shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn scrub_heals_corrupt_part_from_peer_and_cat_succeeds() -> anyhow::Result<()> {
    let dir_a = TempDir::new()?;
    let (repo_a, manifest_path_a, object_id, version) = setup_repo_with_object(&dir_a)?;
    let expected: Vec<u8> = (0_u8..=255).cycle().take(10_000).collect();

    let (addr_a, cert_der_a, shutdown_a) = start_readonly_tls_server(&repo_a).await?;
    let base_a = format!("https://{addr_a}");
    let a_cert_sha256_hex = hex::encode(sha2::Sha256::digest(&cert_der_a));

    let dir_b = TempDir::new()?;
    let repo_b = dir_b.path().join("repo");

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
        scrub_enabled: true,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 1,
        max_concurrent_requests: 32,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 10 * 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 128,
        max_concurrent_writes: 16,
        max_write_concurrent_per_ip: 16,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(admin_token.to_string()),
        replication_auth_token: Some(repl_token.to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: vec![ReplicationPeer {
            peer_id: "a".to_string(),
            base_url: base_a.clone(),
            auth_token: "ignored".to_string(),
            set_latest: false,
            server_cert_sha256_hex: vec![a_cert_sha256_hex],
            server_spki_sha256_hex: Vec::new(),
        }],
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let root_cert = reqwest::Certificate::from_der(&cert_der_a)?;
    let client_tls = reqwest::Client::builder()
        .http1_only()
        .add_root_certificate(root_cert)
        .build()?;
    replicate_object_version(
        &client_tls,
        &base_a,
        &base_b,
        repl_token,
        &object_id,
        &version,
    )
    .await?;

    let manifest_bytes = std::fs::read(&manifest_path_a)?;
    let digests = manifest_part_digests(&manifest_bytes)?;
    let digest = digests.first().context("manifest has no parts")?.clone();

    let victim = part_path(&repo_b.join("parts"), &digest);
    let mut corrupted = std::fs::read(&victim)?;
    assert!(!corrupted.is_empty());
    corrupted[0] ^= 0xff;
    std::fs::write(&victim, &corrupted)?;

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);

    let client = reqwest::Client::new();
    scrub_run_and_wait(&client, &base_b, admin_token).await?;

    let got = reqwest::get(&cat_url).await?.bytes().await?.to_vec();
    assert_eq!(got, expected);

    let health = part_health_get(&client, &base_b, admin_token, &digest).await?;
    assert_eq!(health.digest, digest);
    assert_eq!(health.last_result.as_deref(), Some("healed"));
    assert!(health.last_error.is_none());

    let metrics_text = reqwest::get(format!("{base_b}/metrics"))
        .await?
        .text()
        .await?;
    let scrub_heal_success = metric_value(
        &metrics_text,
        "omnisstream_scrub_heal_total{result=\"success\"}",
    )
    .context("missing scrub heal success metric")?;
    assert!(scrub_heal_success >= 1);

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn scrub_rejects_malicious_peer_bytes_and_quarantines_corrupt_part() -> anyhow::Result<()> {
    let dir_b = TempDir::new()?;
    let (repo_b, manifest_path_b, object_id, version) = setup_repo_with_object(&dir_b)?;

    let manifest_bytes = std::fs::read(&manifest_path_b)?;
    let digests = manifest_part_digests(&manifest_bytes)?;
    let digest = digests.first().context("manifest has no parts")?.clone();

    let victim = part_path(&repo_b.join("parts"), &digest);
    let part_len = std::fs::metadata(&victim)?.len() as usize;
    let wrong_bytes = vec![0x42_u8; part_len.max(1)];

    let (addr_peer, cert_der_peer, shutdown_peer) =
        start_static_parts_tls_server(wrong_bytes).await?;
    let base_peer = format!("https://{addr_peer}");
    let peer_cert_sha256_hex = hex::encode(sha2::Sha256::digest(&cert_der_peer));

    let admin_token = "admin-token";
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
        scrub_enabled: true,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 1,
        max_concurrent_requests: 32,
        max_range_bytes: 1024 * 1024,
        disk_backend: test_disk_backend(),
        uring_queue_depth: test_uring_queue_depth(),
        uring_buffer_size: test_uring_buffer_size(),
        uring_buffer_count: test_uring_buffer_count(),
        max_inflight_reads_per_request: test_max_inflight_reads_per_request(),
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 10 * 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 128,
        max_concurrent_writes: 16,
        max_write_concurrent_per_ip: 16,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(admin_token.to_string()),
        replication_auth_token: None,
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: vec![ReplicationPeer {
            peer_id: "evil".to_string(),
            base_url: base_peer,
            auth_token: "ignored".to_string(),
            set_latest: false,
            server_cert_sha256_hex: vec![peer_cert_sha256_hex],
            server_spki_sha256_hex: Vec::new(),
        }],
        replication_max_concurrent_jobs: 1,
        replication_max_concurrent_jobs_per_peer: 1,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let mut corrupted = std::fs::read(&victim)?;
    assert!(!corrupted.is_empty());
    corrupted[0] ^= 0xff;
    std::fs::write(&victim, &corrupted)?;

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = reqwest::get(&cat_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);

    let client = reqwest::Client::new();
    scrub_run_and_wait(&client, &base_b, admin_token).await?;

    assert!(!victim.is_file(), "expected corrupt part to be quarantined");
    let trash_dir = repo_b.join("parts").join("_trash");
    let found = std::fs::read_dir(&trash_dir)?
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(&digest));
    assert!(found, "expected trash entry for digest {digest}");

    let health = part_health_get(&client, &base_b, admin_token, &digest).await?;
    assert_eq!(health.last_result.as_deref(), Some("corrupt"));
    let err = health.last_error.clone().unwrap_or_default();
    assert!(
        err.contains("peer evil"),
        "expected peer context, got: {err}"
    );
    assert!(
        err.contains("do not match digest"),
        "expected digest mismatch, got: {err}"
    );

    let resp = reqwest::get(&cat_url).await?;
    assert!(!resp.status().is_success());

    let metrics_text = reqwest::get(format!("{base_b}/metrics"))
        .await?
        .text()
        .await?;
    let scrub_heal_failure = metric_value(
        &metrics_text,
        "omnisstream_scrub_heal_total{result=\"failure\"}",
    )
    .context("missing scrub heal failure metric")?;
    assert!(scrub_heal_failure >= 1);

    shutdown_peer.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn replication_worker_resumes_jobs_after_restart() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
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
    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let cfg_a1 = ServiceConfig {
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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_concurrent_jobs: 1,
        replication_max_concurrent_jobs_per_peer: 1,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 10_000,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 24 * 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let (addr_a1, shutdown_a1) = start_server_with_cfg(cfg_a1).await?;
    let base_a1 = format!("http://{addr_a1}");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    let object_id = "restart-repl";
    let expected = b"Hello\nWorld!!".to_vec();
    let version =
        create_object_via_upload(&client, &base_a1, write_token, object_id, &expected, 5).await?;

    shutdown_a1.send(()).ok();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let cfg_a2 = ServiceConfig {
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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 10,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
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

    let (_addr_a2, shutdown_a2) = start_server_with_cfg(cfg_a2).await?;

    wait_for_cat_ok(&base_b, object_id, &version, &expected).await?;

    shutdown_a2.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn replication_push_is_idempotent_and_cat_matches() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
    let repl_token = "repl-token";

    let (addr_a, shutdown_a) = start_upload_server(&repo_a, write_token).await?;
    let base_a = format!("http://{addr_a}");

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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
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

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let client = reqwest::Client::new();

    let object_id = "replicate-obj";
    let expected = b"Hello\nWorld!!".to_vec();
    let version =
        create_object_via_upload(&client, &base_a, write_token, object_id, &expected, 5).await?;

    let pushed1 =
        replicate_object_version(&client, &base_a, &base_b, repl_token, object_id, &version)
            .await?;
    assert!(pushed1 > 0);

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let bytes = reqwest::get(&cat_url).await?.bytes().await?.to_vec();
    assert_eq!(bytes, expected);

    let pushed2 =
        replicate_object_version(&client, &base_a, &base_b, repl_token, object_id, &version)
            .await?;
    assert_eq!(pushed2, 0);

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn replication_corrupt_part_then_repush_fixes_destination() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
    let repl_token = "repl-token";

    let (addr_a, shutdown_a) = start_upload_server(&repo_a, write_token).await?;
    let base_a = format!("http://{addr_a}");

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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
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

    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

    let client = reqwest::Client::new();

    let object_id = "replicate-obj";
    let expected = b"Hello\nWorld!!".to_vec();
    let version =
        create_object_via_upload(&client, &base_a, write_token, object_id, &expected, 5).await?;

    replicate_object_version(&client, &base_a, &base_b, repl_token, object_id, &version).await?;

    // Corrupt one part on destination.
    let manifest_url = format!("{base_a}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = reqwest::get(&manifest_url).await?.bytes().await?.to_vec();
    let digests = manifest_part_digests(&manifest_bytes)?;
    let digest = digests.first().context("missing digests")?;
    let part_on_disk = part_path(&repo_b.join("parts"), digest);
    let mut bytes = std::fs::read(&part_on_disk)?;
    bytes[0] ^= 0xFF;
    std::fs::write(&part_on_disk, &bytes)?;

    // Manifest import should now fail because a referenced part is corrupt.
    let put_manifest_url =
        format!("{base_b}/v1/replication/objects/{object_id}/versions/{version}/manifest");
    let resp = client
        .put(&put_manifest_url)
        .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(manifest_bytes.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
    let err: ApiErrorBody = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(err.error, "CorruptData");

    // Force re-push the corrupt digest and retry import.
    let part_url = format!("{base_a}/v1/parts/{digest}");
    let part_bytes = reqwest::get(&part_url).await?.bytes().await?.to_vec();
    let put_part_url = format!("{base_b}/v1/replication/parts/{digest}");
    let resp = client
        .put(&put_part_url)
        .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
        .body(part_bytes)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = client
        .put(&put_manifest_url)
        .header(reqwest::header::AUTHORIZATION, bearer(repl_token))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(manifest_bytes)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let cat_url = format!("{base_b}/v1/objects/{object_id}/versions/{version}/cat");
    let bytes = reqwest::get(&cat_url).await?.bytes().await?.to_vec();
    assert_eq!(bytes, expected);

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn crash_mid_sweep_trash_is_deleted_and_gc_is_idempotent() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let digest_hex = "a".repeat(64);
    let trash_path = repo_root
        .join("parts")
        .join("_trash")
        .join(&digest_hex[0..2])
        .join(&digest_hex[2..4])
        .join(&digest_hex);
    std::fs::create_dir_all(trash_path.parent().unwrap())?;
    std::fs::write(&trash_path, b"orphan")?;
    assert!(trash_path.exists());

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    gc_run_and_wait(&client, &base, token).await?;
    assert!(!trash_path.exists(), "expected trash file to be deleted");

    gc_run_and_wait(&client, &base, token).await?;
    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let gc_success = metric_value(
        &metrics_text,
        "omnisstream_gc_runs_total{result=\"success\"}",
    )
    .context("missing gc success metric")?;
    assert_eq!(gc_success, 2);

    shutdown.send(()).ok();

    // Restart and ensure GC still runs cleanly (idempotent recovery).
    let (addr2, shutdown2) = start_upload_server(&repo_root, token).await?;
    let base2 = format!("http://{addr2}");
    let client2 = reqwest::Client::new();
    gc_run_and_wait(&client2, &base2, token).await?;

    shutdown2.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn gc_does_not_delete_part_being_written() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");

    let client = reqwest::Client::new();
    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "slow".to_string(),
            part_size: 1024,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_client = client.clone();
    let put_token = token.to_string();
    let put_base = base.clone();

    let put_task = tokio::spawn(async move {
        let stream = async_stream::stream! {
            for _ in 0..8 {
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(vec![0_u8; 128]));
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        let resp = put_client
            .put(format!(
                "{put_base}/v1/uploads/{}/parts/1",
                created.upload_id
            ))
            .header(reqwest::header::AUTHORIZATION, bearer(&put_token))
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await?;
        anyhow::ensure!(resp.status().is_success());
        let put: ApiPutPartResponse = serde_json::from_slice(&resp.bytes().await?)?;
        Ok::<_, anyhow::Error>(put.blake3_256_hex)
    });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Start GC while the upload is still writing.
    let gc_url = format!("{base}/v1/admin/gc/run");
    let resp = client
        .post(&gc_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .send()
        .await?;
    assert!(resp.status().is_success());

    let digest_hex = put_task.await??;

    gc_wait_idle(&client, &base, token).await?;

    let part_on_disk = part_path(&repo_root.join("parts"), &digest_hex);
    assert!(part_on_disk.exists(), "expected part to remain after GC");

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn catalog_lists_completed_objects_and_supports_tag_query() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "catalog-obj".to_string(),
            part_size: 16,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let mut tags = std::collections::BTreeMap::new();
    tags.insert("sample".to_string(), "S1".to_string());

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: vec![1],
            final_tags: Some(tags),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let objects_url = format!("{base}/v1/objects?limit=10");
    let resp = reqwest::get(&objects_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let list: ApiListObjectsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        list.items
            .iter()
            .any(|o| o.object_id == completed.object_id
                && o.latest_version == completed.object_version),
        "expected object to be listed, got: {:?}",
        list.items
    );

    let latest_url = format!("{base}/v1/objects/{}/latest", completed.object_id);
    let resp = reqwest::get(&latest_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let latest: ApiLatestResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert_eq!(latest.latest_version, completed.object_version);

    let versions_url = format!(
        "{base}/v1/objects/{}/versions?limit=10",
        completed.object_id
    );
    let resp = reqwest::get(&versions_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let versions: ApiListVersionsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        versions
            .items
            .iter()
            .any(|v| v.version == completed.object_version),
        "expected version to be listed, got: {:?}",
        versions.items
    );

    let query_url = format!("{base}/v1/objects/query?tag_k=sample&tag_v=S1&limit=10");
    let resp = reqwest::get(&query_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let hits: ApiTagQueryResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        hits.items
            .iter()
            .any(|h| h.object_id == completed.object_id && h.version == completed.object_version),
        "expected tag query to hit object, got: {:?}",
        hits.items
    );

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn catalog_rebuild_after_db_deleted_restores_queries() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let client = reqwest::Client::new();

    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "rebuild-obj".to_string(),
            part_size: 16,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: vec![1],
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    shutdown.send(()).ok();

    let db_path = repo_root.join("catalog.sqlite");
    if db_path.exists() {
        std::fs::remove_file(&db_path)?;
    }

    let (addr2, shutdown2) = start_upload_server(&repo_root, token).await?;
    let base2 = format!("http://{addr2}");

    let objects_url = format!("{base2}/v1/objects?limit=10");
    let resp = reqwest::get(&objects_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let list: ApiListObjectsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        !list
            .items
            .iter()
            .any(|o| o.object_id == completed.object_id),
        "expected object to be missing before rebuild, got: {:?}",
        list.items
    );

    catalog_rebuild_run_and_wait(&client, &base2, token).await?;

    let resp = reqwest::get(&objects_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let list: ApiListObjectsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        list.items
            .iter()
            .any(|o| o.object_id == completed.object_id
                && o.latest_version == completed.object_version),
        "expected object to be listed after rebuild, got: {:?}",
        list.items
    );

    shutdown2.send(()).ok();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn catalog_rebuild_recovers_object_after_catalog_write_failure() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "test-token";
    let client = reqwest::Client::new();

    let (addr, shutdown) = start_upload_server(&repo_root, token).await?;
    let base = format!("http://{addr}");

    // Ensure server is up and catalog has been initialized.
    let _ = reqwest::get(format!("{base}/healthz")).await?;

    let db_path = repo_root.join("catalog.sqlite");
    for _ in 0..200 {
        if db_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    anyhow::ensure!(db_path.exists(), "catalog db was not created");

    let mut perms = std::fs::metadata(&db_path)?.permissions();
    perms.set_mode(0o444);
    std::fs::set_permissions(&db_path, perms)?;

    let create_url = format!("{base}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: "catalog-fail-obj".to_string(),
            part_size: 16,
            object_tags: None,
            expected_length: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let put_url = format!("{base}/v1/uploads/{}/parts/1", created.upload_id);
    let resp = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(b"hello".to_vec())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let complete_url = format!("{base}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(token))
        .body(serde_json::to_vec(&ApiCompleteUploadRequest {
            part_numbers: vec![1],
            final_tags: None,
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: ApiCompleteUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let objects_url = format!("{base}/v1/objects?limit=10");
    let resp = reqwest::get(&objects_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let list: ApiListObjectsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        !list
            .items
            .iter()
            .any(|o| o.object_id == completed.object_id),
        "expected object missing due to catalog write failure, got: {:?}",
        list.items
    );

    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let db_errors = metric_value(&metrics_text, "omnisstream_catalog_db_errors_total")
        .context("missing catalog db errors metric")?;
    assert!(db_errors >= 1);

    // Restore write access by removing the SQLite DB (and WAL/SHM) entirely.
    for suffix in ["", "-wal", "-shm"] {
        let path = repo_root.join(format!("catalog.sqlite{suffix}"));
        if !path.exists() {
            continue;
        }
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o644);
        let _ = std::fs::set_permissions(&path, perms);
        let _ = std::fs::remove_file(&path);
    }

    catalog_rebuild_run_and_wait(&client, &base, token).await?;

    let resp = reqwest::get(&objects_url).await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let list: ApiListObjectsResponse = serde_json::from_slice(&resp.bytes().await?)?;
    assert!(
        list.items
            .iter()
            .any(|o| o.object_id == completed.object_id
                && o.latest_version == completed.object_version),
        "expected object listed after rebuild, got: {:?}",
        list.items
    );

    let metrics_text = reqwest::get(format!("{base}/metrics"))
        .await?
        .text()
        .await?;
    let rebuild_success = metric_value(
        &metrics_text,
        "omnisstream_catalog_rebuild_total{result=\"success\"}",
    )
    .context("missing catalog rebuild success metric")?;
    assert!(rebuild_success >= 1);

    shutdown.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn upload_complete_quorum_waits_until_peer_acked_and_returns_200() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some(repl_token.to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 20,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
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
    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 20,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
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
    let (addr_a, shutdown_a) = start_server_with_cfg(cfg_a).await?;
    let base_a = format!("http://{addr_a}");

    let client = reqwest::Client::new();
    let object_id = "quorum-ok";
    let expected = b"Hello\nWorld!!".to_vec();
    let part_size = 5;

    let create_url = format!("{base_a}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(write_token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: object_id.to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(expected.len() as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let parts = split_into_parts(&expected, part_size);
    for (idx, data) in parts.iter().enumerate() {
        let part_number = (idx + 1).min(u32::MAX as usize) as u32;
        let url = format!(
            "{base_a}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(write_token))
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base_a}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(write_token))
        .body(serde_json::to_vec(
            &ApiCompleteUploadRequestWithDurability {
                part_numbers: (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
                final_tags: None,
                durability: Some("quorum".to_string()),
                timeout_seconds: Some(5),
            },
        )?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let completed: serde_json::Value = serde_json::from_slice(&resp.bytes().await?)?;
    let version = completed
        .get("object_version")
        .and_then(|v| v.as_str())
        .context("missing object_version")?
        .to_string();
    assert_eq!(
        completed
            .get("durability_state")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "durable"
    );

    wait_for_cat_ok(&base_b, object_id, &version, &expected).await?;
    wait_for_version_durability_state(&base_a, object_id, &version, "durable").await?;

    let metrics_text = reqwest::get(format!("{base_a}/metrics"))
        .await?
        .text()
        .await?;
    let quorum_ok = metric_value(
        &metrics_text,
        "omnisstream_quorum_complete_total{result=\"ok\"}",
    )
    .context("missing quorum ok metric")?;
    assert_eq!(quorum_ok, 1);
    let waiting = metric_value(&metrics_text, "omnisstream_quorum_waiting_current")
        .context("missing quorum waiting gauge")?;
    assert_eq!(waiting, 0);
    let quorum_seconds_count =
        metric_value(&metrics_text, "omnisstream_quorum_complete_seconds_count")
            .context("missing quorum seconds count metric")?;
    assert!(quorum_seconds_count >= 1);

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn upload_complete_quorum_timeout_returns_202_and_eventually_becomes_durable(
) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    std::fs::create_dir_all(&repo_a)?;
    std::fs::create_dir_all(&repo_b)?;

    let write_token = "write-token";
    let repl_token = "repl-token";

    let tokens_path = repo_b.join("auth_tokens.json");
    std::fs::write(&tokens_path, r#"{ "replication": "wrong-token" }"#)?;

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
        max_concurrent_requests: 32,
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
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some("wrong-token".to_string()),
        replication_allowed_peers: Vec::new(),
        auth_tokens_path: Some(tokens_path.clone()),
        auth_tokens_reload_interval_ms: 50,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 4,
        replication_max_concurrent_jobs_per_peer: 2,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 20,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 1,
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
    let (addr_b, shutdown_b) = start_server_with_cfg(cfg_b).await?;
    let base_b = format!("http://{addr_b}");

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
        max_concurrent_requests: 32,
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
        write_auth_token: Some(write_token.to_string()),
        allow_unauthenticated_writes: false,
        admin_auth_token: Some(write_token.to_string()),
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
        replication_max_attempts: 20,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 1,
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
    let (addr_a, shutdown_a) = start_server_with_cfg(cfg_a).await?;
    let base_a = format!("http://{addr_a}");

    let client = reqwest::Client::new();
    let object_id = "quorum-timeout";
    let expected = b"Hello\nWorld!!".to_vec();
    let part_size = 5;

    let create_url = format!("{base_a}/v1/uploads");
    let resp = client
        .post(&create_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(write_token))
        .body(serde_json::to_vec(&ApiCreateUploadRequest {
            object_id: object_id.to_string(),
            part_size: part_size as u64,
            object_tags: None,
            expected_length: Some(expected.len() as u64),
        })?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let created: ApiCreateUploadResponse = serde_json::from_slice(&resp.bytes().await?)?;

    let parts = split_into_parts(&expected, part_size);
    for (idx, data) in parts.iter().enumerate() {
        let part_number = (idx + 1).min(u32::MAX as usize) as u32;
        let url = format!(
            "{base_a}/v1/uploads/{}/parts/{part_number}",
            created.upload_id
        );
        let resp = client
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, bearer(write_token))
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let complete_url = format!("{base_a}/v1/uploads/{}/complete", created.upload_id);
    let resp = client
        .post(&complete_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::AUTHORIZATION, bearer(write_token))
        .body(serde_json::to_vec(
            &ApiCompleteUploadRequestWithDurability {
                part_numbers: (1..=parts.len().min(u32::MAX as usize) as u32).collect(),
                final_tags: None,
                durability: Some("quorum".to_string()),
                timeout_seconds: Some(1),
            },
        )?)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);
    let completed: serde_json::Value = serde_json::from_slice(&resp.bytes().await?)?;
    let version = completed
        .get("object_version")
        .and_then(|v| v.as_str())
        .context("missing object_version")?
        .to_string();
    assert_eq!(
        completed
            .get("durability_state")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "quorum_pending"
    );

    let metrics_text = reqwest::get(format!("{base_a}/metrics"))
        .await?
        .text()
        .await?;
    let quorum_timeout = metric_value(
        &metrics_text,
        "omnisstream_quorum_complete_total{result=\"timeout\"}",
    )
    .context("missing quorum timeout metric")?;
    assert_eq!(quorum_timeout, 1);
    let waiting = metric_value(&metrics_text, "omnisstream_quorum_waiting_current")
        .context("missing quorum waiting gauge")?;
    assert_eq!(waiting, 0);
    let quorum_seconds_count =
        metric_value(&metrics_text, "omnisstream_quorum_complete_seconds_count")
            .context("missing quorum seconds count metric")?;
    assert!(quorum_seconds_count >= 1);

    // Flip destination token into the correct value and wait for replication to succeed.
    std::fs::write(
        &tokens_path,
        format!(r#"{{ "replication": "{repl_token}" }}"#),
    )?;
    tokio::time::sleep(Duration::from_millis(200)).await;

    wait_for_cat_ok(&base_b, object_id, &version, &expected).await?;
    wait_for_version_durability_state(&base_a, object_id, &version, "durable").await?;

    shutdown_a.send(()).ok();
    shutdown_b.send(()).ok();
    Ok(())
}

#[tokio::test]
async fn direct_io_smoke_if_enabled() -> anyhow::Result<()> {
    if std::env::var("OMNISSTREAM_TEST_DIRECT_IO").ok().as_deref() != Some("1") {
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let repo_root = dir.path().join("repo");
    std::fs::create_dir_all(&repo_root)?;

    let token = "write-token";
    let cfg = ServiceConfig {
        parts_root: repo_root.join("parts"),
        manifests_root: repo_root.clone(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: true,
        direct_io: true,
        direct_io_range_compat: false,
        catalog_enabled: true,
        catalog_db_path: repo_root.join("catalog.sqlite"),
        scrub_enabled: false,
        scrub_interval_seconds: 0,
        scrub_bytes_per_second: 10 * 1024 * 1024,
        scrub_max_bytes_per_run: 0,
        scrub_verify_ttl_seconds: 60,
        max_concurrent_requests: 32,
        max_range_bytes: 1024 * 1024,
        disk_backend: DiskBackend::Posix,
        uring_queue_depth: 64,
        uring_buffer_size: 64 * 1024,
        uring_buffer_count: 16,
        max_inflight_reads_per_request: 1,
        read_through_fetch_enabled: false,
        read_through_fetch_max_bytes_per_request: 1024 * 1024,
        read_through_fetch_max_concurrent: 4,
        verify_cache_max_entries: 1024,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 512 * 1024 * 1024,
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

    let (addr, shutdown) = start_server_with_cfg(cfg.clone()).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let object_id = "direct-io-smoke";
    let expected = b"hello direct io\n".to_vec();
    let version = create_object_via_upload(&client, &base, token, object_id, &expected, 5).await?;

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let bytes = client.get(&cat_url).send().await?.bytes().await?.to_vec();
    assert_eq!(bytes, expected);

    let resp = client
        .get(&cat_url)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::RANGE_NOT_SATISFIABLE);

    shutdown.send(()).ok();

    let (addr, shutdown) = start_server_with_cfg(ServiceConfig {
        direct_io_range_compat: true,
        ..cfg
    })
    .await?;
    let base = format!("http://{addr}");

    let cat_url = format!("{base}/v1/objects/{object_id}/versions/{version}/cat");
    let resp = client
        .get(&cat_url)
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.bytes().await?.to_vec(), expected[0..1].to_vec());

    let resp = client
        .get(&cat_url)
        .header(reqwest::header::RANGE, "bytes=1-1")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.bytes().await?.to_vec(), expected[1..2].to_vec());

    let manifest_url = format!("{base}/v1/objects/{object_id}/versions/{version}/manifest");
    let manifest_bytes = client
        .get(&manifest_url)
        .send()
        .await?
        .bytes()
        .await?
        .to_vec();
    let pb = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())?;
    let digest = pb
        .parts
        .first()
        .context("manifest missing parts")?
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .context("manifest missing blake3 hash")?
        .digest
        .clone();
    let digest_hex = hex::encode(digest);

    let part_url = format!("{base}/v1/parts/{digest_hex}");
    let full_part = client.get(&part_url).send().await?.bytes().await?.to_vec();

    let resp = client
        .get(&part_url)
        .header(reqwest::header::RANGE, "bytes=1-1")
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.bytes().await?.to_vec(), full_part[1..2].to_vec());

    shutdown.send(()).ok();
    Ok(())
}
