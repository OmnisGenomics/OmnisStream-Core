use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context as _;
use rcgen::{generate_simple_self_signed, CertificateParams, KeyPair, SanType};
use sha2::Digest as _;
use tokio::net::TcpListener;

use omnisstream_service::{
    serve_with_shutdown_tls, DiskBackend, ReplicationAllowedPeer, RetentionMode,
};
use omnisstream_service::{ServiceConfig, TlsConfig};

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn build_client_identity_pem(cert_pem: &str, key_pem: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(cert_pem.as_bytes());
    if !cert_pem.ends_with('\n') {
        out.push(b'\n');
    }
    out.extend_from_slice(key_pem.as_bytes());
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
        .unwrap_or(1)
}

async fn start_tls_server(
    cfg: ServiceConfig,
    tls: TlsConfig,
) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_shutdown_tls(listener, cfg, tls, async move {
            let _ = rx.await;
        })
        .await;
    });

    Ok((addr, tx))
}

#[tokio::test]
async fn tls_replication_requires_allowlisted_peer_identity() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;

    // Server cert/key.
    let (server_cert, server_key) = {
        let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        (cert, key)
    };
    let server_cert_der = server_cert.der().to_vec();
    let server_cert_pem = server_cert.pem();
    let server_key_pem = server_key.serialize_pem();

    let tls_cert_path = dir.path().join("server.crt");
    let tls_key_path = dir.path().join("server.key");
    std::fs::write(&tls_cert_path, &server_cert_pem)?;
    std::fs::write(&tls_key_path, &server_key_pem)?;

    // Client certs.
    let allowed_client = generate_simple_self_signed(vec!["allowed-client".to_string()])?;
    let allowed_cert_sha256_hex = hex::encode(sha2::Sha256::digest(allowed_client.cert.der()));
    let allowed_identity = reqwest::Identity::from_pem(&build_client_identity_pem(
        &allowed_client.cert.pem(),
        &allowed_client.key_pair.serialize_pem(),
    ))?;

    let unknown_client = generate_simple_self_signed(vec!["unknown-client".to_string()])?;
    let unknown_identity = reqwest::Identity::from_pem(&build_client_identity_pem(
        &unknown_client.cert.pem(),
        &unknown_client.key_pair.serialize_pem(),
    ))?;

    let cfg = ServiceConfig {
        parts_root: dir.path().join("parts"),
        manifests_root: dir.path().to_path_buf(),
        sysfs_root: PathBuf::from("/sys"),
        mountinfo_path: PathBuf::from("/proc/self/mountinfo"),
        align_io: false,
        direct_io: false,
        direct_io_range_compat: false,
        catalog_enabled: false,
        catalog_db_path: dir.path().join("catalog.sqlite"),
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
        verify_cache_max_entries: 16,
        verify_cache_ttl_seconds: 60,
        max_part_bytes: 1024 * 1024,
        max_pending_uploads: 8,
        max_concurrent_writes: 4,
        max_write_concurrent_per_ip: 4,
        read_auth_token: None,
        write_auth_token: None,
        allow_unauthenticated_writes: false,
        admin_auth_token: None,
        replication_auth_token: Some("repl-token".to_string()),
        replication_allowed_peers: vec![ReplicationAllowedPeer {
            peer_id: "peer-a".to_string(),
            cert_sha256_hex: Some(allowed_cert_sha256_hex),
            spki_sha256_hex: None,
        }],
        auth_tokens_path: None,
        auth_tokens_reload_interval_ms: 1000,
        replication_peers: Vec::new(),
        replication_max_concurrent_jobs: 1,
        replication_max_concurrent_jobs_per_peer: 1,
        replication_bandwidth_cap_bytes_per_second: None,
        replication_max_attempts: 3,
        replication_base_backoff_seconds: 1,
        replication_max_backoff_seconds: 5,
        replication_poll_interval_ms: 250,
        retention_mode: RetentionMode::Disabled,
        retention_min_seconds: 0,
        retention_required_peers: Vec::new(),
        uploads_ttl_seconds: 60 * 60,
        tmp_file_ttl_seconds: 60 * 60,
        parts_soft_limit_bytes: None,
        parts_hard_limit_bytes: None,
        gc_delete_files_per_second: 10_000,
    };

    let tls = TlsConfig {
        cert_path: tls_cert_path,
        key_path: tls_key_path,
        request_client_cert: true,
    };

    let (addr, shutdown) = start_tls_server(cfg, tls).await?;
    let base = format!("https://{addr}");

    let root_cert = reqwest::Certificate::from_der(&server_cert_der)
        .context("failed to build reqwest root cert")?;

    let allowed_client = reqwest::Client::builder()
        .http1_only()
        .add_root_certificate(root_cert.clone())
        .identity(allowed_identity)
        .build()
        .context("failed to build allowed reqwest client")?;
    let unknown_client = reqwest::Client::builder()
        .http1_only()
        .add_root_certificate(root_cert.clone())
        .identity(unknown_identity)
        .build()
        .context("failed to build unknown reqwest client")?;
    let no_cert_client = reqwest::Client::builder()
        .http1_only()
        .add_root_certificate(root_cert.clone())
        .build()
        .context("failed to build no-cert reqwest client")?;

    let bytes = b"hello".to_vec();
    let digest_hex = blake3::hash(&bytes).to_hex().to_string();
    let url = format!("{base}/v1/replication/parts/{digest_hex}");

    // Allowed peer + valid token: OK.
    let resp = allowed_client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer("repl-token"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Unknown peer identity is rejected even with valid token.
    let resp = unknown_client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer("repl-token"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // Missing peer identity is rejected even with valid token.
    let resp = no_cert_client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer("repl-token"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // Invalid token is rejected (before peer identity is evaluated).
    let resp = allowed_client
        .put(&url)
        .header(reqwest::header::AUTHORIZATION, bearer("wrong-token"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Give metrics middleware time to observe counters.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let metrics_text = allowed_client
        .get(format!("{base}/metrics"))
        .send()
        .await?
        .text()
        .await?;
    assert!(
        metrics_text.contains(
            "omnisstream_auth_reject_total{route=\"replication_put_part\",reason=\"unknown_peer_identity\"} 1"
        ),
        "expected unknown peer metric, got:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(
            "omnisstream_auth_reject_total{route=\"replication_put_part\",reason=\"missing_peer_identity\"} 1"
        ),
        "expected missing peer metric, got:\n{metrics_text}"
    );

    let _ = shutdown.send(());
    Ok(())
}
