#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{ArgAction, Parser, Subcommand};
use tokio::net::TcpListener;

use omnisstream_service::{
    serve_with_shutdown, serve_with_shutdown_tls, DiskBackend, ReplicationAllowedPeer,
    ReplicationPeer, RetentionMode, ServiceConfig, TlsConfig,
};

#[derive(Debug, Parser)]
#[command(name = "omnisstreamd")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Run the HTTP daemon.
    Serve {
        /// Root directory containing `objects/<object_id>/versions/<version>/manifest.pb`.
        #[arg(long, env = "OMNISSTREAMD_MANIFESTS_ROOT", default_value = ".")]
        manifests_root: PathBuf,

        /// Root directory containing digest-addressed part files (e.g. `aa/bb/<hex>`).
        #[arg(long, env = "OMNISSTREAMD_PARTS_ROOT", default_value = "parts")]
        parts_root: PathBuf,

        /// Sysfs root for storage geometry detection.
        #[arg(long, env = "OMNISSTREAMD_SYSFS_ROOT", default_value = "/sys")]
        sysfs_root: PathBuf,

        /// Proc mountinfo path for storage geometry detection.
        #[arg(
            long,
            env = "OMNISSTREAMD_MOUNTINFO_PATH",
            default_value = "/proc/self/mountinfo"
        )]
        mountinfo_path: PathBuf,

        /// Enable alignment behavior (part size rounding and tuning recommendations).
        #[arg(long, env = "OMNISSTREAMD_ALIGN_IO", default_value_t = false)]
        align_io: bool,

        /// Enable Linux Direct IO (O_DIRECT) for part reads/writes.
        #[arg(long, env = "OMNISSTREAMD_DIRECT_IO", default_value_t = false)]
        direct_io: bool,

        /// When Direct IO is enabled, allow arbitrary HTTP Range requests by internally aligning
        /// reads and slicing the response payload.
        #[arg(
            long,
            env = "OMNISSTREAMD_DIRECT_IO_RANGE_COMPAT",
            default_value_t = false
        )]
        direct_io_range_compat: bool,

        /// Enable the SQLite catalog index for fast list/query endpoints.
        #[arg(
            long,
            env = "OMNISSTREAMD_CATALOG_ENABLED",
            default_value_t = true,
            action = ArgAction::Set
        )]
        catalog_enabled: bool,

        /// SQLite DB path for catalog (defaults to `<manifests_root>/catalog.sqlite`).
        #[arg(long, env = "OMNISSTREAMD_CATALOG_DB_PATH")]
        catalog_db_path: Option<PathBuf>,

        /// Enable background integrity scrubbing of stored parts.
        #[arg(long, env = "OMNISSTREAMD_SCRUB_ENABLED", default_value_t = false)]
        scrub_enabled: bool,

        /// Periodic scrub interval (seconds). 0 disables periodic scrubbing (admin-triggered still works).
        #[arg(long, env = "OMNISSTREAMD_SCRUB_INTERVAL_SECONDS", default_value_t = 0)]
        scrub_interval_seconds: u64,

        /// Scrub verification rate limit (bytes/sec).
        #[arg(
            long,
            env = "OMNISSTREAMD_SCRUB_BYTES_PER_SECOND",
            default_value_t = 50 * 1024 * 1024
        )]
        scrub_bytes_per_second: u64,

        /// Max bytes to verify per scrub run (0 means no limit).
        #[arg(
            long,
            env = "OMNISSTREAMD_SCRUB_MAX_BYTES_PER_RUN",
            default_value_t = 0
        )]
        scrub_max_bytes_per_run: u64,

        /// Minimum age (seconds) before a part is eligible for re-verification by the scrubber.
        #[arg(
            long,
            env = "OMNISSTREAMD_SCRUB_VERIFY_TTL_SECONDS",
            default_value_t = 24 * 60 * 60
        )]
        scrub_verify_ttl_seconds: u64,

        /// Bind address (defaults to localhost).
        #[arg(long, env = "OMNISSTREAMD_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,

        #[arg(long, env = "OMNISSTREAMD_MAX_CONCURRENT", default_value_t = 256)]
        max_concurrent_requests: usize,

        #[arg(long, env = "OMNISSTREAMD_MAX_RANGE_BYTES", default_value_t = 16 * 1024 * 1024)]
        max_range_bytes: u64,

        /// Disk IO backend: `posix` or `uring` (Linux only).
        #[arg(long, env = "OMNISSTREAMD_DISK_BACKEND", default_value = "posix")]
        disk_backend: String,

        /// io_uring submission queue depth (Linux only; ignored for `disk_backend=posix`).
        #[arg(long, env = "OMNISSTREAMD_URING_QUEUE_DEPTH", default_value_t = 256)]
        uring_queue_depth: u32,

        /// Read buffer size in bytes for streaming part/cat responses.
        #[arg(
            long,
            env = "OMNISSTREAMD_URING_BUFFER_SIZE",
            default_value_t = 256 * 1024
        )]
        uring_buffer_size: usize,

        /// Max number of pooled read buffers (bounds memory use).
        #[arg(long, env = "OMNISSTREAMD_URING_BUFFER_COUNT", default_value_t = 64)]
        uring_buffer_count: usize,

        /// Max in-flight read chunks per request.
        #[arg(
            long,
            env = "OMNISSTREAMD_MAX_INFLIGHT_READS_PER_REQUEST",
            default_value_t = 1
        )]
        max_inflight_reads_per_request: usize,

        /// Enable read-through healing: fetch missing parts from configured peers.
        #[arg(
            long,
            env = "OMNISSTREAMD_READ_THROUGH_FETCH_ENABLED",
            default_value_t = false
        )]
        read_through_fetch_enabled: bool,

        /// Max bytes a single request may trigger for read-through healing.
        #[arg(
            long,
            env = "OMNISSTREAMD_READ_THROUGH_FETCH_MAX_BYTES_PER_REQUEST",
            default_value_t = 64 * 1024 * 1024
        )]
        read_through_fetch_max_bytes_per_request: u64,

        /// Max concurrent in-flight read-through fetches.
        #[arg(
            long,
            env = "OMNISSTREAMD_READ_THROUGH_FETCH_MAX_CONCURRENT",
            default_value_t = 4
        )]
        read_through_fetch_max_concurrent: usize,

        /// Legacy setting, accepted for compatibility. Reads always verify stored bytes.
        #[arg(
            long,
            env = "OMNISSTREAMD_VERIFY_CACHE_MAX_ENTRIES",
            default_value_t = 4096
        )]
        verify_cache_max_entries: usize,

        /// Legacy setting, accepted for compatibility. Reads always verify stored bytes.
        #[arg(
            long,
            env = "OMNISSTREAMD_VERIFY_CACHE_TTL_SECONDS",
            default_value_t = 300
        )]
        verify_cache_ttl_seconds: u64,

        /// Max bytes accepted for a single uploaded part.
        #[arg(long, env = "OMNISSTREAMD_MAX_PART_BYTES", default_value_t = 64 * 1024 * 1024)]
        max_part_bytes: u64,

        /// Max number of pending upload sessions allowed on disk.
        #[arg(long, env = "OMNISSTREAMD_MAX_PENDING_UPLOADS", default_value_t = 1024)]
        max_pending_uploads: usize,

        /// Max in-flight upload requests across all clients.
        #[arg(long, env = "OMNISSTREAMD_MAX_CONCURRENT_WRITES", default_value_t = 32)]
        max_concurrent_writes: usize,

        /// Max in-flight upload requests per client IP.
        #[arg(
            long,
            env = "OMNISSTREAMD_MAX_WRITE_CONCURRENT_PER_IP",
            default_value_t = 8
        )]
        max_write_concurrent_per_ip: usize,

        /// Optional bearer token required for read endpoints.
        #[arg(long, env = "OMNISSTREAMD_READ_AUTH_TOKEN")]
        read_auth_token: Option<String>,

        /// Bearer token required for all upload endpoints.
        #[arg(long, env = "OMNISSTREAMD_WRITE_AUTH_TOKEN")]
        write_auth_token: Option<String>,

        /// Dev-only escape hatch: allow unauthenticated writes.
        #[arg(
            long,
            env = "OMNISSTREAMD_ALLOW_UNAUTHENTICATED_WRITES",
            default_value_t = false
        )]
        allow_unauthenticated_writes: bool,

        /// Bearer token required for admin endpoints.
        #[arg(long, env = "OMNISSTREAMD_ADMIN_AUTH_TOKEN")]
        admin_auth_token: Option<String>,

        /// Bearer token required for replication endpoints. If unset, replication endpoints are disabled.
        #[arg(long, env = "OMNISSTREAMD_REPL_AUTH_TOKEN")]
        replication_auth_token: Option<String>,

        /// Optional JSON tokens file path. When set, daemon reloads tokens without restart.
        #[arg(long, env = "OMNISSTREAMD_AUTH_TOKENS_PATH")]
        auth_tokens_path: Option<PathBuf>,

        /// Poll interval for auth token reload (ms).
        #[arg(
            long,
            env = "OMNISSTREAMD_AUTH_TOKENS_RELOAD_INTERVAL_MS",
            default_value_t = 1000
        )]
        auth_tokens_reload_interval_ms: u64,

        /// Optional allowlist JSON for replication peer identity (array of
        /// `{peer_id, cert_sha256_hex?, spki_sha256_hex?}`).
        #[arg(long, env = "OMNISSTREAMD_REPLICATION_ALLOWED_PEERS_JSON")]
        replication_allowed_peers_json: Option<String>,

        /// Replication peers JSON (array of `{peer_id, base_url, auth_token, set_latest}`).
        #[arg(long, env = "OMNISSTREAMD_REPLICATION_PEERS_JSON")]
        replication_peers_json: Option<String>,

        /// Max concurrent replication jobs across all peers.
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_MAX_CONCURRENT_JOBS",
            default_value_t = 4
        )]
        replication_max_concurrent_jobs: usize,

        /// Max concurrent replication jobs per peer.
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_MAX_CONCURRENT_JOBS_PER_PEER",
            default_value_t = 2
        )]
        replication_max_concurrent_jobs_per_peer: usize,

        /// Optional global bandwidth cap for replication uploads (bytes/sec).
        #[arg(long, env = "OMNISSTREAMD_REPLICATION_BANDWIDTH_CAP_BYTES_PER_SEC")]
        replication_bandwidth_cap_bytes_per_second: Option<u64>,

        /// Max attempts per replication job before moving to failed state.
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_MAX_ATTEMPTS",
            default_value_t = 20
        )]
        replication_max_attempts: u32,

        /// Base backoff for replication retries (seconds).
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_BASE_BACKOFF_SECONDS",
            default_value_t = 5
        )]
        replication_base_backoff_seconds: u64,

        /// Max backoff for replication retries (seconds).
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_MAX_BACKOFF_SECONDS",
            default_value_t = 300
        )]
        replication_max_backoff_seconds: u64,

        /// Poll interval for replication worker (ms).
        #[arg(
            long,
            env = "OMNISSTREAMD_REPLICATION_POLL_INTERVAL_MS",
            default_value_t = 250
        )]
        replication_poll_interval_ms: u64,

        /// Version retention mode: `disabled`, `async`, or `ack_gated`.
        #[arg(long, env = "OMNISSTREAMD_RETENTION_MODE", default_value = "disabled")]
        retention_mode: String,

        /// Minimum age (seconds) before a committed non-latest version is eligible for deletion.
        #[arg(long, env = "OMNISSTREAMD_RETENTION_MIN_SECONDS", default_value_t = 0)]
        retention_min_seconds: u64,

        /// Required peers (peer_id) that must ack a version before deletion in `ack_gated` mode.
        #[arg(
            long,
            env = "OMNISSTREAMD_RETENTION_REQUIRED_PEERS",
            value_delimiter = ','
        )]
        retention_required_peers: Vec<String>,

        /// Pending upload TTL in seconds (used by `POST /v1/admin/uploads/expire`).
        #[arg(long, env = "OMNISSTREAMD_UPLOADS_TTL_SECONDS", default_value_t = 24 * 60 * 60)]
        uploads_ttl_seconds: u64,

        /// Temp file TTL in seconds for `parts/_tmp` cleanup.
        #[arg(long, env = "OMNISSTREAMD_TMP_FILE_TTL_SECONDS", default_value_t = 60 * 60)]
        tmp_file_ttl_seconds: u64,

        /// Soft watermark in bytes for `parts_root` (metrics + GC hint).
        #[arg(long, env = "OMNISSTREAMD_PARTS_SOFT_LIMIT_BYTES")]
        parts_soft_limit_bytes: Option<u64>,

        /// Hard cap in bytes for `parts_root` (reject writes with 413).
        #[arg(long, env = "OMNISSTREAMD_PARTS_HARD_LIMIT_BYTES")]
        parts_hard_limit_bytes: Option<u64>,

        /// Delete rate limit for GC (files/sec).
        #[arg(
            long,
            env = "OMNISSTREAMD_GC_DELETE_FILES_PER_SECOND",
            default_value_t = 1000
        )]
        gc_delete_files_per_second: u64,

        /// TLS certificate PEM path (enables HTTPS when set alongside `--tls-key-path`).
        #[arg(long, env = "OMNISSTREAMD_TLS_CERT_PATH")]
        tls_cert_path: Option<PathBuf>,

        /// TLS private key PEM path (enables HTTPS when set alongside `--tls-cert-path`).
        #[arg(long, env = "OMNISSTREAMD_TLS_KEY_PATH")]
        tls_key_path: Option<PathBuf>,

        /// Request (optional) client certificates during TLS handshake.
        #[arg(
            long,
            env = "OMNISSTREAMD_TLS_REQUEST_CLIENT_CERT",
            default_value_t = false
        )]
        tls_request_client_cert: bool,
    },

    /// Print build + spec metadata.
    Version,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,omnisstreamd=info".to_string()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Serve {
            manifests_root,
            parts_root,
            sysfs_root,
            mountinfo_path,
            align_io,
            direct_io,
            direct_io_range_compat,
            catalog_enabled,
            catalog_db_path,
            scrub_enabled,
            scrub_interval_seconds,
            scrub_bytes_per_second,
            scrub_max_bytes_per_run,
            scrub_verify_ttl_seconds,
            bind,
            max_concurrent_requests,
            max_range_bytes,
            disk_backend,
            uring_queue_depth,
            uring_buffer_size,
            uring_buffer_count,
            max_inflight_reads_per_request,
            read_through_fetch_enabled,
            read_through_fetch_max_bytes_per_request,
            read_through_fetch_max_concurrent,
            verify_cache_max_entries,
            verify_cache_ttl_seconds,
            max_part_bytes,
            max_pending_uploads,
            max_concurrent_writes,
            max_write_concurrent_per_ip,
            read_auth_token,
            write_auth_token,
            allow_unauthenticated_writes,
            admin_auth_token,
            replication_auth_token,
            auth_tokens_path,
            auth_tokens_reload_interval_ms,
            replication_allowed_peers_json,
            replication_peers_json,
            replication_max_concurrent_jobs,
            replication_max_concurrent_jobs_per_peer,
            replication_bandwidth_cap_bytes_per_second,
            replication_max_attempts,
            replication_base_backoff_seconds,
            replication_max_backoff_seconds,
            replication_poll_interval_ms,
            retention_mode,
            retention_min_seconds,
            retention_required_peers,
            uploads_ttl_seconds,
            tmp_file_ttl_seconds,
            parts_soft_limit_bytes,
            parts_hard_limit_bytes,
            gc_delete_files_per_second,
            tls_cert_path,
            tls_key_path,
            tls_request_client_cert,
        } => {
            let catalog_db_path =
                catalog_db_path.unwrap_or_else(|| manifests_root.join("catalog.sqlite"));

            let replication_peers: Vec<ReplicationPeer> = match replication_peers_json {
                None => Vec::new(),
                Some(s) => serde_json::from_str(&s)
                    .map_err(|e| anyhow::anyhow!("invalid replication_peers_json: {e}"))?,
            };

            let replication_allowed_peers: Vec<ReplicationAllowedPeer> =
                match replication_allowed_peers_json {
                    None => Vec::new(),
                    Some(s) => serde_json::from_str(&s).map_err(|e| {
                        anyhow::anyhow!("invalid replication_allowed_peers_json: {e}")
                    })?,
                };

            let retention_mode = match retention_mode.trim().to_ascii_lowercase().as_str() {
                "disabled" => RetentionMode::Disabled,
                "async" => RetentionMode::Async,
                "ack_gated" => RetentionMode::AckGated,
                other => anyhow::bail!("invalid retention_mode: {other}"),
            };

            let retention_required_peers = if retention_mode == RetentionMode::AckGated
                && retention_required_peers.is_empty()
            {
                replication_peers
                    .iter()
                    .map(|p| p.peer_id.clone())
                    .collect()
            } else {
                retention_required_peers
            };

            let disk_backend = DiskBackend::parse(&disk_backend)?;
            let cfg = ServiceConfig {
                parts_root,
                manifests_root,
                sysfs_root,
                mountinfo_path,
                align_io,
                direct_io,
                direct_io_range_compat,
                catalog_enabled,
                catalog_db_path,
                scrub_enabled,
                scrub_interval_seconds,
                scrub_bytes_per_second,
                scrub_max_bytes_per_run,
                scrub_verify_ttl_seconds,
                max_concurrent_requests,
                max_range_bytes,
                disk_backend,
                uring_queue_depth,
                uring_buffer_size,
                uring_buffer_count,
                max_inflight_reads_per_request,
                read_through_fetch_enabled,
                read_through_fetch_max_bytes_per_request,
                read_through_fetch_max_concurrent,
                verify_cache_max_entries,
                verify_cache_ttl_seconds,
                max_part_bytes,
                max_pending_uploads,
                max_concurrent_writes,
                max_write_concurrent_per_ip,
                read_auth_token,
                write_auth_token,
                allow_unauthenticated_writes,
                admin_auth_token,
                replication_auth_token,
                replication_allowed_peers,
                auth_tokens_path,
                auth_tokens_reload_interval_ms,
                replication_peers,
                replication_max_concurrent_jobs,
                replication_max_concurrent_jobs_per_peer,
                replication_bandwidth_cap_bytes_per_second,
                replication_max_attempts,
                replication_base_backoff_seconds,
                replication_max_backoff_seconds,
                replication_poll_interval_ms,
                retention_mode,
                retention_min_seconds,
                retention_required_peers,
                uploads_ttl_seconds,
                tmp_file_ttl_seconds,
                parts_soft_limit_bytes,
                parts_hard_limit_bytes,
                gc_delete_files_per_second,
            };

            let listener = TcpListener::bind(bind).await?;
            let shutdown = async move {
                let _ = tokio::signal::ctrl_c().await;
            };

            match (tls_cert_path, tls_key_path) {
                (None, None) => {
                    tracing::info!("listening on http://{bind}");
                    serve_with_shutdown(listener, cfg, shutdown).await?;
                }
                (Some(_), None) | (None, Some(_)) => {
                    anyhow::bail!(
                        "both --tls-cert-path and --tls-key-path are required to enable TLS"
                    );
                }
                (Some(cert_path), Some(key_path)) => {
                    let request_client_cert =
                        tls_request_client_cert || !cfg.replication_allowed_peers.is_empty();
                    tracing::info!("listening on https://{bind}");
                    serve_with_shutdown_tls(
                        listener,
                        cfg,
                        TlsConfig {
                            cert_path,
                            key_path,
                            request_client_cert,
                        },
                        shutdown,
                    )
                    .await?;
                }
            }
        }
        Command::Version => print_version(),
    }

    Ok(())
}

fn print_version() {
    const SPEC_PIN: &str = include_str!("../../../SPEC_PIN.txt");

    let version = env!("CARGO_PKG_VERSION");
    let git_commit = option_env!("OMNISSTREAMD_GIT_COMMIT").unwrap_or("unknown");
    let spec_pin = SPEC_PIN.trim();

    println!("omnisstreamd {version}");
    println!("git_commit {git_commit}");
    println!("spec_pin {spec_pin}");
}
