use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ApiError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskBackend {
    Posix,
    Uring,
}

impl DiskBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            DiskBackend::Posix => "posix",
            DiskBackend::Uring => "uring",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ApiError> {
        let s = s.trim().to_ascii_lowercase();
        match s.as_str() {
            "posix" => Ok(DiskBackend::Posix),
            "uring" => Ok(DiskBackend::Uring),
            _ => Err(ApiError::InvalidArgument(format!(
                "disk_backend must be one of: posix, uring (got {s:?})"
            ))),
        }
    }
}

fn deserialize_pin_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Pins {
        One(String),
        Many(Vec<String>),
    }

    let pins: Option<Pins> = Option::deserialize(deserializer)?;
    Ok(match pins {
        None => Vec::new(),
        Some(Pins::One(s)) => vec![s],
        Some(Pins::Many(v)) => v,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicationPeer {
    pub peer_id: String,
    pub base_url: String,
    pub auth_token: String,
    pub set_latest: bool,

    /// Optional pinned SHA-256 fingerprint of the peer's TLS certificate (DER bytes).
    #[serde(default, deserialize_with = "deserialize_pin_list")]
    pub server_cert_sha256_hex: Vec<String>,

    /// Optional pinned SHA-256 of the peer certificate SubjectPublicKeyInfo (SPKI) bytes.
    #[serde(default, deserialize_with = "deserialize_pin_list")]
    pub server_spki_sha256_hex: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicationAllowedPeer {
    pub peer_id: String,
    pub cert_sha256_hex: Option<String>,
    pub spki_sha256_hex: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionMode {
    Disabled,
    Async,
    AckGated,
}

#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub parts_root: PathBuf,
    pub manifests_root: PathBuf,

    /// Sysfs root used for storage geometry detection (Linux).
    ///
    /// Defaults to `/sys` in the daemon; injectable for tests.
    pub sysfs_root: PathBuf,

    /// Proc mountinfo path used for storage geometry detection.
    ///
    /// Defaults to `/proc/self/mountinfo` in the daemon; injectable for tests.
    pub mountinfo_path: PathBuf,

    /// Enable IO alignment behavior (part size rounding, recommendations).
    pub align_io: bool,

    /// Enable Linux Direct IO (O_DIRECT) for part reads/writes.
    ///
    /// Intended for dedicated storage nodes; requires `align_io=true`.
    pub direct_io: bool,

    /// When `direct_io` is enabled, allow arbitrary HTTP Range requests by internally aligning
    /// disk reads and slicing the response payload.
    ///
    /// When false, misaligned Range requests return 416.
    pub direct_io_range_compat: bool,

    /// Enable the SQLite catalog index for fast queries.
    pub catalog_enabled: bool,

    /// Path to the SQLite catalog database file.
    pub catalog_db_path: PathBuf,

    /// Enable background integrity scrubbing of part files.
    pub scrub_enabled: bool,

    /// Scrub interval (seconds). If 0, periodic scrubbing is disabled (admin-triggered still works).
    pub scrub_interval_seconds: u64,

    /// Soft rate limit (bytes/sec) for scrub verification IO.
    pub scrub_bytes_per_second: u64,

    /// Maximum bytes to verify per scrub run (0 means no limit).
    pub scrub_max_bytes_per_run: u64,

    /// Minimum age (seconds) before a part is eligible for re-verification by the scrubber.
    pub scrub_verify_ttl_seconds: u64,

    pub max_concurrent_requests: usize,
    pub max_range_bytes: u64,

    /// Disk IO backend for hot paths.
    pub disk_backend: DiskBackend,

    /// io_uring submission queue depth (Linux only).
    pub uring_queue_depth: u32,

    /// Read buffer size (bytes) used for streaming part/cat responses.
    pub uring_buffer_size: usize,

    /// Max number of read buffers held in a global pool (bounds memory).
    pub uring_buffer_count: usize,

    /// Max in-flight read chunks per request (backpressure control).
    pub max_inflight_reads_per_request: usize,

    /// Enable read-through healing: if a requested part is missing locally, fetch from peers.
    pub read_through_fetch_enabled: bool,

    /// Max bytes that a single client request may trigger for read-through healing.
    pub read_through_fetch_max_bytes_per_request: u64,

    /// Max concurrent in-flight read-through fetches.
    pub read_through_fetch_max_concurrent: usize,

    /// Legacy cache controls are ignored. Every read verifies stored bytes.
    pub verify_cache_max_entries: usize,
    pub verify_cache_ttl_seconds: u64,

    pub max_part_bytes: u64,
    pub max_pending_uploads: usize,
    pub max_concurrent_writes: usize,
    pub max_write_concurrent_per_ip: usize,

    /// Optional bearer token required for read endpoints (manifest/parts/cat/list/query).
    pub read_auth_token: Option<String>,

    /// Bearer token required for upload endpoints when `allow_unauthenticated_writes` is false.
    pub write_auth_token: Option<String>,

    /// Dev-only escape hatch: allow unauthenticated uploads.
    pub allow_unauthenticated_writes: bool,

    /// Bearer token required for admin endpoints.
    pub admin_auth_token: Option<String>,

    /// Bearer token required for replication endpoints. If unset, replication endpoints are disabled.
    pub replication_auth_token: Option<String>,

    /// Optional allowlist of peer identities allowed to call replication endpoints.
    ///
    /// When non-empty, replication endpoints require a TLS client certificate whose SHA-256
    /// fingerprint (cert or SPKI) matches an entry here.
    pub replication_allowed_peers: Vec<ReplicationAllowedPeer>,

    /// Optional JSON auth tokens file path. When set, daemon reloads tokens without restart.
    pub auth_tokens_path: Option<PathBuf>,

    /// Poll interval (ms) for auth token reload.
    pub auth_tokens_reload_interval_ms: u64,

    /// Replication peers to push completed object versions to.
    pub replication_peers: Vec<ReplicationPeer>,

    /// Max concurrent replication jobs across all peers.
    pub replication_max_concurrent_jobs: usize,

    /// Max concurrent replication jobs per peer.
    pub replication_max_concurrent_jobs_per_peer: usize,

    /// Optional global bandwidth cap for replication uploads (bytes/sec).
    pub replication_bandwidth_cap_bytes_per_second: Option<u64>,

    /// Max attempts per replication job before moving to failed state.
    pub replication_max_attempts: u32,

    /// Base backoff (seconds) for replication retries.
    pub replication_base_backoff_seconds: u64,

    /// Max backoff (seconds) for replication retries.
    pub replication_max_backoff_seconds: u64,

    /// Poll interval (ms) for the replication worker.
    pub replication_poll_interval_ms: u64,

    /// Retention mode for committed versions.
    pub retention_mode: RetentionMode,

    /// Minimum age (seconds) before a committed, non-latest version is eligible for deletion.
    pub retention_min_seconds: u64,

    /// Required peers (by peer_id) that must ack a version before it's eligible for deletion in ack-gated mode.
    pub retention_required_peers: Vec<String>,

    /// Pending upload TTL (seconds) used by the lifecycle expiration endpoint.
    pub uploads_ttl_seconds: u64,

    /// Delete temp files under `parts_root/_tmp` older than this TTL (seconds).
    pub tmp_file_ttl_seconds: u64,

    /// Soft watermark (bytes) for `parts_root`. Exceeding this sets a metric and is a GC hint.
    pub parts_soft_limit_bytes: Option<u64>,

    /// Hard cap (bytes) for `parts_root`. Exceeding this rejects writes with 413.
    pub parts_hard_limit_bytes: Option<u64>,

    /// Maximum number of files to delete per second during GC.
    pub gc_delete_files_per_second: u64,
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ApiError> {
        const MAX_READ_THROUGH_FETCH_PINS: usize = 8;

        fn is_hex_64(s: &str) -> bool {
            let s = s.trim();
            if s.len() != 64 {
                return false;
            }
            s.bytes().all(|b: u8| b.is_ascii_hexdigit())
        }

        if self.catalog_enabled
            && self
                .catalog_db_path
                .as_os_str()
                .to_string_lossy()
                .trim()
                .is_empty()
        {
            return Err(ApiError::InvalidArgument(
                "catalog_db_path must be non-empty when catalog is enabled".to_string(),
            ));
        }

        if self
            .sysfs_root
            .as_os_str()
            .to_string_lossy()
            .trim()
            .is_empty()
        {
            return Err(ApiError::InvalidArgument(
                "sysfs_root must be non-empty".to_string(),
            ));
        }
        if self
            .mountinfo_path
            .as_os_str()
            .to_string_lossy()
            .trim()
            .is_empty()
        {
            return Err(ApiError::InvalidArgument(
                "mountinfo_path must be non-empty".to_string(),
            ));
        }

        if self.direct_io && !self.align_io {
            return Err(ApiError::InvalidArgument(
                "direct_io requires align_io=true".to_string(),
            ));
        }

        if self.direct_io_range_compat && !self.direct_io {
            return Err(ApiError::InvalidArgument(
                "direct_io_range_compat requires direct_io=true".to_string(),
            ));
        }

        #[cfg(not(target_os = "linux"))]
        if self.direct_io {
            return Err(ApiError::InvalidArgument(
                "direct_io is only supported on Linux".to_string(),
            ));
        }

        if self.scrub_interval_seconds > 0 && !self.scrub_enabled {
            return Err(ApiError::InvalidArgument(
                "scrub_interval_seconds requires scrub_enabled=true".to_string(),
            ));
        }
        if self.scrub_enabled {
            if self.scrub_bytes_per_second == 0 {
                return Err(ApiError::InvalidArgument(
                    "scrub_bytes_per_second must be > 0 when scrub is enabled".to_string(),
                ));
            }
            if self.scrub_verify_ttl_seconds == 0 {
                return Err(ApiError::InvalidArgument(
                    "scrub_verify_ttl_seconds must be > 0 when scrub is enabled".to_string(),
                ));
            }
            if self.replication_peers.is_empty() {
                return Err(ApiError::InvalidArgument(
                    "scrub_enabled requires at least one replication peer".to_string(),
                ));
            }
        }

        if self.max_concurrent_requests == 0 {
            return Err(ApiError::InvalidArgument(
                "max_concurrent_requests must be > 0".to_string(),
            ));
        }
        if self.max_range_bytes == 0 {
            return Err(ApiError::InvalidArgument(
                "max_range_bytes must be > 0".to_string(),
            ));
        }
        if self.uring_buffer_size == 0 {
            return Err(ApiError::InvalidArgument(
                "uring_buffer_size must be > 0".to_string(),
            ));
        }
        if self.uring_buffer_count == 0 {
            return Err(ApiError::InvalidArgument(
                "uring_buffer_count must be > 0".to_string(),
            ));
        }
        if self.max_inflight_reads_per_request == 0 {
            return Err(ApiError::InvalidArgument(
                "max_inflight_reads_per_request must be > 0".to_string(),
            ));
        }
        if self.max_inflight_reads_per_request > self.uring_buffer_count {
            return Err(ApiError::InvalidArgument(format!(
                "max_inflight_reads_per_request must be <= uring_buffer_count ({} > {})",
                self.max_inflight_reads_per_request, self.uring_buffer_count
            )));
        }

        if self.disk_backend == DiskBackend::Uring {
            if !cfg!(target_os = "linux") {
                return Err(ApiError::InvalidArgument(
                    "disk_backend=uring is only supported on Linux".to_string(),
                ));
            }
            if self.uring_queue_depth == 0 {
                return Err(ApiError::InvalidArgument(
                    "uring_queue_depth must be > 0 when disk_backend=uring".to_string(),
                ));
            }
        }

        if self.read_through_fetch_enabled {
            if self.read_through_fetch_max_bytes_per_request == 0 {
                return Err(ApiError::InvalidArgument(
                    "read_through_fetch_max_bytes_per_request must be > 0 when read-through fetch is enabled"
                        .to_string(),
                ));
            }
            if self.read_through_fetch_max_concurrent == 0 {
                return Err(ApiError::InvalidArgument(
                    "read_through_fetch_max_concurrent must be > 0 when read-through fetch is enabled"
                        .to_string(),
                ));
            }
            if self.replication_peers.is_empty() {
                return Err(ApiError::InvalidArgument(
                    "read_through_fetch_enabled requires at least one replication peer".to_string(),
                ));
            }
        }
        if self.max_part_bytes == 0 {
            return Err(ApiError::InvalidArgument(
                "max_part_bytes must be > 0".to_string(),
            ));
        }
        if self.max_pending_uploads == 0 {
            return Err(ApiError::InvalidArgument(
                "max_pending_uploads must be > 0".to_string(),
            ));
        }
        if self.max_concurrent_writes == 0 {
            return Err(ApiError::InvalidArgument(
                "max_concurrent_writes must be > 0".to_string(),
            ));
        }
        if self.max_write_concurrent_per_ip == 0 {
            return Err(ApiError::InvalidArgument(
                "max_write_concurrent_per_ip must be > 0".to_string(),
            ));
        }

        if let Some(token) = &self.read_auth_token {
            if token.trim().is_empty() {
                return Err(ApiError::InvalidArgument(
                    "read_auth_token must be non-empty if provided".to_string(),
                ));
            }
        }

        if !self.allow_unauthenticated_writes {
            if let Some(token) = &self.write_auth_token {
                if token.trim().is_empty() {
                    return Err(ApiError::InvalidArgument(
                        "write_auth_token must be non-empty if provided".to_string(),
                    ));
                }
            }
        }

        if let Some(token) = &self.admin_auth_token {
            if token.trim().is_empty() {
                return Err(ApiError::InvalidArgument(
                    "admin_auth_token must be non-empty if provided".to_string(),
                ));
            }
        }

        if let Some(token) = &self.replication_auth_token {
            if token.trim().is_empty() {
                return Err(ApiError::InvalidArgument(
                    "replication_auth_token must be non-empty if provided".to_string(),
                ));
            }
        }

        if !self.replication_allowed_peers.is_empty() {
            let mut seen = std::collections::BTreeSet::new();
            for peer in &self.replication_allowed_peers {
                let peer_id = peer.peer_id.trim();
                if peer_id.is_empty() {
                    return Err(ApiError::InvalidArgument(
                        "replication_allowed_peers peer_id must be non-empty".to_string(),
                    ));
                }
                if peer_id.len() > 64 {
                    return Err(ApiError::InvalidArgument(
                        "replication_allowed_peers peer_id must be <= 64 chars".to_string(),
                    ));
                }
                if !seen.insert(peer_id.to_string()) {
                    return Err(ApiError::InvalidArgument(format!(
                        "duplicate replication_allowed_peers peer_id: {peer_id}"
                    )));
                }

                let cert = peer.cert_sha256_hex.as_deref().unwrap_or("").trim();
                let spki = peer.spki_sha256_hex.as_deref().unwrap_or("").trim();
                if cert.is_empty() && spki.is_empty() {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication_allowed_peers peer_id={peer_id} requires cert_sha256_hex or spki_sha256_hex"
                    )));
                }
                if !cert.is_empty() && !is_hex_64(cert) {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication_allowed_peers peer_id={peer_id} cert_sha256_hex must be 64 hex chars"
                    )));
                }
                if !spki.is_empty() && !is_hex_64(spki) {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication_allowed_peers peer_id={peer_id} spki_sha256_hex must be 64 hex chars"
                    )));
                }
            }
        }

        if let Some(path) = &self.auth_tokens_path {
            if path.as_os_str().to_string_lossy().trim().is_empty() {
                return Err(ApiError::InvalidArgument(
                    "auth_tokens_path must be non-empty if provided".to_string(),
                ));
            }
        }

        if self.auth_tokens_reload_interval_ms == 0 {
            return Err(ApiError::InvalidArgument(
                "auth_tokens_reload_interval_ms must be > 0".to_string(),
            ));
        }

        if !self.replication_peers.is_empty() {
            let mut seen = std::collections::BTreeSet::new();
            for peer in &self.replication_peers {
                let peer_id = peer.peer_id.trim();
                if peer_id.is_empty() {
                    return Err(ApiError::InvalidArgument(
                        "replication peer_id must be non-empty".to_string(),
                    ));
                }
                if peer_id.len() > 64 {
                    return Err(ApiError::InvalidArgument(
                        "replication peer_id must be <= 64 chars".to_string(),
                    ));
                }
                if !seen.insert(peer_id.to_string()) {
                    return Err(ApiError::InvalidArgument(format!(
                        "duplicate replication peer_id: {peer_id}"
                    )));
                }

                let url = peer.base_url.trim();
                if url.is_empty() {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication peer {peer_id} base_url must be non-empty"
                    )));
                }
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication peer {peer_id} base_url must start with http:// or https://"
                    )));
                }

                let cert_pin = peer
                    .server_cert_sha256_hex
                    .iter()
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>();
                let spki_pin = peer
                    .server_spki_sha256_hex
                    .iter()
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>();

                for pin in &cert_pin {
                    if !is_hex_64(pin) {
                        return Err(ApiError::InvalidArgument(format!(
                            "replication peer {peer_id} server_cert_sha256_hex must be 64 hex chars"
                        )));
                    }
                }
                for pin in &spki_pin {
                    if !is_hex_64(pin) {
                        return Err(ApiError::InvalidArgument(format!(
                            "replication peer {peer_id} server_spki_sha256_hex must be 64 hex chars"
                        )));
                    }
                }

                if peer.auth_token.trim().is_empty() {
                    return Err(ApiError::InvalidArgument(format!(
                        "replication peer {peer_id} auth_token must be non-empty"
                    )));
                }

                if self.read_through_fetch_enabled {
                    if !url.starts_with("https://") {
                        return Err(ApiError::InvalidArgument(format!(
                            "read_through_fetch_enabled requires replication peer {peer_id} base_url to start with https://"
                        )));
                    }
                    let pin_count = cert_pin.len() + spki_pin.len();
                    if pin_count == 0 {
                        return Err(ApiError::InvalidArgument(format!(
                            "read_through_fetch_enabled requires replication peer {peer_id} to set server_cert_sha256_hex or server_spki_sha256_hex"
                        )));
                    }
                    if pin_count > MAX_READ_THROUGH_FETCH_PINS {
                        return Err(ApiError::InvalidArgument(format!(
                            "read_through_fetch_enabled requires replication peer {peer_id} to have at most {MAX_READ_THROUGH_FETCH_PINS} pins (got {pin_count})"
                        )));
                    }
                }

                if self.scrub_enabled {
                    if !url.starts_with("https://") {
                        return Err(ApiError::InvalidArgument(format!(
                            "scrub_enabled requires replication peer {peer_id} base_url to start with https://"
                        )));
                    }
                    let pin_count = cert_pin.len() + spki_pin.len();
                    if pin_count == 0 {
                        return Err(ApiError::InvalidArgument(format!(
                            "scrub_enabled requires replication peer {peer_id} to set server_cert_sha256_hex or server_spki_sha256_hex"
                        )));
                    }
                    if pin_count > MAX_READ_THROUGH_FETCH_PINS {
                        return Err(ApiError::InvalidArgument(format!(
                            "scrub_enabled requires replication peer {peer_id} to have at most {MAX_READ_THROUGH_FETCH_PINS} pins (got {pin_count})"
                        )));
                    }
                }
            }
        }

        if self.replication_max_concurrent_jobs == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_max_concurrent_jobs must be > 0".to_string(),
            ));
        }
        if self.replication_max_concurrent_jobs_per_peer == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_max_concurrent_jobs_per_peer must be > 0".to_string(),
            ));
        }
        if let Some(cap) = self.replication_bandwidth_cap_bytes_per_second {
            if cap == 0 {
                return Err(ApiError::InvalidArgument(
                    "replication_bandwidth_cap_bytes_per_second must be > 0 when set".to_string(),
                ));
            }
        }
        if self.replication_max_attempts == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_max_attempts must be > 0".to_string(),
            ));
        }
        if self.replication_base_backoff_seconds == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_base_backoff_seconds must be > 0".to_string(),
            ));
        }
        if self.replication_max_backoff_seconds == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_max_backoff_seconds must be > 0".to_string(),
            ));
        }
        if self.replication_base_backoff_seconds > self.replication_max_backoff_seconds {
            return Err(ApiError::InvalidArgument(
                "replication_base_backoff_seconds must be <= replication_max_backoff_seconds"
                    .to_string(),
            ));
        }
        if self.replication_poll_interval_ms == 0 {
            return Err(ApiError::InvalidArgument(
                "replication_poll_interval_ms must be > 0".to_string(),
            ));
        }

        if matches!(self.retention_mode, RetentionMode::AckGated) {
            for peer in &self.retention_required_peers {
                if peer.trim().is_empty() {
                    return Err(ApiError::InvalidArgument(
                        "retention_required_peers must be non-empty strings".to_string(),
                    ));
                }
            }

            if !self.retention_required_peers.is_empty() && !self.replication_peers.is_empty() {
                let configured: std::collections::BTreeSet<&str> = self
                    .replication_peers
                    .iter()
                    .map(|p| p.peer_id.as_str())
                    .collect();
                for peer_id in &self.retention_required_peers {
                    if !configured.contains(peer_id.as_str()) {
                        return Err(ApiError::InvalidArgument(format!(
                            "retention_required_peers contains unknown peer_id: {peer_id}"
                        )));
                    }
                }
            }
        }

        if self.uploads_ttl_seconds == 0 {
            return Err(ApiError::InvalidArgument(
                "uploads_ttl_seconds must be > 0".to_string(),
            ));
        }

        if self.tmp_file_ttl_seconds == 0 {
            return Err(ApiError::InvalidArgument(
                "tmp_file_ttl_seconds must be > 0".to_string(),
            ));
        }

        if let Some(soft) = self.parts_soft_limit_bytes {
            if soft == 0 {
                return Err(ApiError::InvalidArgument(
                    "parts_soft_limit_bytes must be > 0 when set".to_string(),
                ));
            }
        }
        if let Some(hard) = self.parts_hard_limit_bytes {
            if hard == 0 {
                return Err(ApiError::InvalidArgument(
                    "parts_hard_limit_bytes must be > 0 when set".to_string(),
                ));
            }
        }
        if let (Some(soft), Some(hard)) = (self.parts_soft_limit_bytes, self.parts_hard_limit_bytes)
        {
            if soft > hard {
                return Err(ApiError::InvalidArgument(format!(
                    "parts_soft_limit_bytes must be <= parts_hard_limit_bytes ({soft} > {hard})"
                )));
            }
        }

        if self.gc_delete_files_per_second == 0 {
            return Err(ApiError::InvalidArgument(
                "gc_delete_files_per_second must be > 0".to_string(),
            ));
        }

        Ok(())
    }
}
