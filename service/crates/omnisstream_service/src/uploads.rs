use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::auth::AuthManager;
use crate::catalog::Catalog;
use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::fs_util::{atomic_write_bytes, atomic_write_string, read_to_string_if_exists};
use crate::lifecycle::Lifecycle;
use crate::metrics::{Metrics, QuorumCompleteResult, Route};
use crate::parts_bytes::PartsBytesReservation;
use crate::pb::omnisstream::v1 as pbv1;
use crate::storage::StorageRecommendations;
use crate::ServiceConfig;

#[derive(Clone, Copy)]
pub(crate) struct UploadDeps<'a> {
    pub cfg: &'a ServiceConfig,
    pub disk_io: &'a DiskIo,
    pub limiter: &'a UploadLimiter,
    pub locks: &'a UploadLocks,
    pub metrics: &'a Metrics,
    pub auth: &'a AuthManager,
    pub lifecycle: &'a Lifecycle,
    pub catalog: Option<&'a Catalog>,
    pub storage_recommendations: &'a StorageRecommendations,
}

#[derive(Default)]
pub struct UploadLocks {
    inner: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl UploadLocks {
    pub fn lock_for(&self, upload_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut g = self.inner.lock().expect("upload locks mutex poisoned");
        g.entry(upload_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

pub struct UploadLimiter {
    global: Arc<Semaphore>,
    per_ip: std::sync::Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    per_ip_limit: usize,
}

impl UploadLimiter {
    pub fn new(max_global: usize, per_ip_limit: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global)),
            per_ip: std::sync::Mutex::new(HashMap::new()),
            per_ip_limit,
        }
    }

    pub fn try_acquire(&self, peer: SocketAddr) -> Result<UploadPermits, ApiError> {
        let global = Arc::clone(&self.global);
        let global = global
            .try_acquire_owned()
            .map_err(|_| ApiError::TooManyRequests("too many in-flight uploads".to_string()))?;

        let ip = peer.ip();
        let sem = {
            let mut g = self.per_ip.lock().expect("per-ip limiter mutex poisoned");
            g.entry(ip)
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_ip_limit)))
                .clone()
        };

        let per_ip = sem.try_acquire_owned().map_err(|_| {
            ApiError::TooManyRequests("too many in-flight uploads from this IP".to_string())
        })?;

        Ok(UploadPermits {
            _global: global,
            _per_ip: per_ip,
        })
    }
}

pub struct UploadPermits {
    _global: OwnedSemaphorePermit,
    _per_ip: OwnedSemaphorePermit,
}

#[derive(Debug, Deserialize)]
pub struct CreateUploadRequest {
    pub object_id: String,
    pub part_size: u64,
    pub object_tags: Option<BTreeMap<String, String>>,
    pub expected_length: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct CreateUploadResponse {
    pub upload_id: String,
    pub object_id: String,
    pub part_size: u64,
    pub expected_length: Option<u64>,
    pub object_tags: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct UploadStatusResponse {
    pub upload_id: String,
    pub object_id: String,
    pub state: String,
    pub created_unix_ms: i64,
    pub updated_unix_ms: i64,
    pub part_size: u64,
    pub expected_length: Option<u64>,
    pub object_tags: BTreeMap<String, String>,
    pub parts: BTreeMap<u32, UploadedPartStatus>,
    pub object_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UploadedPartStatus {
    pub blake3_256_hex: String,
    pub crc32c_be_hex: String,
    pub length: u64,
    pub stored_length: u64,
}

#[derive(Debug, Serialize)]
pub struct PutPartResponse {
    pub upload_id: String,
    pub part_number: u32,
    pub blake3_256_hex: String,
    pub crc32c_be_hex: String,
    pub length: u64,
    pub stored_length: u64,
    pub idempotent: bool,
}

#[derive(Debug, Deserialize)]
pub struct CompleteUploadRequest {
    /// Ordered part_numbers to commit.
    pub part_numbers: Vec<u32>,
    pub final_tags: Option<BTreeMap<String, String>>,

    /// Durability semantics for the complete call.
    ///
    /// - local: return after local atomic finalize.
    /// - quorum: wait (up to timeout_seconds) until required peers ack manifest import.
    pub durability: Option<CompleteDurability>,

    /// Max time (seconds) to wait for quorum before returning 202 Accepted.
    pub timeout_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompleteDurability {
    Local,
    Quorum,
}

#[derive(Debug, Serialize)]
pub struct CompleteUploadResponse {
    pub object_id: String,
    pub object_version: String,
    pub manifest_url: String,
    pub durability_state: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum UploadState {
    Pending,
    Complete,
    Aborted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionFile {
    schema_version: u32,
    upload_id: String,
    object_id: String,
    state: UploadState,
    part_size: u64,
    expected_length: Option<u64>,
    object_tags: BTreeMap<String, String>,
    created_unix_ms: i64,
    updated_unix_ms: i64,
    committed_unix_ms: Option<i64>,
    object_version: Option<String>,
    parts: BTreeMap<u32, PartRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PartRecord {
    length: u64,
    stored_length: u64,
    compression: i32,
    crc32c_be_hex: String,
    blake3_256_hex: String,
}

pub async fn create_upload(
    deps: UploadDeps<'_>,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    req: CreateUploadRequest,
) -> Result<CreateUploadResponse, ApiError> {
    let cfg = deps.cfg;
    let locks = deps.locks;
    let metrics = deps.metrics;

    let _permit = deps.limiter.try_acquire(peer)?;
    deps.auth
        .require_write(cfg, Route::UploadCreate, headers, metrics)?;

    validate_path_segment("object_id", &req.object_id)?;

    if req.part_size == 0 {
        return Err(ApiError::InvalidArgument(
            "part_size must be > 0".to_string(),
        ));
    }
    if req.part_size > cfg.max_part_bytes {
        return Err(ApiError::InvalidArgument(format!(
            "part_size exceeds max_part_bytes ({} > {})",
            req.part_size, cfg.max_part_bytes
        )));
    }

    let mut part_size = req.part_size;
    if cfg.align_io {
        let alignment = deps.storage_recommendations.part_alignment_bytes.max(1);
        let aligned = part_size.div_ceil(alignment).saturating_mul(alignment);
        if aligned > cfg.max_part_bytes {
            return Err(ApiError::InvalidArgument(format!(
                "part_size rounded up to alignment exceeds max_part_bytes (requested={} aligned={} alignment={} max_part_bytes={})",
                part_size, aligned, alignment, cfg.max_part_bytes
            )));
        }
        part_size = aligned;
    }

    if let Some(len) = req.expected_length {
        if len == 0 {
            return Err(ApiError::InvalidArgument(
                "expected_length must be > 0".to_string(),
            ));
        }
    }

    let object_tags = req.object_tags.unwrap_or_default();
    validate_map_keys("object_tags", object_tags.keys())?;

    // best-effort cap: count pending sessions
    let pending = count_pending_uploads(&uploads_root(&cfg.manifests_root)).await?;
    if pending >= cfg.max_pending_uploads {
        return Err(ApiError::TooManyRequests(
            "too many pending uploads".to_string(),
        ));
    }

    let upload_id = uuid::Uuid::new_v4().to_string();
    let _lock = locks.lock_for(&upload_id);

    let uploads_root = uploads_root(&cfg.manifests_root);
    tokio::fs::create_dir_all(&uploads_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create uploads dir: {e}")))?;

    let session_dir = uploads_root.join(&upload_id);
    tokio::fs::create_dir_all(&session_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create upload dir: {e}")))?;

    let now = unix_ms_now();
    let session = SessionFile {
        schema_version: 1,
        upload_id: upload_id.clone(),
        object_id: req.object_id.clone(),
        state: UploadState::Pending,
        part_size,
        expected_length: req.expected_length,
        object_tags: object_tags.clone(),
        created_unix_ms: now,
        updated_unix_ms: now,
        committed_unix_ms: None,
        object_version: None,
        parts: BTreeMap::new(),
    };

    save_session(&session_dir, &session)?;
    metrics.inc_uploads_created();

    Ok(CreateUploadResponse {
        upload_id,
        object_id: req.object_id,
        part_size,
        expected_length: req.expected_length,
        object_tags,
    })
}

pub async fn get_upload(
    deps: UploadDeps<'_>,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    upload_id: &str,
) -> Result<UploadStatusResponse, ApiError> {
    let cfg = deps.cfg;

    let _permit = deps.limiter.try_acquire(peer)?;
    deps.auth
        .require_write(cfg, Route::UploadGet, headers, deps.metrics)?;
    validate_path_segment("upload_id", upload_id)?;

    let lock = deps.locks.lock_for(upload_id);
    let _guard = lock.lock().await;
    let session = load_session(cfg, upload_id)?;
    Ok(to_status(session))
}

pub async fn abort_upload(
    deps: UploadDeps<'_>,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    upload_id: &str,
) -> Result<UploadStatusResponse, ApiError> {
    let cfg = deps.cfg;

    let _permit = deps.limiter.try_acquire(peer)?;
    deps.auth
        .require_write(cfg, Route::UploadAbort, headers, deps.metrics)?;
    validate_path_segment("upload_id", upload_id)?;

    let _gc_guard = deps.lifecycle.read_guard().await;

    let lock = deps.locks.lock_for(upload_id);
    let _guard = lock.lock().await;
    let mut session = load_session(cfg, upload_id)?;
    match session.state {
        UploadState::Pending => {}
        UploadState::Complete => {
            return Err(ApiError::InvalidArgument(
                "upload is already complete".to_string(),
            ))
        }
        UploadState::Aborted => return Ok(to_status(session)),
    }

    session.state = UploadState::Aborted;
    session.updated_unix_ms = unix_ms_now();

    save_session(&session_dir(cfg, upload_id), &session)?;
    deps.metrics.inc_uploads_aborted();
    Ok(to_status(session))
}

pub async fn put_upload_part(
    deps: UploadDeps<'_>,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    upload_id: &str,
    part_number: u32,
    body: axum::body::Body,
) -> Result<PutPartResponse, ApiError> {
    let cfg = deps.cfg;

    let _permit = deps.limiter.try_acquire(peer)?;
    deps.auth
        .require_write(cfg, Route::UploadPutPart, headers, deps.metrics)?;
    validate_path_segment("upload_id", upload_id)?;
    if part_number == 0 {
        return Err(ApiError::InvalidArgument(
            "part_number must be > 0".to_string(),
        ));
    }

    let _gc_guard = deps.lifecycle.read_guard().await;

    let lock = deps.locks.lock_for(upload_id);
    let _guard = lock.lock().await;
    let mut session = load_session(cfg, upload_id)?;
    match session.state {
        UploadState::Pending => {}
        UploadState::Complete => {
            return Err(ApiError::InvalidArgument(
                "upload is already complete".to_string(),
            ))
        }
        UploadState::Aborted => {
            return Err(ApiError::InvalidArgument("upload is aborted".to_string()))
        }
    }

    let part_size = session.part_size;

    let tmp_dir = cfg.parts_root.join("_tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create part tmp dir: {e}")))?;
    let tmp_path = tmp_dir.join(format!("{}.part", uuid::Uuid::new_v4()));
    let mut tmp = deps.disk_io.open_new_write(&tmp_path).await?;

    let start = std::time::Instant::now();
    let mut crc = 0_u32;
    let mut hasher = blake3::Hasher::new();

    let mut body = body.into_data_stream();
    let mut len = 0_u64;
    let mut writer = deps.disk_io.writer(&mut tmp, Route::UploadPutPart);
    let mut reservation = PartsBytesReservation::new(deps.lifecycle);
    while let Some(chunk) = body.next().await {
        let chunk =
            chunk.map_err(|e| ApiError::Io(format!("failed to read request body: {e:?}")))?;
        if chunk.is_empty() {
            continue;
        }

        let chunk_len = chunk.len() as u64;
        let next_len = len.saturating_add(chunk_len);
        if next_len > cfg.max_part_bytes || next_len > part_size {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::PayloadTooLarge(format!(
                "part exceeds configured limit (len={} part_size={} max_part_bytes={})",
                next_len, part_size, cfg.max_part_bytes
            )));
        }
        if !reservation.reserve(chunk_len, cfg.parts_hard_limit_bytes) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            deps.metrics.inc_quota_reject_total();
            let hard = cfg.parts_hard_limit_bytes.unwrap_or(0);
            let need = deps
                .lifecycle
                .parts_bytes_current()
                .saturating_add(reservation.reserved())
                .saturating_add(chunk_len);
            return Err(ApiError::PayloadTooLarge(format!(
                "parts hard limit exceeded (need={} hard={})",
                need, hard
            )));
        }

        crc = crc32c::crc32c_append(crc, &chunk);
        hasher.update(&chunk);

        writer
            .write_chunk(chunk)
            .await
            .map_err(|e| ApiError::Io(format!("failed to write temp part file: {e}")))?;

        len = next_len;
    }

    writer
        .finish()
        .await
        .map_err(|e| ApiError::Io(format!("failed to finalize temp part file: {e}")))?;
    tmp.flush()
        .await
        .map_err(|e| ApiError::Io(format!("failed to flush part file: {e}")))?;
    tmp.sync_all()
        .await
        .map_err(|e| ApiError::Io(format!("failed to fsync part file: {e}")))?;
    drop(tmp);

    if len == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::InvalidArgument("empty part body".to_string()));
    }

    let digest = *hasher.finalize().as_bytes();
    let digest_hex = hex::encode(digest);
    let crc32c_be_hex = hex::encode(crc.to_be_bytes());

    let existing = session.parts.get(&part_number).cloned();
    let idempotent = if let Some(existing) = &existing {
        existing.blake3_256_hex == digest_hex
            && existing.crc32c_be_hex == crc32c_be_hex
            && existing.length == len
            && existing.stored_length == len
    } else {
        false
    };

    if existing.is_some() && !idempotent {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        deps.metrics.inc_part_put_conflict();
        return Err(ApiError::Conflict(format!(
            "conflicting PutPart for part_number={part_number}"
        )));
    }

    // Commit into partstore (content-addressed).
    let final_path = part_path(&cfg.parts_root, &digest_hex);
    if let Some(parent) = final_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::Io(format!("failed to create part dir: {e}")));
        }
    }

    match tokio::fs::rename(&tmp_path, &final_path).await {
        Ok(()) => {
            let new_bytes = reservation.commit_to_current();
            deps.metrics.set_parts_bytes_current(new_bytes);
            deps.metrics.set_parts_soft_exceeded(
                cfg.parts_soft_limit_bytes
                    .is_some_and(|soft| new_bytes >= soft),
            );

            let parent = final_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::fs_util::fsync_dir(&parent);
            })
            .await;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::Io(format!("failed to store part: {e}")));
        }
    }

    if existing.is_none() {
        session.parts.insert(
            part_number,
            PartRecord {
                length: len,
                stored_length: len,
                compression: pbv1::CompressionAlgorithm::None as i32,
                crc32c_be_hex: crc32c_be_hex.clone(),
                blake3_256_hex: digest_hex.clone(),
            },
        );
        session.updated_unix_ms = unix_ms_now();
        save_session(&session_dir(cfg, upload_id), &session)?;
        deps.metrics.inc_parts_received();
    } else {
        deps.metrics.inc_part_put_idempotent();
    }

    let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    deps.metrics.observe_part_put_seconds(micros);
    deps.metrics.add_bytes_received(len);

    Ok(PutPartResponse {
        upload_id: upload_id.to_string(),
        part_number,
        blake3_256_hex: digest_hex,
        crc32c_be_hex,
        length: len,
        stored_length: len,
        idempotent,
    })
}

pub async fn complete_upload(
    deps: UploadDeps<'_>,
    peer: SocketAddr,
    headers: &axum::http::HeaderMap,
    upload_id: &str,
    req: CompleteUploadRequest,
) -> Result<(axum::http::StatusCode, CompleteUploadResponse, Vec<u8>), ApiError> {
    let cfg = deps.cfg;

    let _permit = deps.limiter.try_acquire(peer)?;
    deps.auth
        .require_write(cfg, Route::UploadComplete, headers, deps.metrics)?;
    validate_path_segment("upload_id", upload_id)?;

    let lock = deps.locks.lock_for(upload_id);
    let _guard = lock.lock().await;
    let mut session = load_session(cfg, upload_id)?;

    match session.state {
        UploadState::Pending => {}
        UploadState::Aborted => {
            return Err(ApiError::InvalidArgument("upload is aborted".to_string()))
        }
        UploadState::Complete => {
            let object_id = session.object_id.clone();
            let object_version = session.object_version.clone().ok_or_else(|| {
                ApiError::Internal("missing object_version for complete upload".to_string())
            })?;
            if let Some(catalog) = deps.catalog {
                if !cfg.replication_peers.is_empty() {
                    if let Err(e) = catalog
                        .replication_enqueue_jobs(
                            &object_id,
                            &object_version,
                            &cfg.replication_peers,
                        )
                        .await
                    {
                        deps.metrics.inc_catalog_db_errors_total();
                        tracing::warn!("replication enqueue failed (ignored): {e}");
                    }
                }
            }
            let manifest_path =
                object_manifest_path(&cfg.manifests_root, &object_id, &object_version);
            let bytes = tokio::fs::read(&manifest_path)
                .await
                .map_err(|e| ApiError::Io(format!("failed to read manifest: {e}")))?;
            let manifest_url = format!(
                "/v1/objects/{}/versions/{}/manifest",
                object_id, object_version
            );
            let durability_state = if let Some(catalog) = deps.catalog {
                catalog
                    .get_version_durability_state(object_id.clone(), object_version.clone())
                    .await?
                    .unwrap_or_else(|| "local".to_string())
            } else {
                "local".to_string()
            };
            return Ok((
                axum::http::StatusCode::OK,
                CompleteUploadResponse {
                    object_id,
                    object_version,
                    manifest_url,
                    durability_state,
                },
                bytes,
            ));
        }
    }

    let durability = req.durability.unwrap_or(CompleteDurability::Local);
    let timeout_seconds = req.timeout_seconds.unwrap_or(30).clamp(1, 60 * 60);

    struct QuorumCompleteMetricsGuard<'a> {
        metrics: &'a Metrics,
        start: std::time::Instant,
        result: QuorumCompleteResult,
        waiting_started: bool,
    }

    impl<'a> QuorumCompleteMetricsGuard<'a> {
        fn new(metrics: &'a Metrics) -> Self {
            Self {
                metrics,
                start: std::time::Instant::now(),
                result: QuorumCompleteResult::Error,
                waiting_started: false,
            }
        }

        fn start_waiting(&mut self) {
            if self.waiting_started {
                return;
            }
            self.metrics.inc_quorum_waiting_current();
            self.waiting_started = true;
        }

        fn set_result(&mut self, result: QuorumCompleteResult) {
            self.result = result;
        }
    }

    impl Drop for QuorumCompleteMetricsGuard<'_> {
        fn drop(&mut self) {
            let elapsed_micros = self.start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.metrics.observe_quorum_complete_seconds(elapsed_micros);
            self.metrics.inc_quorum_complete_total(self.result);
            if self.waiting_started {
                self.metrics.dec_quorum_waiting_current();
            }
        }
    }

    let mut quorum_metrics = (durability == CompleteDurability::Quorum)
        .then(|| QuorumCompleteMetricsGuard::new(deps.metrics));

    if durability == CompleteDurability::Quorum {
        if cfg.replication_peers.is_empty() {
            return Err(ApiError::InvalidArgument(
                "durability=quorum requires replication_peers to be configured".to_string(),
            ));
        }
        if !cfg.catalog_enabled {
            return Err(ApiError::InvalidArgument(
                "durability=quorum requires catalog_enabled=true".to_string(),
            ));
        }
        if deps.catalog.is_none() {
            return Err(ApiError::Internal(
                "durability=quorum requires catalog to be available".to_string(),
            ));
        }
    }

    let gc_guard = deps.lifecycle.read_guard().await;

    if req.part_numbers.is_empty() {
        return Err(ApiError::InvalidArgument(
            "part_numbers must be non-empty".to_string(),
        ));
    }
    if !is_strictly_increasing(&req.part_numbers) {
        return Err(ApiError::InvalidArgument(
            "part_numbers must be strictly increasing".to_string(),
        ));
    }

    let final_tags = req.final_tags.unwrap_or_default();
    validate_map_keys("final_tags", final_tags.keys())?;

    let mut object_tags = session.object_tags.clone();
    for (k, v) in final_tags {
        object_tags.insert(k, v);
    }

    let mut entries = Vec::with_capacity(req.part_numbers.len());
    let mut parts_pb = Vec::with_capacity(req.part_numbers.len());

    let mut offset = 0_u64;
    for &part_number in &req.part_numbers {
        let part = session.parts.get(&part_number).ok_or_else(|| {
            ApiError::InvalidArgument(format!("missing uploaded part_number={part_number}"))
        })?;

        let blake3_bytes = decode_fixed_hex::<32>(&part.blake3_256_hex, "blake3")?;
        entries.push(ObjectVersionEntry {
            part_number,
            length: part.length,
            blake3_256: blake3_bytes,
        });

        let crc32c_bytes = decode_fixed_hex::<4>(&part.crc32c_be_hex, "crc32c")?;

        let hashes = vec![
            pbv1::HashDigest {
                alg: pbv1::HashAlgorithm::Blake3256 as i32,
                digest: blake3_bytes.to_vec(),
            },
            pbv1::HashDigest {
                alg: pbv1::HashAlgorithm::Crc32c as i32,
                digest: crc32c_bytes.to_vec(),
            },
        ];

        parts_pb.push(pbv1::PartMeta {
            part_number,
            offset,
            length: part.length,
            stored_length: part.stored_length,
            compression: part.compression,
            hashes,
            relative_path: String::new(),
            tags: Default::default(),
            extensions: Default::default(),
        });

        offset = offset.saturating_add(part.length);
    }

    if let Some(expected) = session.expected_length {
        if expected != offset {
            return Err(ApiError::Conflict(format!(
                "expected_length mismatch: expected {expected}, got {offset}"
            )));
        }
    }

    let object_version = compute_object_version(&entries);
    let object_version_hex = hex::encode(object_version);

    session.state = UploadState::Complete;
    session.updated_unix_ms = unix_ms_now();
    session.committed_unix_ms = Some(session.updated_unix_ms);
    session.object_version = Some(object_version_hex.clone());

    let manifest_pb = pbv1::ObjectManifest {
        manifest_version: "0.1.0".to_string(),
        object_id: session.object_id.clone(),
        object_length: offset,
        parts: parts_pb,
        upload_session: Some(pbv1::UploadSession {
            upload_id: session.upload_id.clone(),
            state: pbv1::UploadSessionState::Complete as i32,
            created_unix_ms: session.created_unix_ms,
            updated_unix_ms: session.updated_unix_ms,
            tags: Default::default(),
            extensions: Default::default(),
        }),
        commit: Some(pbv1::CommitMeta {
            commit_id: object_version_hex.clone(),
            committed_unix_ms: session.committed_unix_ms.unwrap_or(0),
        }),
        tags: object_tags,
        extensions: Default::default(),
    };

    let manifest_bytes = prost::Message::encode_to_vec(&manifest_pb);

    // Use core validator to match rules exactly (protobuf is identical).
    let core_manifest = omnisstream::Manifest::from_pb_bytes(&manifest_bytes)
        .map_err(|e| ApiError::Internal(format!("manifest decode failed: {e}")))?;
    core_manifest
        .validate_basic()
        .map_err(|e| ApiError::Conflict(format!("manifest validation failed: {e}")))?;

    // Persist finalized upload manifest for crash recovery.
    let session_dir = session_dir(cfg, upload_id);
    atomic_write_bytes(&session_dir.join("manifest.pb"), &manifest_bytes)
        .map_err(|e| ApiError::Io(format!("failed to write upload manifest: {e}")))?;
    save_session(&session_dir, &session)?;

    // Atomic finalize under objects/.
    let manifest_path =
        object_manifest_path(&cfg.manifests_root, &session.object_id, &object_version_hex);
    atomic_write_bytes(&manifest_path, &manifest_bytes)
        .map_err(|e| ApiError::Io(format!("failed to write object manifest: {e}")))?;
    let latest_path = object_latest_path(&cfg.manifests_root, &session.object_id);
    atomic_write_string(&latest_path, &object_version_hex)
        .map_err(|e| ApiError::Io(format!("failed to update latest: {e}")))?;

    if let Some(catalog) = deps.catalog {
        let initial_durability_state = match durability {
            CompleteDurability::Local => "local",
            CompleteDurability::Quorum => "quorum_pending",
        };

        if let Err(e) = catalog
            .upsert_after_complete(
                cfg,
                &session.object_id,
                &object_version_hex,
                initial_durability_state,
                manifest_bytes.clone(),
                manifest_path.clone(),
            )
            .await
        {
            deps.metrics.inc_catalog_db_errors_total();
            tracing::warn!("catalog update failed (ignored): {e}");
        }

        if !cfg.replication_peers.is_empty() {
            if let Err(e) = catalog
                .replication_enqueue_jobs(
                    &session.object_id,
                    &object_version_hex,
                    &cfg.replication_peers,
                )
                .await
            {
                deps.metrics.inc_catalog_db_errors_total();
                tracing::warn!("replication enqueue failed (ignored): {e}");
            }
        }
    }

    deps.metrics.inc_uploads_completed();

    drop(gc_guard);

    let mut status = axum::http::StatusCode::OK;
    let mut durability_state = match durability {
        CompleteDurability::Local => "local".to_string(),
        CompleteDurability::Quorum => "quorum_pending".to_string(),
    };

    if durability == CompleteDurability::Quorum {
        let required_peers = quorum_required_peers(cfg);
        validate_quorum_required_peers(cfg, &required_peers)?;
        let catalog = deps
            .catalog
            .ok_or_else(|| ApiError::Internal("catalog unavailable".to_string()))?;

        if let Some(metrics) = quorum_metrics.as_mut() {
            metrics.start_waiting();
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_seconds);
        loop {
            if quorum_fully_acked(
                catalog,
                &session.object_id,
                &object_version_hex,
                &required_peers,
            )
            .await?
            {
                catalog
                    .mark_version_durable(session.object_id.clone(), object_version_hex.clone())
                    .await?;
                durability_state = "durable".to_string();
                if let Some(metrics) = quorum_metrics.as_mut() {
                    metrics.set_result(QuorumCompleteResult::Ok);
                }
                break;
            }

            if std::time::Instant::now() >= deadline {
                status = axum::http::StatusCode::ACCEPTED;
                if let Some(metrics) = quorum_metrics.as_mut() {
                    metrics.set_result(QuorumCompleteResult::Timeout);
                }
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    Ok((
        status,
        CompleteUploadResponse {
            object_id: session.object_id.clone(),
            object_version: object_version_hex.clone(),
            manifest_url: format!(
                "/v1/objects/{}/versions/{}/manifest",
                session.object_id, object_version_hex
            ),
            durability_state,
        },
        manifest_bytes,
    ))
}

fn quorum_required_peers(cfg: &ServiceConfig) -> Vec<String> {
    if !cfg.retention_required_peers.is_empty() {
        return cfg.retention_required_peers.clone();
    }
    cfg.replication_peers
        .iter()
        .map(|p| p.peer_id.clone())
        .collect()
}

fn validate_quorum_required_peers(
    cfg: &ServiceConfig,
    required_peers: &[String],
) -> Result<(), ApiError> {
    if required_peers.is_empty() {
        return Err(ApiError::InvalidArgument(
            "durability=quorum requires at least one peer".to_string(),
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for p in required_peers {
        let p = p.trim();
        if p.is_empty() {
            return Err(ApiError::InvalidArgument(
                "durability=quorum required peers must be non-empty".to_string(),
            ));
        }
        if !seen.insert(p.to_string()) {
            return Err(ApiError::InvalidArgument(format!(
                "durability=quorum required peers contains duplicate: {p}"
            )));
        }
    }

    let configured: std::collections::BTreeSet<&str> = cfg
        .replication_peers
        .iter()
        .map(|p| p.peer_id.as_str())
        .collect();
    for p in required_peers {
        if !configured.contains(p.as_str()) {
            return Err(ApiError::InvalidArgument(format!(
                "durability=quorum requires peer_id={p}, but it is not configured in replication_peers"
            )));
        }
    }
    Ok(())
}

async fn quorum_fully_acked(
    catalog: &Catalog,
    object_id: &str,
    version: &str,
    required_peers: &[String],
) -> Result<bool, ApiError> {
    let acks = catalog
        .replication_get_acks_for_version(object_id.to_string(), version.to_string())
        .await?;
    Ok(required_peers.iter().all(|peer_id| {
        acks.iter()
            .any(|ack| ack.peer_id.as_str() == peer_id.as_str())
    }))
}

fn uploads_root(manifests_root: &Path) -> PathBuf {
    manifests_root.join("uploads")
}

fn session_dir(cfg: &ServiceConfig, upload_id: &str) -> PathBuf {
    uploads_root(&cfg.manifests_root).join(upload_id)
}

fn session_path(cfg: &ServiceConfig, upload_id: &str) -> PathBuf {
    session_dir(cfg, upload_id).join("session.json")
}

fn save_session(dir: &Path, session: &SessionFile) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(session)
        .map_err(|e| ApiError::Internal(format!("failed to encode session.json: {e}")))?;
    atomic_write_bytes(&dir.join("session.json"), &bytes)
        .map_err(|e| ApiError::Io(format!("failed to write session.json: {e}")))?;
    Ok(())
}

fn load_session(cfg: &ServiceConfig, upload_id: &str) -> Result<SessionFile, ApiError> {
    let path = session_path(cfg, upload_id);
    let Some(s) = read_to_string_if_exists(&path)
        .map_err(|e| ApiError::Io(format!("failed to read session.json: {e}")))?
    else {
        return Err(ApiError::NotFound("upload session not found".to_string()));
    };
    let mut session: SessionFile = serde_json::from_str(&s)
        .map_err(|e| ApiError::Internal(format!("failed to parse session.json: {e}")))?;
    recover_session_state(cfg, upload_id, &mut session)?;
    Ok(session)
}

fn recover_session_state(
    cfg: &ServiceConfig,
    upload_id: &str,
    session: &mut SessionFile,
) -> Result<(), ApiError> {
    let dir = session_dir(cfg, upload_id);
    let manifest_path = dir.join("manifest.pb");

    if manifest_path.is_file() {
        if session.state != UploadState::Complete {
            session.state = UploadState::Complete;
            save_session(&dir, session)?;
        }
        return Ok(());
    }

    // Stray tmp file cleanup.
    let tmp_path = crate::fs_util::tmp_path_for_final(&manifest_path);
    if tmp_path.is_file() {
        let _ = std::fs::remove_file(tmp_path);
    }
    Ok(())
}

fn to_status(session: SessionFile) -> UploadStatusResponse {
    let parts = session
        .parts
        .iter()
        .map(|(k, v)| {
            (
                *k,
                UploadedPartStatus {
                    blake3_256_hex: v.blake3_256_hex.clone(),
                    crc32c_be_hex: v.crc32c_be_hex.clone(),
                    length: v.length,
                    stored_length: v.stored_length,
                },
            )
        })
        .collect();

    UploadStatusResponse {
        upload_id: session.upload_id,
        object_id: session.object_id,
        state: match session.state {
            UploadState::Pending => "pending",
            UploadState::Complete => "complete",
            UploadState::Aborted => "aborted",
        }
        .to_string(),
        created_unix_ms: session.created_unix_ms,
        updated_unix_ms: session.updated_unix_ms,
        part_size: session.part_size,
        expected_length: session.expected_length,
        object_tags: session.object_tags,
        parts,
        object_version: session.object_version,
    }
}

async fn count_pending_uploads(uploads_root: &Path) -> Result<usize, ApiError> {
    let root = uploads_root.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<usize, ApiError> {
        let mut count = 0_usize;
        let Ok(rd) = std::fs::read_dir(&root) else {
            return Ok(0);
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let session_path = path.join("session.json");
            let Ok(text) = std::fs::read_to_string(&session_path) else {
                continue;
            };
            let Ok(session) = serde_json::from_str::<SessionFile>(&text) else {
                continue;
            };
            if session.state == UploadState::Pending {
                count += 1;
            }
        }
        Ok(count)
    })
    .await
    .map_err(|_| ApiError::Internal("count_pending_uploads task panicked".to_string()))?
}

fn unix_ms_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(0)
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

fn object_manifest_path(root: &Path, object_id: &str, version: &str) -> PathBuf {
    root.join("objects")
        .join(object_id)
        .join("versions")
        .join(version)
        .join("manifest.pb")
}

fn object_latest_path(root: &Path, object_id: &str) -> PathBuf {
    root.join("objects").join(object_id).join("latest")
}

#[derive(Clone, Copy, Debug)]
struct ObjectVersionEntry {
    part_number: u32,
    length: u64,
    blake3_256: [u8; 32],
}

fn compute_object_version(entries: &[ObjectVersionEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"omnisstream.object_version.v0\n");
    for e in entries {
        hasher.update(&e.part_number.to_be_bytes());
        hasher.update(&e.length.to_be_bytes());
        hasher.update(&e.blake3_256);
    }
    *hasher.finalize().as_bytes()
}

fn decode_fixed_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N], ApiError> {
    let bytes = hex::decode(s).map_err(|_| ApiError::Internal(format!("invalid {label} hex")))?;
    if bytes.len() != N {
        return Err(ApiError::Internal(format!("invalid {label} length")));
    }
    let mut out = [0_u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn is_strictly_increasing(v: &[u32]) -> bool {
    let mut prev = None;
    for &n in v {
        if n == 0 {
            return false;
        }
        if let Some(p) = prev {
            if n <= p {
                return false;
            }
        }
        prev = Some(n);
    }
    true
}

fn validate_path_segment(label: &str, s: &str) -> Result<(), ApiError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(ApiError::InvalidArgument(format!(
            "{label} must be non-empty"
        )));
    }
    if s.len() > 256 {
        return Err(ApiError::InvalidArgument(format!("{label} too long")));
    }
    if s == "." || s == ".." {
        return Err(ApiError::InvalidArgument(format!("{label} is invalid")));
    }
    if s.contains('/') || s.contains('\\') || s.contains('\0') {
        return Err(ApiError::InvalidArgument(format!(
            "{label} must not contain path separators"
        )));
    }
    Ok(())
}

fn validate_map_keys<'a, I>(location: &'static str, keys: I) -> Result<(), ApiError>
where
    I: IntoIterator<Item = &'a String>,
{
    for key in keys {
        if !is_valid_map_key(key) {
            return Err(ApiError::InvalidArgument(format!(
                "invalid tag key ({location}): {key:?}"
            )));
        }
    }
    Ok(())
}

fn is_valid_map_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 || !key.is_ascii() {
        return false;
    }

    let mut iter = key.as_bytes().iter().copied();
    let Some(first) = iter.next() else {
        return false;
    };
    if !is_ascii_alnum(first) {
        return false;
    }

    for b in iter {
        if is_ascii_alnum(b) || b == b'_' || b == b'.' || b == b'-' {
            continue;
        }
        return false;
    }
    true
}

fn is_ascii_alnum(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}
