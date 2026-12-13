use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use prost::Message as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::catalog::Catalog;
use crate::error::ApiError;
use crate::metrics::Metrics;
use crate::pb::omnisstream::v1 as pbv1;
use crate::RetentionMode;
use crate::ServiceConfig;

const PARTS_TMP_DIR: &str = "_tmp";
const PARTS_TRASH_DIR: &str = "_trash";

pub(crate) struct Lifecycle {
    gc_lock: Arc<RwLock<()>>,
    parts_bytes_current: AtomicU64,
    // Reservations and committed files share one quota counter. A commit
    // changes their classification without opening a gap for another writer.
    parts_bytes_charged: AtomicU64,
    gc_state: Mutex<GcState>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct GcStatusResponse {
    pub running: bool,
    pub last_start_unix_ms: Option<i64>,
    pub last_end_unix_ms: Option<i64>,
    pub last_marked_digests: u64,
    pub last_swept_files: u64,
    pub last_deleted_files: u64,
    pub last_deleted_bytes: u64,
    pub last_error: Option<String>,
    pub parts_bytes_current: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ExpireUploadsResponse {
    pub expired_uploads: u64,
    pub cleaned_aborted_uploads: u64,
    pub cleaned_tmp_files: u64,
}

#[derive(Clone, Debug, Default)]
struct GcState {
    running: bool,
    last_start_unix_ms: Option<i64>,
    last_end_unix_ms: Option<i64>,
    last_marked_digests: u64,
    last_swept_files: u64,
    last_deleted_files: u64,
    last_deleted_bytes: u64,
    last_error: Option<String>,
}

impl Lifecycle {
    pub(crate) fn new(initial_parts_bytes: u64) -> Self {
        Self {
            gc_lock: Arc::new(RwLock::new(())),
            parts_bytes_current: AtomicU64::new(initial_parts_bytes),
            parts_bytes_charged: AtomicU64::new(initial_parts_bytes),
            gc_state: Mutex::new(GcState::default()),
        }
    }

    pub(crate) fn parts_bytes_current(&self) -> u64 {
        self.parts_bytes_current.load(Ordering::Relaxed)
    }

    pub(crate) fn sub_parts_bytes(&self, delta: u64) -> u64 {
        self.parts_bytes_charged.fetch_sub(delta, Ordering::Relaxed);
        self.parts_bytes_current.fetch_sub(delta, Ordering::Relaxed) - delta
    }

    pub(crate) fn try_reserve_parts_bytes(&self, delta: u64, hard_limit: Option<u64>) -> bool {
        if delta == 0 {
            return true;
        }

        let mut charged = self.parts_bytes_charged.load(Ordering::Relaxed);
        loop {
            let Some(next) = charged.checked_add(delta) else {
                return false;
            };
            if hard_limit.is_some_and(|hard| next > hard) {
                return false;
            }
            match self.parts_bytes_charged.compare_exchange_weak(
                charged,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => charged = actual,
            }
        }
    }

    pub(crate) fn release_reserved_parts_bytes(&self, delta: u64) {
        if delta > 0 {
            self.parts_bytes_charged.fetch_sub(delta, Ordering::Relaxed);
        }
    }

    pub(crate) fn commit_reserved_to_current(&self, delta: u64) -> u64 {
        self.parts_bytes_current.fetch_add(delta, Ordering::Relaxed) + delta
    }

    pub(crate) async fn read_guard(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.gc_lock.read().await
    }

    pub(crate) async fn recount_parts(
        &self,
        cfg: &ServiceConfig,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        let _guard = self.gc_lock.write().await;
        self.recount_parts_locked(cfg, metrics).await
    }

    // All callers hold the exclusive GC lock so writers have finished.
    async fn recount_parts_locked(
        &self,
        cfg: &ServiceConfig,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        let usage = refresh_parts_bytes(&cfg.parts_root).await?;
        self.parts_bytes_charged.store(usage, Ordering::Relaxed);
        self.parts_bytes_current.store(usage, Ordering::Relaxed);
        metrics.set_parts_bytes_current(usage);
        metrics
            .set_parts_soft_exceeded(cfg.parts_soft_limit_bytes.is_some_and(|soft| usage >= soft));
        Ok(())
    }

    pub(crate) async fn status(&self) -> GcStatusResponse {
        let state = self.gc_state.lock().await.clone();
        GcStatusResponse {
            running: state.running,
            last_start_unix_ms: state.last_start_unix_ms,
            last_end_unix_ms: state.last_end_unix_ms,
            last_marked_digests: state.last_marked_digests,
            last_swept_files: state.last_swept_files,
            last_deleted_files: state.last_deleted_files,
            last_deleted_bytes: state.last_deleted_bytes,
            last_error: state.last_error,
            parts_bytes_current: self.parts_bytes_current(),
        }
    }

    pub(crate) async fn start_gc(
        self: Arc<Self>,
        cfg: ServiceConfig,
        metrics: Arc<Metrics>,
        catalog: Option<Arc<Catalog>>,
    ) -> Result<(), ApiError> {
        let now = unix_ms_now();
        {
            let mut state = self.gc_state.lock().await;
            if state.running {
                return Err(ApiError::Conflict("GC is already running".to_string()));
            }
            state.running = true;
            state.last_start_unix_ms = Some(now);
            state.last_end_unix_ms = None;
            state.last_error = None;
            state.last_marked_digests = 0;
            state.last_swept_files = 0;
            state.last_deleted_files = 0;
            state.last_deleted_bytes = 0;
        }

        tokio::spawn(async move {
            let result = self.run_gc(&cfg, &metrics, catalog.as_deref()).await;
            let end = unix_ms_now();

            match &result {
                Ok(()) => metrics.inc_gc_run_success(),
                Err(_) => metrics.inc_gc_run_failure(),
            }

            let mut state = self.gc_state.lock().await;
            state.running = false;
            state.last_end_unix_ms = Some(end);
            if let Err(e) = result {
                state.last_error = Some(e.to_string());
            }
        });

        Ok(())
    }

    pub(crate) async fn expire_uploads(
        &self,
        cfg: &ServiceConfig,
        metrics: &Metrics,
    ) -> Result<ExpireUploadsResponse, ApiError> {
        let _guard = self.gc_lock.write().await;

        let uploads_root = cfg.manifests_root.join("uploads");
        let now = unix_ms_now();
        let ttl_ms: i64 = (cfg.uploads_ttl_seconds as i64).saturating_mul(1000);

        let mut expired = 0_u64;
        let mut cleaned_aborted = 0_u64;

        if uploads_root.is_dir() {
            let mut rd = tokio::fs::read_dir(&uploads_root)
                .await
                .map_err(|e| ApiError::Io(format!("failed to read uploads dir: {e}")))?;

            while let Some(entry) = rd
                .next_entry()
                .await
                .map_err(|e| ApiError::Io(format!("failed to list uploads dir: {e}")))?
            {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.starts_with('_'))
                    .unwrap_or(false)
                {
                    continue;
                }

                let Some(session) = load_upload_session_minimal(&path).await? else {
                    continue;
                };

                let should_remove = match session.state {
                    UploadState::Aborted => {
                        cleaned_aborted += 1;
                        true
                    }
                    UploadState::Pending => {
                        if now.saturating_sub(session.updated_unix_ms) > ttl_ms {
                            expired += 1;
                            true
                        } else {
                            false
                        }
                    }
                    UploadState::Complete => false,
                };

                if should_remove {
                    remove_upload_dir(&uploads_root, &path).await?;
                }
            }
        }

        let cleaned_tmp = clean_old_tmp_files(&cfg.parts_root, cfg.tmp_file_ttl_seconds).await?;
        if cleaned_tmp > 0 {
            self.recount_parts_locked(cfg, metrics).await?;
        }
        if expired > 0 {
            metrics.add_uploads_expired_total(expired);
        }

        Ok(ExpireUploadsResponse {
            expired_uploads: expired,
            cleaned_aborted_uploads: cleaned_aborted,
            cleaned_tmp_files: cleaned_tmp,
        })
    }

    async fn run_gc(
        &self,
        cfg: &ServiceConfig,
        metrics: &Metrics,
        catalog: Option<&Catalog>,
    ) -> Result<(), ApiError> {
        let _guard = self.gc_lock.write().await;

        let _ = clean_old_tmp_files(&cfg.parts_root, cfg.tmp_file_ttl_seconds).await?;
        self.recount_parts_locked(cfg, metrics).await?;
        metrics.set_parts_limits(cfg.parts_soft_limit_bytes, cfg.parts_hard_limit_bytes);

        apply_retention(cfg, catalog).await?;

        let live = collect_live_digests(cfg).await?;
        metrics.set_gc_marked_parts(live.len() as u64);
        {
            let mut state = self.gc_state.lock().await;
            state.last_marked_digests = live.len() as u64;
        }

        let (swept_files, swept_bytes) = sweep_parts(cfg, &live).await?;
        metrics.set_gc_swept_parts(swept_files);
        if swept_bytes > 0 {
            metrics.add_gc_swept_bytes_total(swept_bytes);
        }
        {
            let mut state = self.gc_state.lock().await;
            state.last_swept_files = swept_files;
        }

        let (deleted_files, deleted_bytes) = delete_trash(cfg).await?;
        if deleted_bytes > 0 {
            let new_bytes = self.sub_parts_bytes(deleted_bytes);
            metrics.set_parts_bytes_current(new_bytes);
            metrics.set_parts_soft_exceeded(
                cfg.parts_soft_limit_bytes
                    .is_some_and(|soft| new_bytes >= soft),
            );
        }

        {
            let mut state = self.gc_state.lock().await;
            state.last_deleted_files = deleted_files;
            state.last_deleted_bytes = deleted_bytes;
        }

        Ok(())
    }
}

async fn apply_retention(cfg: &ServiceConfig, catalog: Option<&Catalog>) -> Result<u64, ApiError> {
    if matches!(cfg.retention_mode, RetentionMode::Disabled) {
        return Ok(0);
    }

    if matches!(cfg.retention_mode, RetentionMode::AckGated) && catalog.is_none() {
        return Err(ApiError::Internal(
            "ack_gated retention requires sqlite database".to_string(),
        ));
    }

    let objects_root = cfg.manifests_root.join("objects");
    if !objects_root.is_dir() {
        return Ok(0);
    }

    let trash_root = objects_root.join("_trash");
    let _ = tokio::fs::create_dir_all(&trash_root).await;

    let now = unix_ms_now();
    let min_age_ms: i64 = (cfg.retention_min_seconds as i64).saturating_mul(1000);

    let mut deleted = 0_u64;

    let mut rd = tokio::fs::read_dir(&objects_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read objects dir: {e}")))?;
    while let Some(obj_entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list objects dir: {e}")))?
    {
        let obj_dir = obj_entry.path();
        if !obj_dir.is_dir() {
            continue;
        }

        let Some(object_id) = obj_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
        else {
            continue;
        };
        if object_id.starts_with('_') {
            continue;
        }

        let versions_dir = obj_dir.join("versions");
        if !versions_dir.is_dir() {
            continue;
        }

        let latest_version = match read_latest_version(&obj_dir, &versions_dir).await? {
            Some(v) => v,
            None => continue,
        };

        let mut vrd = tokio::fs::read_dir(&versions_dir)
            .await
            .map_err(|e| ApiError::Io(format!("failed to read versions dir: {e}")))?;
        while let Some(ver_entry) = vrd
            .next_entry()
            .await
            .map_err(|e| ApiError::Io(format!("failed to list versions dir: {e}")))?
        {
            let ver_dir = ver_entry.path();
            if !ver_dir.is_dir() {
                continue;
            }

            let Some(version) = ver_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let version = version.trim().to_ascii_lowercase();
            if version == latest_version {
                continue;
            }
            if version.starts_with('_') {
                continue;
            }
            if !is_hex_64(&version) {
                continue;
            }

            let manifest_path = ver_dir.join("manifest.pb");
            if !manifest_path.is_file() {
                continue;
            }

            let bytes = tokio::fs::read(&manifest_path).await.map_err(|e| {
                ApiError::Io(format!(
                    "failed to read manifest {}: {e}",
                    manifest_path.display()
                ))
            })?;
            let manifest = pbv1::ObjectManifest::decode(bytes.as_slice()).map_err(|e| {
                ApiError::Internal(format!(
                    "failed to decode manifest protobuf {}: {e}",
                    manifest_path.display()
                ))
            })?;
            let committed_unix_ms = manifest
                .commit
                .as_ref()
                .map(|c| c.committed_unix_ms)
                .unwrap_or(0);
            let age_ms = now.saturating_sub(committed_unix_ms);
            if age_ms < min_age_ms {
                continue;
            }

            if matches!(cfg.retention_mode, RetentionMode::AckGated) {
                let Some(catalog) = catalog else {
                    continue;
                };
                if !cfg.retention_required_peers.is_empty() {
                    let acks = catalog
                        .replication_get_acks_for_version(object_id.clone(), version.clone())
                        .await?;
                    let fully_acked = cfg.retention_required_peers.iter().all(|peer_id| {
                        acks.iter()
                            .any(|ack| ack.peer_id.as_str() == peer_id.as_str())
                    });
                    if !fully_acked {
                        continue;
                    }
                }
            }

            let dest = trash_root.join(&object_id).join(&version);
            if let Some(parent) = dest.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }

            match tokio::fs::rename(&ver_dir, &dest).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = tokio::fs::remove_dir_all(&dest).await;
                    tokio::fs::rename(&ver_dir, &dest).await.map_err(|e| {
                        ApiError::Io(format!(
                            "failed to move version to trash ({}): {e}",
                            ver_dir.display()
                        ))
                    })?;
                }
                Err(e) => {
                    return Err(ApiError::Io(format!(
                        "failed to move version to trash ({}): {e}",
                        ver_dir.display()
                    )));
                }
            }

            // Best-effort delete of trashed version directory (safe if it persists across crashes).
            let _ = tokio::fs::remove_dir_all(&dest).await;

            if let Some(catalog) = catalog {
                if let Err(e) = catalog.delete_version(&object_id, &version).await {
                    tracing::warn!("catalog delete_version failed (ignored): {e}");
                }
            }

            deleted += 1;
        }
    }

    Ok(deleted)
}

async fn read_latest_version(
    object_dir: &Path,
    versions_dir: &Path,
) -> Result<Option<String>, ApiError> {
    let latest_path = object_dir.join("latest");
    if let Ok(s) = tokio::fs::read_to_string(&latest_path).await {
        let v = s.trim().to_ascii_lowercase();
        if is_hex_64(&v) {
            return Ok(Some(v));
        }
    }

    let mut best: Option<String> = None;
    let mut rd = tokio::fs::read_dir(versions_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read versions dir: {e}")))?;

    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list versions dir: {e}")))?
    {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let v = name.trim().to_ascii_lowercase();
        if !is_hex_64(&v) {
            continue;
        }

        let is_better = match &best {
            None => true,
            Some(b) => v > *b,
        };
        if is_better {
            best = Some(v);
        }
    }

    Ok(best)
}

async fn remove_upload_dir(uploads_root: &Path, dir: &Path) -> Result<(), ApiError> {
    let trash_root = uploads_root.join(PARTS_TRASH_DIR);
    let _ = tokio::fs::create_dir_all(&trash_root).await;
    let name = dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let dest = trash_root.join(name);
    if tokio::fs::rename(dir, &dest).await.is_ok() {
        tokio::fs::remove_dir_all(&dest)
            .await
            .map_err(|e| ApiError::Io(format!("failed to remove expired upload: {e}")))?;
        return Ok(());
    }

    tokio::fs::remove_dir_all(dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to remove expired upload: {e}")))?;
    Ok(())
}

async fn refresh_parts_bytes(parts_root: &Path) -> Result<u64, ApiError> {
    let root = parts_root.to_path_buf();
    tokio::task::spawn_blocking(move || scan_dir_bytes(&root))
        .await
        .map_err(|_| ApiError::Internal("parts usage scan panicked".to_string()))?
        .map_err(|e| ApiError::Io(format!("failed to scan parts bytes: {e}")))
}

fn scan_dir_bytes(root: &Path) -> io::Result<u64> {
    let mut sum = 0_u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if meta.is_file() {
                sum = sum.saturating_add(meta.len());
            }
        }
    }
    Ok(sum)
}

pub(crate) fn scan_parts_bytes_sync(parts_root: &Path) -> io::Result<u64> {
    scan_dir_bytes(parts_root)
}

async fn collect_live_digests(cfg: &ServiceConfig) -> Result<HashSet<String>, ApiError> {
    let mut live = HashSet::new();

    // Committed manifests.
    let objects_root = cfg.manifests_root.join("objects");
    if objects_root.is_dir() {
        let mut rd = tokio::fs::read_dir(&objects_root)
            .await
            .map_err(|e| ApiError::Io(format!("failed to read objects dir: {e}")))?;
        while let Some(obj_entry) = rd
            .next_entry()
            .await
            .map_err(|e| ApiError::Io(format!("failed to list objects dir: {e}")))?
        {
            let obj_dir = obj_entry.path();
            if !obj_dir.is_dir() {
                continue;
            }
            let versions_dir = obj_dir.join("versions");
            if !versions_dir.is_dir() {
                continue;
            }

            let mut vrd = tokio::fs::read_dir(&versions_dir)
                .await
                .map_err(|e| ApiError::Io(format!("failed to read versions dir: {e}")))?;
            while let Some(ver_entry) = vrd
                .next_entry()
                .await
                .map_err(|e| ApiError::Io(format!("failed to list versions dir: {e}")))?
            {
                let ver_dir = ver_entry.path();
                if !ver_dir.is_dir() {
                    continue;
                }
                let manifest_path = ver_dir.join("manifest.pb");
                if !manifest_path.is_file() {
                    continue;
                }
                let bytes = tokio::fs::read(&manifest_path).await.map_err(|e| {
                    ApiError::Io(format!(
                        "failed to read manifest {}: {e}",
                        manifest_path.display()
                    ))
                })?;
                let manifest = pbv1::ObjectManifest::decode(bytes.as_slice()).map_err(|e| {
                    ApiError::Internal(format!(
                        "failed to decode manifest protobuf {}: {e}",
                        manifest_path.display()
                    ))
                })?;
                mark_manifest_digests(&mut live, &manifest)?;
            }
        }
    }

    // In-flight uploads.
    let uploads_root = cfg.manifests_root.join("uploads");
    if uploads_root.is_dir() {
        let mut rd = tokio::fs::read_dir(&uploads_root)
            .await
            .map_err(|e| ApiError::Io(format!("failed to read uploads dir: {e}")))?;
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| ApiError::Io(format!("failed to list uploads dir: {e}")))?
        {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            if dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.starts_with('_'))
                .unwrap_or(false)
            {
                continue;
            }

            let Some(session) = load_upload_session_minimal(&dir).await? else {
                continue;
            };
            if session.state != UploadState::Pending {
                continue;
            }
            for part in session.parts.values() {
                if is_hex_64(&part.blake3_256_hex) {
                    live.insert(part.blake3_256_hex.to_ascii_lowercase());
                }
            }
        }
    }

    Ok(live)
}

fn mark_manifest_digests(
    live: &mut HashSet<String>,
    m: &pbv1::ObjectManifest,
) -> Result<(), ApiError> {
    for part in &m.parts {
        if !part.relative_path.is_empty() {
            continue;
        }

        let Some(digest) = part
            .hashes
            .iter()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .map(|h| h.digest.as_slice())
        else {
            continue;
        };
        if digest.len() != 32 {
            continue;
        }
        live.insert(hex::encode(digest));
    }
    Ok(())
}

async fn sweep_parts(cfg: &ServiceConfig, live: &HashSet<String>) -> Result<(u64, u64), ApiError> {
    let mut swept = 0_u64;
    let mut swept_bytes = 0_u64;

    let trash_root = cfg.parts_root.join(PARTS_TRASH_DIR);
    tokio::fs::create_dir_all(&trash_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create trash dir: {e}")))?;

    let mut stack = vec![cfg.parts_root.clone()];
    while let Some(dir) = stack.pop() {
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| ApiError::Io(format!("failed to list parts dir {}: {e}", dir.display())))?
        {
            let path = entry.path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if path.is_dir() {
                if name == PARTS_TMP_DIR || name == PARTS_TRASH_DIR {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !path.is_file() {
                continue;
            }
            if !is_hex_64(name) {
                continue;
            }

            let digest_hex = name.to_ascii_lowercase();
            if live.contains(&digest_hex) {
                continue;
            }

            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|e| ApiError::Io(format!("failed to stat {}: {e}", path.display())))?;
            let len = meta.len();

            let dest = trash_path(&trash_root, &digest_hex);
            if let Some(parent) = dest.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }

            match tokio::fs::rename(&path, &dest).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
                Err(e) => {
                    return Err(ApiError::Io(format!(
                        "failed to move part to trash ({}): {e}",
                        path.display()
                    )));
                }
            }

            swept += 1;
            swept_bytes = swept_bytes.saturating_add(len);
        }
    }

    Ok((swept, swept_bytes))
}

async fn delete_trash(cfg: &ServiceConfig) -> Result<(u64, u64), ApiError> {
    let trash_root = cfg.parts_root.join(PARTS_TRASH_DIR);
    if !trash_root.is_dir() {
        return Ok((0, 0));
    }

    let delay = std::time::Duration::from_secs_f64(1.0 / (cfg.gc_delete_files_per_second as f64));

    let mut deleted_files = 0_u64;
    let mut deleted_bytes = 0_u64;

    let mut stack = vec![trash_root.clone()];
    while let Some(dir) = stack.pop() {
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| ApiError::Io(format!("failed to list trash dir {}: {e}", dir.display())))?
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if !path.is_file() {
                continue;
            }

            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|e| ApiError::Io(format!("failed to stat {}: {e}", path.display())))?;
            let len = meta.len();

            tokio::fs::remove_file(&path)
                .await
                .map_err(|e| ApiError::Io(format!("failed to delete trash file: {e}")))?;
            deleted_files += 1;
            deleted_bytes = deleted_bytes.saturating_add(len);

            if delay.as_nanos() > 0 {
                tokio::time::sleep(delay).await;
            }
        }
    }

    Ok((deleted_files, deleted_bytes))
}

fn trash_path(trash_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    trash_root.join(p1).join(p2).join(digest_hex)
}

async fn clean_old_tmp_files(parts_root: &Path, ttl_seconds: u64) -> Result<u64, ApiError> {
    let tmp_root = parts_root.join(PARTS_TMP_DIR);
    if !tmp_root.is_dir() {
        return Ok(0);
    }
    let ttl = std::time::Duration::from_secs(ttl_seconds);

    let mut removed = 0_u64;
    let mut rd = tokio::fs::read_dir(&tmp_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read tmp dir: {e}")))?;
    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list tmp dir: {e}")))?
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let meta = tokio::fs::metadata(&path)
            .await
            .map_err(|e| ApiError::Io(format!("failed to stat tmp file: {e}")))?;
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = modified.elapsed() else {
            continue;
        };
        if age < ttl {
            continue;
        }
        if tokio::fs::remove_file(&path).await.is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum UploadState {
    Pending,
    Complete,
    Aborted,
}

#[derive(Clone, Debug, Deserialize)]
struct UploadSessionMinimal {
    state: UploadState,
    updated_unix_ms: i64,
    parts: BTreeMap<u32, UploadPartMinimal>,
}

#[derive(Clone, Debug, Deserialize)]
struct UploadPartMinimal {
    blake3_256_hex: String,
}

async fn load_upload_session_minimal(dir: &Path) -> Result<Option<UploadSessionMinimal>, ApiError> {
    let path = dir.join("session.json");
    if !path.is_file() {
        return Ok(None);
    }

    let text = tokio::fs::read_to_string(&path)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read session.json: {e}")))?;
    let session = serde_json::from_str(&text)
        .map_err(|e| ApiError::Internal(format!("failed to parse session.json: {e}")))?;
    Ok(Some(session))
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.as_bytes().iter().all(|b| b.is_ascii_hexdigit())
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

#[cfg(test)]
mod quota_tests {
    use super::Lifecycle;
    use crate::parts_bytes::PartsBytesReservation;
    use std::sync::Barrier;

    #[test]
    fn commit_cannot_free_quota_for_a_racing_writer() {
        let lifecycle = Lifecycle::new(2);
        let mut in_flight = PartsBytesReservation::new(&lifecycle);
        assert!(in_flight.reserve(3, Some(5)));
        // The quota is full both before and after the commit. Every
        // interleaving with a competing reservation must reject that byte.
        let mut competing = PartsBytesReservation::new(&lifecycle);
        assert!(!competing.reserve(1, Some(5)));
        let ready = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                ready.wait();
                assert!(!competing.reserve(1, Some(5)));
            });
            ready.wait();
            assert_eq!(in_flight.commit_to_current(), 5);
        });
        drop(in_flight);
        let mut next = PartsBytesReservation::new(&lifecycle);
        assert!(!next.reserve(1, Some(5)));
        assert_eq!(lifecycle.sub_parts_bytes(2), 3);
        assert!(next.reserve(2, Some(5)));
        drop(next);
        let mut retry = PartsBytesReservation::new(&lifecycle);
        assert!(retry.reserve(2, Some(5)));
        assert_eq!(retry.commit_to_current(), 5);
    }

    #[test]
    fn quota_rejects_counter_overflow() {
        let lifecycle = Lifecycle::new(u64::MAX);
        let mut write = PartsBytesReservation::new(&lifecycle);
        assert!(!write.reserve(1, None));
        assert_eq!(lifecycle.parts_bytes_current(), u64::MAX);
    }
}
