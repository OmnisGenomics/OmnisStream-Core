use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use serde::Serialize;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::Mutex;

use crate::catalog::{Catalog, PartHealthRow};
use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::lifecycle::Lifecycle;
use crate::metrics::{Metrics, Route, ScrubHealResult, ScrubPartResult};
use crate::verify_cache::{FileFingerprint, VerifiedPartCache};
use crate::ServiceConfig;

const PARTS_TRASH_DIR: &str = "_trash";
const PARTS_TMP_DIR: &str = "_tmp";

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ScrubStatusResponse {
    pub enabled: bool,
    pub running: bool,
    pub last_start_unix_ms: Option<i64>,
    pub last_end_unix_ms: Option<i64>,
    pub last_error: Option<String>,
    pub cursor: String,
    pub bytes_verified_total: u64,
    pub last_run_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, Default)]
struct ScrubberState {
    running: bool,
    last_start_unix_ms: Option<i64>,
    last_end_unix_ms: Option<i64>,
    last_error: Option<String>,
}

pub(crate) struct Scrubber {
    state: Mutex<ScrubberState>,
}

impl Scrubber {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(ScrubberState::default()),
        }
    }

    pub(crate) async fn status(
        &self,
        cfg: &ServiceConfig,
        catalog: &Catalog,
    ) -> Result<ScrubStatusResponse, ApiError> {
        let state = self.state.lock().await.clone();
        let scrub_state = catalog.scrub_get_state().await?;
        Ok(ScrubStatusResponse {
            enabled: cfg.scrub_enabled,
            running: state.running,
            last_start_unix_ms: state.last_start_unix_ms,
            last_end_unix_ms: state.last_end_unix_ms,
            last_error: state.last_error,
            cursor: scrub_state.cursor,
            bytes_verified_total: scrub_state.bytes_verified_total,
            last_run_unix_ms: scrub_state.last_run_unix_ms,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_scrub(
        self: Arc<Self>,
        cfg: ServiceConfig,
        metrics: Arc<Metrics>,
        lifecycle: Arc<Lifecycle>,
        catalog: Arc<Catalog>,
        trusted_peer_clients: Arc<HashMap<String, reqwest::Client>>,
        verified_cache: Arc<VerifiedPartCache>,
        disk_io: DiskIo,
    ) -> Result<(), ApiError> {
        if !cfg.scrub_enabled {
            return Err(ApiError::InvalidArgument(
                "scrubber is disabled (set scrub_enabled=true)".to_string(),
            ));
        }

        let now = unix_ms_now();
        {
            let mut state = self.state.lock().await;
            if state.running {
                return Err(ApiError::Conflict("scrub is already running".to_string()));
            }
            state.running = true;
            state.last_start_unix_ms = Some(now);
            state.last_end_unix_ms = None;
            state.last_error = None;
        }

        tokio::spawn(async move {
            let start = Instant::now();
            let result = run_scrub(
                &cfg,
                metrics.as_ref(),
                lifecycle.as_ref(),
                catalog.as_ref(),
                trusted_peer_clients.as_ref(),
                verified_cache.as_ref(),
                &disk_io,
            )
            .await;

            let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            metrics.observe_scrub_seconds(elapsed_micros);

            let end = unix_ms_now();
            let mut state = self.state.lock().await;
            state.running = false;
            state.last_end_unix_ms = Some(end);
            if let Err(e) = result {
                state.last_error = Some(e.to_string());
            }
        });

        Ok(())
    }
}

async fn run_scrub(
    cfg: &ServiceConfig,
    metrics: &Metrics,
    lifecycle: &Lifecycle,
    catalog: &Catalog,
    trusted_peer_clients: &HashMap<String, reqwest::Client>,
    verified_cache: &VerifiedPartCache,
    disk_io: &DiskIo,
) -> Result<(), ApiError> {
    let now = unix_ms_now();
    let mut state = catalog.scrub_get_state().await?;

    let digests = list_part_digests(&cfg.parts_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to list parts: {e}")))?;
    if digests.is_empty() {
        state.last_run_unix_ms = Some(now);
        catalog.scrub_update_state(state).await?;
        return Ok(());
    }

    let start_idx = if state.cursor.is_empty() {
        0
    } else {
        match digests.binary_search(&state.cursor) {
            Ok(i) => i.saturating_add(1),
            Err(i) => i,
        }
    };

    let ttl_ms: i64 = (cfg.scrub_verify_ttl_seconds as i64).saturating_mul(1000);
    let max_bytes = if cfg.scrub_max_bytes_per_run == 0 {
        u64::MAX
    } else {
        cfg.scrub_max_bytes_per_run
    };

    let mut bytes_this_run = 0_u64;

    let ordered = digests.iter().cycle().skip(start_idx).take(digests.len());

    enum VerifyOutcome {
        NotFound,
        Skip,
        MetaError(io::Error),
        DigestError {
            meta_len: u64,
            error: ApiError,
        },
        Ok {
            meta: std::fs::Metadata,
            actual: [u8; 32],
        },
    }

    for digest_hex in ordered {
        if bytes_this_run >= max_bytes {
            break;
        }

        let eligible = match catalog.part_health_get(digest_hex.clone()).await? {
            None => true,
            Some(h) => match h.last_verified_unix_ms {
                None => true,
                Some(ts) => now.saturating_sub(ts) >= ttl_ms,
            },
        };

        if !eligible {
            state.cursor = digest_hex.clone();
            continue;
        }

        let expected = decode_digest(digest_hex)?;
        let path = part_path(&cfg.parts_root, digest_hex);

        let start_verify = Instant::now();
        let outcome = {
            let _gc_guard = lifecycle.read_guard().await;
            match tokio::fs::metadata(&path).await {
                Ok(meta) => {
                    if !meta.is_file() {
                        VerifyOutcome::Skip
                    } else {
                        match disk_io
                            .blake3_digest(&path, meta.len(), Route::AdminScrubRun)
                            .await
                        {
                            Ok(actual) => VerifyOutcome::Ok { meta, actual },
                            Err(e) => VerifyOutcome::DigestError {
                                meta_len: meta.len(),
                                error: e,
                            },
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => VerifyOutcome::NotFound,
                Err(e) => VerifyOutcome::MetaError(e),
            }
        };

        let elapsed = start_verify.elapsed();

        let (meta, actual) = match outcome {
            VerifyOutcome::NotFound | VerifyOutcome::Skip => {
                state.cursor = digest_hex.clone();
                continue;
            }
            VerifyOutcome::MetaError(e) => {
                metrics.inc_scrub_verified_parts_total(ScrubPartResult::IoError);
                verified_cache.invalidate(digest_hex);

                catalog
                    .part_health_upsert(PartHealthRow {
                        digest: digest_hex.clone(),
                        size: 0,
                        last_verified_unix_ms: Some(now),
                        last_result: Some("io_error".to_string()),
                        last_error: Some(format!("failed to stat part: {e}")),
                        last_healed_unix_ms: None,
                    })
                    .await?;
                state.cursor = digest_hex.clone();
                continue;
            }
            VerifyOutcome::DigestError { meta_len, error } => {
                metrics.inc_scrub_verified_parts_total(ScrubPartResult::IoError);
                verified_cache.invalidate(digest_hex);

                catalog
                    .part_health_upsert(PartHealthRow {
                        digest: digest_hex.clone(),
                        size: meta_len,
                        last_verified_unix_ms: Some(now),
                        last_result: Some("io_error".to_string()),
                        last_error: Some(error.to_string()),
                        last_healed_unix_ms: None,
                    })
                    .await?;

                state.cursor = digest_hex.clone();
                continue;
            }
            VerifyOutcome::Ok { meta, actual } => (meta, actual),
        };

        let required = if cfg.scrub_bytes_per_second == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((meta.len() as f64) / (cfg.scrub_bytes_per_second as f64))
        };
        if elapsed < required {
            tokio::time::sleep(required - elapsed).await;
        }

        bytes_this_run = bytes_this_run.saturating_add(meta.len());
        state.bytes_verified_total = state.bytes_verified_total.saturating_add(meta.len());
        metrics.add_scrub_verified_bytes_total(meta.len());

        let mut health = PartHealthRow {
            digest: digest_hex.clone(),
            size: meta.len(),
            last_verified_unix_ms: Some(now),
            last_result: None,
            last_error: None,
            last_healed_unix_ms: None,
        };

        if actual == expected {
            metrics.inc_scrub_verified_parts_total(ScrubPartResult::Ok);
            health.last_result = Some("ok".to_string());
            catalog.part_health_upsert(health).await?;

            verified_cache
                .insert_verified(digest_hex.clone(), FileFingerprint::from_metadata(&meta));
        } else {
            metrics.inc_scrub_verified_parts_total(ScrubPartResult::Corrupt);
            verified_cache.invalidate(digest_hex);
            health.last_result = Some("corrupt".to_string());

            match heal_corrupt_part(
                cfg,
                lifecycle,
                digest_hex,
                expected,
                trusted_peer_clients,
                verified_cache,
                disk_io,
            )
            .await
            {
                Ok(healed_size) => {
                    metrics.inc_scrub_heal_total(ScrubHealResult::Success);
                    health.size = healed_size;
                    health.last_healed_unix_ms = Some(unix_ms_now());
                    health.last_result = Some("healed".to_string());
                    health.last_error = None;
                }
                Err(e) => {
                    metrics.inc_scrub_heal_total(ScrubHealResult::Failure);
                    health.last_error = Some(e.to_string());
                    let _ = quarantine_corrupt_part(lifecycle, &cfg.parts_root, digest_hex).await;
                }
            }

            catalog.part_health_upsert(health).await?;
        }

        state.cursor = digest_hex.clone();
    }

    state.last_run_unix_ms = Some(unix_ms_now());
    catalog.scrub_update_state(state).await?;
    Ok(())
}

async fn heal_corrupt_part(
    cfg: &ServiceConfig,
    lifecycle: &Lifecycle,
    digest_hex: &str,
    expected_digest: [u8; 32],
    trusted_peer_clients: &HashMap<String, reqwest::Client>,
    verified_cache: &VerifiedPartCache,
    disk_io: &DiskIo,
) -> Result<u64, ApiError> {
    fn with_peer_context(peer_id: &str, err: ApiError) -> ApiError {
        match err {
            ApiError::Unauthorized(m) => ApiError::Unauthorized(format!("peer {peer_id}: {m}")),
            ApiError::Forbidden(m) => ApiError::Forbidden(format!("peer {peer_id}: {m}")),
            ApiError::InvalidArgument(m) => {
                ApiError::InvalidArgument(format!("peer {peer_id}: {m}"))
            }
            ApiError::NotFound(m) => ApiError::NotFound(format!("peer {peer_id}: {m}")),
            ApiError::Conflict(m) => ApiError::Conflict(format!("peer {peer_id}: {m}")),
            ApiError::RangeNotSatisfiable(m) => {
                ApiError::RangeNotSatisfiable(format!("peer {peer_id}: {m}"))
            }
            ApiError::CorruptData(m) => ApiError::CorruptData(format!("peer {peer_id}: {m}")),
            ApiError::PayloadTooLarge(m) => {
                ApiError::PayloadTooLarge(format!("peer {peer_id}: {m}"))
            }
            ApiError::TooManyRequests(m) => {
                ApiError::TooManyRequests(format!("peer {peer_id}: {m}"))
            }
            ApiError::Io(m) => ApiError::Io(format!("peer {peer_id}: {m}")),
            ApiError::Internal(m) => ApiError::Internal(format!("peer {peer_id}: {m}")),
        }
    }

    let final_path = part_path(&cfg.parts_root, digest_hex);
    let mut last_err: Option<ApiError> = None;

    for peer in &cfg.replication_peers {
        let Some(client) = trusted_peer_clients.get(&peer.peer_id) else {
            continue;
        };

        let base = peer.base_url.trim_end_matches('/');
        let url = format!("{base}/v1/parts/{digest_hex}");

        let mut req = client.get(&url).header("x-omnisstream-internal-heal", "1");
        if let Some(token) = cfg
            .read_auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(with_peer_context(
                    &peer.peer_id,
                    ApiError::Io(format!("scrub heal request failed: {e}")),
                ));
                continue;
            }
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if resp.status() != reqwest::StatusCode::OK {
            last_err = Some(with_peer_context(
                &peer.peer_id,
                ApiError::Io(format!("scrub heal request failed: HTTP {}", resp.status())),
            ));
            continue;
        }

        let tmp_dir = cfg.parts_root.join(PARTS_TMP_DIR);
        if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
            last_err = Some(with_peer_context(
                &peer.peer_id,
                ApiError::Io(format!("failed to create scrub tmp dir: {e}")),
            ));
            continue;
        }
        let tmp_path = tmp_dir.join(format!("{}.scrub.{}", digest_hex, uuid::Uuid::new_v4()));

        let size = match download_verify_to_file(resp, &tmp_path, expected_digest, disk_io).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(with_peer_context(&peer.peer_id, e));
                continue;
            }
        };

        let parent = final_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        {
            let _gc_guard = lifecycle.read_guard().await;

            if let Some(parent) = final_path.parent() {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    last_err = Some(with_peer_context(
                        &peer.peer_id,
                        ApiError::Io(format!("failed to create part dir: {e}")),
                    ));
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    continue;
                }
            }

            match tokio::fs::rename(&tmp_path, &final_path).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Best-effort Windows compatibility.
                    let _ = tokio::fs::remove_file(&final_path).await;
                    if let Err(e) = tokio::fs::rename(&tmp_path, &final_path).await {
                        last_err = Some(with_peer_context(
                            &peer.peer_id,
                            ApiError::Io(format!("failed to replace corrupt part: {e}")),
                        ));
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        continue;
                    }
                }
                Err(e) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    last_err = Some(with_peer_context(
                        &peer.peer_id,
                        ApiError::Io(format!("failed to move healed part into place: {e}")),
                    ));
                    continue;
                }
            }
        }

        let _ = tokio::task::spawn_blocking(move || crate::fs_util::fsync_dir(&parent)).await;

        if let Ok(meta) = tokio::fs::metadata(&final_path).await {
            verified_cache.insert_verified(
                digest_hex.to_string(),
                FileFingerprint::from_metadata(&meta),
            );
        }

        return Ok(size);
    }

    Err(last_err.unwrap_or_else(|| {
        ApiError::NotFound("scrub heal failed: no peer provided the requested part".to_string())
    }))
}

async fn download_verify_to_file(
    resp: reqwest::Response,
    tmp_path: &Path,
    expected_digest: [u8; 32],
    disk_io: &DiskIo,
) -> Result<u64, ApiError> {
    let mut tmp = disk_io.open_new_write(tmp_path).await?;

    let mut hasher = blake3::Hasher::new();
    let mut len = 0_u64;
    let mut writer = disk_io.writer(&mut tmp, Route::AdminScrubRun);

    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let _ = tokio::fs::remove_file(tmp_path).await;
                return Err(ApiError::Io(format!("failed to read peer body: {e}")));
            }
        };
        if chunk.is_empty() {
            continue;
        }

        hasher.update(&chunk);
        len = len.saturating_add(chunk.len() as u64);
        if let Err(e) = writer.write_chunk(chunk).await {
            let _ = tokio::fs::remove_file(tmp_path).await;
            return Err(ApiError::Io(format!(
                "failed to write scrub temp file: {e}"
            )));
        }
    }

    if let Err(e) = writer.finish().await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(ApiError::Io(format!(
            "failed to finalize scrub temp file: {e}"
        )));
    }
    if let Err(e) = tmp.flush().await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(ApiError::Io(format!(
            "failed to flush scrub temp file: {e}"
        )));
    }
    if let Err(e) = tmp.sync_all().await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(ApiError::Io(format!(
            "failed to fsync scrub temp file: {e}"
        )));
    }
    drop(tmp);

    if len == 0 {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(ApiError::CorruptData(
            "peer returned empty part body".to_string(),
        ));
    }

    let actual = *hasher.finalize().as_bytes();
    if actual != expected_digest {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(ApiError::CorruptData(
            "peer returned bytes that do not match digest".to_string(),
        ));
    }

    Ok(len)
}

async fn quarantine_corrupt_part(
    lifecycle: &Lifecycle,
    parts_root: &Path,
    digest_hex: &str,
) -> Result<(), ApiError> {
    let final_path = part_path(parts_root, digest_hex);
    let meta = match tokio::fs::metadata(&final_path).await {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ApiError::Io(format!(
                "failed to stat corrupt part for quarantine: {e}"
            )))
        }
    };

    if !meta.is_file() {
        return Ok(());
    }

    let trash_dir = parts_root.join(PARTS_TRASH_DIR);
    tokio::fs::create_dir_all(&trash_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create parts trash dir: {e}")))?;

    let trash_path = trash_dir.join(format!("{}.corrupt.{}", digest_hex, uuid::Uuid::new_v4()));
    {
        let _gc_guard = lifecycle.read_guard().await;
        tokio::fs::rename(&final_path, &trash_path)
            .await
            .map_err(|e| ApiError::Io(format!("failed to quarantine corrupt part: {e}")))?;
    }

    let _ = tokio::task::spawn_blocking(move || crate::fs_util::fsync_dir(&trash_dir)).await;

    Ok(())
}

async fn list_part_digests(parts_root: &Path) -> io::Result<Vec<String>> {
    let root = parts_root.to_path_buf();
    tokio::task::spawn_blocking(move || list_part_digests_sync(&root))
        .await
        .map_err(|_| io::Error::other("parts list task panicked"))?
}

fn list_part_digests_sync(root: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();

    let rd1 = match std::fs::read_dir(root) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };

    for e1 in rd1.flatten() {
        let p1 = e1.path();
        if !p1.is_dir() {
            continue;
        }
        let Some(name1) = p1.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name1.starts_with('_') {
            continue;
        }
        if name1.len() != 2 || !name1.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }

        let rd2 = match std::fs::read_dir(&p1) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for e2 in rd2.flatten() {
            let p2 = e2.path();
            if !p2.is_dir() {
                continue;
            }
            let Some(name2) = p2.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name2.len() != 2 || !name2.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }

            let rd3 = match std::fs::read_dir(&p2) {
                Ok(v) => v,
                Err(_) => continue,
            };
            for e3 in rd3.flatten() {
                let p3 = e3.path();
                if !p3.is_file() {
                    continue;
                }
                let Some(name3) = p3.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_hex_64(name3) {
                    continue;
                }
                out.push(name3.to_ascii_lowercase());
            }
        }
    }

    out.sort();
    out.dedup();
    Ok(out)
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

fn decode_digest(digest_hex: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(digest_hex)
        .map_err(|_| ApiError::InvalidArgument("invalid digest hex".to_string()))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::InvalidArgument("invalid digest length".to_string()))?;
    Ok(arr)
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
