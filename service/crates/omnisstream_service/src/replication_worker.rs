use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use futures_util::StreamExt as _;
use prost::Message as _;
use tokio::sync::watch;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;

use crate::catalog::{get_latest_version_fs, Catalog, ReplicationJobRow};
use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::metrics::{Metrics, Route};
use crate::pb::omnisstream::v1 as pbv1;
use crate::uploads::UploadLocks;
use crate::verify_cache::{verify_part, PartSlice, StagedBody};
use crate::{ReplicationPeer, ServiceConfig};

pub(crate) fn start_replication_worker(
    cfg: ServiceConfig,
    catalog: Arc<Catalog>,
    metrics: Arc<Metrics>,
    lifecycle: Arc<crate::lifecycle::Lifecycle>,
    disk_io: DiskIo,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if cfg.replication_peers.is_empty() {
        return;
    }

    tokio::spawn(async move {
        if let Err(e) = catalog.replication_reset_running_jobs().await {
            metrics.inc_catalog_db_errors_total();
            tracing::warn!("replication reset running jobs failed: {e}");
        }

        let limiter = cfg
            .replication_bandwidth_cap_bytes_per_second
            .map(|bps| Arc::new(BandwidthLimiter::new(bps)));

        let client = reqwest::Client::builder()
            .http1_only()
            .user_agent(format!("omnisstreamd/{}", env!("CARGO_PKG_VERSION")))
            .build();
        let client = match client {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("replication disabled: failed to build HTTP client: {e}");
                return;
            }
        };

        let peers_by_id: BTreeMap<String, ReplicationPeer> = cfg
            .replication_peers
            .iter()
            .cloned()
            .map(|p| (p.peer_id.clone(), p))
            .collect();

        let peer_semaphores: BTreeMap<String, Arc<Semaphore>> = peers_by_id
            .keys()
            .map(|peer_id| {
                (
                    peer_id.clone(),
                    Arc::new(Semaphore::new(cfg.replication_max_concurrent_jobs_per_peer)),
                )
            })
            .collect();

        // These locks are private to this sender. Never hold an inbound
        // publication lock across a peer request (including mutual replication).
        let promotions = UploadLocks::default();
        let global_semaphore = Arc::new(Semaphore::new(cfg.replication_max_concurrent_jobs));

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let now = unix_ms_now();
            // Update queue depth gauges.
            for peer_id in peers_by_id.keys() {
                metrics.set_replication_queue_depth(peer_id, 0);
            }
            if let Ok(depths) = catalog.replication_queue_depth_by_peer().await {
                for (peer_id, depth) in depths {
                    metrics.set_replication_queue_depth(&peer_id, depth);
                }
            }

            let mut started_any = false;

            for peer_id in peers_by_id.keys() {
                let Some(peer) = peers_by_id.get(peer_id) else {
                    continue;
                };
                let Some(peer_sem) = peer_semaphores.get(peer_id) else {
                    continue;
                };

                let max_slots = global_semaphore
                    .available_permits()
                    .min(peer_sem.available_permits());
                if max_slots == 0 {
                    continue;
                }

                let mut permits: Vec<(OwnedSemaphorePermit, OwnedSemaphorePermit)> = Vec::new();
                for _ in 0..max_slots {
                    let Ok(peer_permit) = peer_sem.clone().try_acquire_owned() else {
                        break;
                    };
                    let Ok(global_permit) = global_semaphore.clone().try_acquire_owned() else {
                        drop(peer_permit);
                        break;
                    };
                    permits.push((global_permit, peer_permit));
                }

                if permits.is_empty() {
                    continue;
                }

                let jobs = match catalog
                    .replication_claim_due_jobs_for_peer(peer_id, now, permits.len())
                    .await
                {
                    Ok(j) => j,
                    Err(e) => {
                        metrics.inc_catalog_db_errors_total();
                        tracing::warn!("replication job claim failed for peer={peer_id}: {e}");
                        continue;
                    }
                };

                if jobs.is_empty() {
                    continue;
                }

                started_any = true;

                if jobs.len() < permits.len() {
                    permits.truncate(jobs.len());
                }

                for (job, (global_permit, peer_permit)) in jobs.into_iter().zip(permits) {
                    let promotion =
                        promotions.lock_for(&format!("{}/{}", job.peer_id, job.object_id));
                    let peer = peer.clone();
                    let cfg = cfg.clone();
                    let catalog = catalog.clone();
                    let metrics = metrics.clone();
                    let lifecycle = lifecycle.clone();
                    let disk_io = disk_io.clone();
                    let client = client.clone();
                    let limiter = limiter.clone();

                    tokio::spawn(async move {
                        let _permit_global = global_permit;
                        let _permit_peer = peer_permit;

                        let _gc_guard = lifecycle.read_guard().await;

                        let start = Instant::now();
                        let result = run_job(
                            &cfg, &client, &peer, &disk_io, &metrics, limiter, &job, &promotion,
                        )
                        .await;
                        let elapsed_micros =
                            start.elapsed().as_micros().min(u64::MAX as u128) as u64;

                        match result {
                            Ok(()) => {
                                let acked_at = unix_ms_now();
                                let lag_ms =
                                    acked_at.saturating_sub(job.enqueued_at_unix_ms).max(0) as u64;
                                let lag_micros = lag_ms.saturating_mul(1000);
                                metrics.observe_replication_lag_seconds(&peer.peer_id, lag_micros);
                                metrics.inc_replication_job_success_total(&peer.peer_id);

                                if let Err(e) = catalog
                                    .replication_mark_success(
                                        job.object_id.clone(),
                                        job.version.clone(),
                                        job.peer_id.clone(),
                                        acked_at,
                                    )
                                    .await
                                {
                                    metrics.inc_catalog_db_errors_total();
                                    tracing::warn!("failed to record replication success: {e}");
                                }

                                // If this version is waiting for quorum durability, update state when all required peers ack.
                                let required_peers = quorum_required_peers(&cfg);
                                if !required_peers.is_empty() {
                                    match catalog
                                        .replication_get_acks_for_version(
                                            job.object_id.clone(),
                                            job.version.clone(),
                                        )
                                        .await
                                    {
                                        Ok(acks) => {
                                            let fully_acked =
                                                required_peers.iter().all(|peer_id| {
                                                    acks.iter().any(|ack| {
                                                        ack.peer_id.as_str() == peer_id.as_str()
                                                    })
                                                });
                                            if fully_acked {
                                                if let Err(e) = catalog
                                                    .mark_version_durable(
                                                        job.object_id.clone(),
                                                        job.version.clone(),
                                                    )
                                                    .await
                                                {
                                                    metrics.inc_catalog_db_errors_total();
                                                    tracing::warn!(
                                                        "failed to mark version durable: {e}"
                                                    );
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            metrics.inc_catalog_db_errors_total();
                                            tracing::warn!(
                                                "failed to query replication acks for durability: {e}"
                                            );
                                        }
                                    }
                                }

                                metrics.observe_replication_seconds(elapsed_micros);
                            }
                            Err(err) => {
                                metrics.inc_replication_job_failure_total(&peer.peer_id);
                                metrics.inc_replication_fail_total(&err);
                                metrics.observe_replication_seconds(elapsed_micros);

                                let now = unix_ms_now();
                                let (state, next_attempt) =
                                    if job.attempt_count >= cfg.replication_max_attempts {
                                        ("failed".to_string(), now)
                                    } else {
                                        ("retry".to_string(), next_attempt_unix_ms(&cfg, &job, now))
                                    };

                                if state == "retry" {
                                    metrics.inc_replication_job_retry_total(&peer.peer_id);
                                }

                                let _ = catalog
                                    .replication_mark_retry_or_failed(
                                        job.object_id.clone(),
                                        job.version.clone(),
                                        job.peer_id.clone(),
                                        next_attempt,
                                        state,
                                        err.to_string(),
                                    )
                                    .await;
                            }
                        }
                    });
                }
            }

            let delay = if started_any {
                std::time::Duration::from_millis(10)
            } else {
                std::time::Duration::from_millis(cfg.replication_poll_interval_ms)
            };

            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                changed = shutdown_rx.changed() => {
                    match changed {
                        Ok(()) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_job(
    cfg: &ServiceConfig,
    client: &reqwest::Client,
    peer: &ReplicationPeer,
    disk_io: &DiskIo,
    metrics: &Metrics,
    limiter: Option<Arc<BandwidthLimiter>>,
    job: &ReplicationJobRow,
    promotion: &tokio::sync::Mutex<()>,
) -> Result<(), ApiError> {
    let base_url = peer.base_url.trim_end_matches('/');

    let manifest_path = cfg
        .manifests_root
        .join("objects")
        .join(&job.object_id)
        .join("versions")
        .join(&job.version)
        .join("manifest.pb");
    let manifest_bytes = tokio::fs::read(&manifest_path).await.map_err(|e| {
        ApiError::Io(format!(
            "failed to read manifest for replication {}: {e}",
            manifest_path.display()
        ))
    })?;

    let manifest = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())
        .map_err(|e| ApiError::CorruptData(format!("failed to decode manifest protobuf: {e}")))?;

    let part_digests = manifest_part_digests(&manifest)?;

    // First pass: push only missing parts.
    for digest_hex in &part_digests {
        let head_url = format!("{base_url}/v1/parts/{digest_hex}");
        let resp = client
            .head(&head_url)
            .send()
            .await
            .map_err(|e| ApiError::Io(format!("HEAD {head_url} failed: {e}")))?;
        match resp.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::NOT_FOUND => {
                metrics.inc_replication_missing_parts_total();
                push_part(
                    cfg,
                    client,
                    peer,
                    disk_io,
                    metrics,
                    limiter.clone(),
                    digest_hex,
                )
                .await?;
                metrics.inc_replication_parts_sent_total();
            }
            s => {
                return Err(ApiError::Io(format!(
                    "unexpected status from HEAD {head_url}: {s}"
                )));
            }
        }
    }

    // Import manifest; if it fails, force re-push all parts once and retry import.
    let import_url = format!(
        "{base_url}/v1/replication/objects/{}/versions/{}/manifest",
        job.object_id, job.version
    );
    let resp = put_bytes(
        client,
        &import_url,
        &peer.auth_token,
        manifest_bytes.clone(),
    )
    .await?;
    if resp.status() != reqwest::StatusCode::OK {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        for digest_hex in &part_digests {
            push_part(
                cfg,
                client,
                peer,
                disk_io,
                metrics,
                limiter.clone(),
                digest_hex,
            )
            .await?;
            metrics.inc_replication_parts_sent_total();
        }

        let retry = put_bytes(client, &import_url, &peer.auth_token, manifest_bytes).await?;
        if retry.status() != reqwest::StatusCode::OK {
            let status2 = retry.status();
            let body2 = retry.text().await.unwrap_or_default();
            return Err(ApiError::Conflict(format!(
                "manifest import failed (status={status} body={body}) and retry failed (status={status2} body={body2})"
            )));
        }
    }

    if peer.set_latest {
        // An older job can finish last, especially after enqueue recovery.
        // Serialize only promotion and re-read the source pointer inside
        // the lock. Importing a retained version is still a successful copy.
        let _promotion = promotion.lock().await;
        if get_latest_version_fs(cfg, &job.object_id).await?.as_deref()
            != Some(job.version.as_str())
        {
            return Ok(());
        }
        let latest_url = format!("{base_url}/v1/replication/objects/{}/latest", job.object_id);
        let body = serde_json::json!({ "version": job.version });
        let resp = client
            .put(&latest_url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", peer.auth_token),
            )
            .json(&body)
            .send()
            .await
            .map_err(|e| ApiError::Io(format!("PUT {latest_url} failed: {e}")))?;
        if resp.status() != reqwest::StatusCode::OK {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiError::Conflict(format!(
                "set latest failed (status={status}): {text}"
            )));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn push_part(
    cfg: &ServiceConfig,
    client: &reqwest::Client,
    peer: &ReplicationPeer,
    disk_io: &DiskIo,
    metrics: &Metrics,
    limiter: Option<Arc<BandwidthLimiter>>,
    digest_hex: &str,
) -> Result<(), ApiError> {
    let digest = parse_digest_hex(digest_hex)?;
    let path = part_path(&cfg.parts_root, digest_hex);
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|e| ApiError::Io(format!("failed to stat local part {}: {e}", path.display())))?;
    let mut staged = StagedBody::new(meta.len()).await?;
    verify_part(
        disk_io,
        metrics,
        Route::ReplicationPutPart,
        PartSlice {
            path: &path,
            stored_len: meta.len(),
            digest,
            crc32c: None,
            offset: 0,
            len: meta.len(),
        },
        Some(&mut staged),
    )
    .await?;
    let stream = staged.finish().await?.then(move |item| {
        let limiter = limiter.clone();
        async move {
            match item {
                Ok(chunk) => {
                    if let Some(limiter) = &limiter {
                        limiter.acquire(chunk.len() as u64).await;
                    }
                    Ok(chunk)
                }
                Err(e) => Err(e),
            }
        }
    });

    let body = reqwest::Body::wrap_stream(stream);
    let url = format!(
        "{}/v1/replication/parts/{}",
        peer.base_url.trim_end_matches('/'),
        digest_hex
    );
    let resp = client
        .put(&url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", peer.auth_token),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .send()
        .await
        .map_err(|e| ApiError::Io(format!("PUT {url} failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::OK {
        return Ok(());
    }
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    Err(ApiError::Conflict(format!(
        "replication PUT part failed (status={status}): {text}"
    )))
}

fn manifest_part_digests(m: &pbv1::ObjectManifest) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::with_capacity(m.parts.len());
    for part in &m.parts {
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
        out.push(hex::encode(digest));
    }
    Ok(out)
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

fn parse_digest_hex(s: &str) -> Result<[u8; 32], ApiError> {
    let s = s.trim();
    if s.len() != 64 || !s.as_bytes().iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::InvalidArgument("invalid digest hex".to_string()));
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(s, &mut out)
        .map_err(|_| ApiError::InvalidArgument("invalid digest hex".to_string()))?;
    Ok(out)
}

async fn put_bytes(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    bytes: Vec<u8>,
) -> Result<reqwest::Response, ApiError> {
    client
        .put(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes)
        .send()
        .await
        .map_err(|e| ApiError::Io(format!("PUT {url} failed: {e}")))
}

fn next_attempt_unix_ms(cfg: &ServiceConfig, job: &ReplicationJobRow, now_unix_ms: i64) -> i64 {
    let attempt = job.attempt_count.max(1);
    let pow = (attempt - 1).min(31);
    let mult = 1_u64.checked_shl(pow).unwrap_or(u64::MAX);
    let mut delay = cfg.replication_base_backoff_seconds.saturating_mul(mult);
    if delay > cfg.replication_max_backoff_seconds {
        delay = cfg.replication_max_backoff_seconds;
    }

    let delay_ms = delay.saturating_mul(1000);
    let jitter_max = (delay_ms / 4).max(1);

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    use std::hash::{Hash as _, Hasher as _};
    job.object_id.hash(&mut hasher);
    job.version.hash(&mut hasher);
    job.peer_id.hash(&mut hasher);
    job.attempt_count.hash(&mut hasher);
    now_unix_ms.hash(&mut hasher);
    let jitter = (hasher.finish() % jitter_max).min(i64::MAX as u64) as i64;

    now_unix_ms
        .saturating_add(delay_ms.min(i64::MAX as u64) as i64)
        .saturating_add(jitter)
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

fn unix_ms_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(0)
}

#[derive(Debug)]
struct BandwidthLimiter {
    bytes_per_second: u64,
    state: tokio::sync::Mutex<LimiterState>,
}

#[derive(Debug)]
struct LimiterState {
    available: f64,
    last: Instant,
}

impl BandwidthLimiter {
    fn new(bytes_per_second: u64) -> Self {
        Self {
            bytes_per_second,
            state: tokio::sync::Mutex::new(LimiterState {
                available: bytes_per_second as f64,
                last: Instant::now(),
            }),
        }
    }

    async fn acquire(&self, bytes: u64) {
        if bytes == 0 || self.bytes_per_second == 0 {
            return;
        }

        let rate = self.bytes_per_second as f64;
        // A single staged chunk can exceed a whole second of tokens.
        // Charge it across multiple bursts without increasing the rate.
        let mut left = bytes;
        while left != 0 {
            let burst = left.min(self.bytes_per_second);
            let needed = burst as f64;
            let mut state = self.state.lock().await;
            let elapsed = state.last.elapsed().as_secs_f64().max(0.0);
            state.last = Instant::now();
            state.available = (state.available + elapsed * rate).min(rate);

            if state.available >= needed {
                state.available -= needed;
                left -= burst;
                continue;
            }

            let wait = ((needed - state.available) / rate).max(0.0);
            drop(state);
            tokio::time::sleep(std::time::Duration::from_secs_f64(wait)).await;
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn replication_limiter_can_process_more_than_one_burst() {
    use std::time::Duration;
    let cap = BandwidthLimiter::new(128 * 1024);
    tokio::time::timeout(Duration::from_secs(3), cap.acquire(200 * 1024))
        .await
        .expect("a staged chunk larger than one second of tokens must progress");
}
