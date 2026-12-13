use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use prost::Message as _;
use rusqlite::OptionalExtension as _;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use tokio::sync::Mutex;

use crate::error::ApiError;
use crate::metrics::Metrics;
use crate::pb::omnisstream::v1 as pbv1;
use crate::{ReplicationPeer, ServiceConfig};

pub(crate) const CATALOG_SCHEMA_VERSION: u32 = 4;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CatalogStatusResponse {
    pub enabled: bool,
    pub db_path: String,
    pub schema_version: u32,
    pub running: bool,
    pub last_start_unix_ms: Option<i64>,
    pub last_end_unix_ms: Option<i64>,
    pub last_error: Option<String>,
    pub last_objects: u64,
    pub last_versions: u64,
    pub last_tags: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CatalogObjectRow {
    pub object_id: String,
    pub latest_version: String,
    pub updated_at_unix: i64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CatalogVersionRow {
    pub version: String,
    pub object_length: u64,
    pub manifest_path: String,
    pub created_at_unix: i64,
    pub durability_state: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CatalogTagHit {
    pub object_id: String,
    pub version: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ReplicationJobRow {
    pub object_id: String,
    pub version: String,
    pub peer_id: String,
    pub state: String,
    pub attempt_count: u32,
    pub next_attempt_unix_ms: i64,
    pub enqueued_at_unix_ms: i64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ReplicationAckRow {
    pub object_id: String,
    pub version: String,
    pub peer_id: String,
    pub acked_at_unix_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PartHealthRow {
    pub digest: String,
    pub size: u64,
    pub last_verified_unix_ms: Option<i64>,
    pub last_result: Option<String>,
    pub last_error: Option<String>,
    pub last_healed_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ScrubStateRow {
    pub cursor: String,
    pub bytes_verified_total: u64,
    pub last_run_unix_ms: Option<i64>,
}

type ReplicationJobSelectRow = (String, String, String, u32, i64, i64, Option<String>);

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ReplicationPeerStatusRow {
    pub peer_id: String,
    pub queued: u64,
    pub retry: u64,
    pub running: u64,
    pub success: u64,
    pub failed: u64,
    pub next_attempt_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, Default)]
struct CatalogState {
    running: bool,
    last_start_unix_ms: Option<i64>,
    last_end_unix_ms: Option<i64>,
    last_error: Option<String>,
    last_objects: u64,
    last_versions: u64,
    last_tags: u64,
}

pub(crate) struct Catalog {
    db_path: PathBuf,
    state: Mutex<CatalogState>,
}

impl Catalog {
    pub(crate) fn open(db_path: PathBuf) -> Result<Self, ApiError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ApiError::Io(format!("failed to create catalog db parent dir: {e}"))
            })?;
        }

        let conn = open_rw(&db_path)?;
        migrate(&conn)?;

        Ok(Self {
            db_path,
            state: Mutex::new(CatalogState::default()),
        })
    }

    pub(crate) async fn status(&self, enabled: bool) -> CatalogStatusResponse {
        let state = self.state.lock().await.clone();
        CatalogStatusResponse {
            enabled,
            db_path: self.db_path.display().to_string(),
            schema_version: CATALOG_SCHEMA_VERSION,
            running: state.running,
            last_start_unix_ms: state.last_start_unix_ms,
            last_end_unix_ms: state.last_end_unix_ms,
            last_error: state.last_error,
            last_objects: state.last_objects,
            last_versions: state.last_versions,
            last_tags: state.last_tags,
        }
    }

    pub(crate) async fn start_rebuild(
        self: Arc<Self>,
        cfg: ServiceConfig,
        metrics: Arc<Metrics>,
    ) -> Result<(), ApiError> {
        let now = unix_ms_now();
        {
            let mut state = self.state.lock().await;
            if state.running {
                return Err(ApiError::Conflict(
                    "catalog rebuild is already running".to_string(),
                ));
            }
            state.running = true;
            state.last_start_unix_ms = Some(now);
            state.last_end_unix_ms = None;
            state.last_error = None;
            state.last_objects = 0;
            state.last_versions = 0;
            state.last_tags = 0;
        }

        tokio::spawn(async move {
            let start = std::time::Instant::now();
            let result = self.rebuild(&cfg).await;
            let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            metrics.observe_catalog_rebuild_seconds(micros);

            let end = unix_ms_now();
            match &result {
                Ok(counts) => {
                    metrics.inc_catalog_rebuild_success_total();
                    let mut state = self.state.lock().await;
                    state.last_objects = counts.objects;
                    state.last_versions = counts.versions;
                    state.last_tags = counts.tags;
                }
                Err(e) => {
                    metrics.inc_catalog_rebuild_failure_total();
                    metrics.inc_catalog_db_errors_total();
                    let mut state = self.state.lock().await;
                    state.last_error = Some(e.to_string());
                }
            }

            let mut state = self.state.lock().await;
            state.running = false;
            state.last_end_unix_ms = Some(end);
        });

        Ok(())
    }

    pub(crate) async fn upsert_after_complete(
        &self,
        cfg: &ServiceConfig,
        object_id: &str,
        version: &str,
        durability_state: &str,
        manifest_bytes: Vec<u8>,
        manifest_path: PathBuf,
    ) -> Result<(), ApiError> {
        let object_id = object_id.to_string();
        let version = version.to_string();
        let durability_state = durability_state.to_string();
        let manifest_path_str = manifest_path
            .strip_prefix(&cfg.manifests_root)
            .unwrap_or(manifest_path.as_path())
            .display()
            .to_string();

        let now_unix_ms = unix_ms_now();
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let manifest = pbv1::ObjectManifest::decode(manifest_bytes.as_slice()).map_err(|e| {
                ApiError::Internal(format!("failed to decode manifest protobuf: {e}"))
            })?;

            let created_unix_ms = manifest
                .commit
                .as_ref()
                .map(|c| c.committed_unix_ms)
                .unwrap_or(now_unix_ms);

            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn
                .transaction()
                .map_err(|e| ApiError::Io(format!("failed to begin catalog transaction: {e}")))?;

            tx.execute(
                "INSERT INTO versions (object_id, version, object_length, manifest_path, created_at_unix, durability_state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(object_id, version) DO UPDATE SET
                   object_length=excluded.object_length,
                   manifest_path=excluded.manifest_path,
                   created_at_unix=excluded.created_at_unix",
                params![
                    object_id,
                    version,
                    manifest.object_length,
                    manifest_path_str,
                    created_unix_ms,
                    durability_state,
                ],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert versions row: {e}")))?;

            tx.execute(
                "INSERT INTO objects (object_id, latest_version, updated_at_unix)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(object_id) DO UPDATE SET
                   latest_version=excluded.latest_version,
                   updated_at_unix=excluded.updated_at_unix",
                params![object_id, version, now_unix_ms],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert objects row: {e}")))?;

            for (k, v) in manifest.tags {
                tx.execute(
                    "INSERT INTO tags (object_id, version, k, v)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(object_id, version, k) DO UPDATE SET v=excluded.v",
                    params![object_id, version, k, v],
                )
                .map_err(|e| ApiError::Io(format!("failed to upsert tags row: {e}")))?;
            }

            tx.commit()
                .map_err(|e| ApiError::Io(format!("failed to commit catalog transaction: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog upsert panicked".to_string()))?
    }

    pub(crate) async fn upsert_after_manifest_import(
        &self,
        cfg: &ServiceConfig,
        object_id: &str,
        version: &str,
        manifest_bytes: Vec<u8>,
        manifest_path: PathBuf,
    ) -> Result<(), ApiError> {
        let object_id = object_id.to_string();
        let version = version.to_string();
        let manifest_path_str = manifest_path
            .strip_prefix(&cfg.manifests_root)
            .unwrap_or(manifest_path.as_path())
            .display()
            .to_string();

        let now_unix_ms = unix_ms_now();
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let manifest = pbv1::ObjectManifest::decode(manifest_bytes.as_slice()).map_err(|e| {
                ApiError::Internal(format!("failed to decode manifest protobuf: {e}"))
            })?;

            let created_unix_ms = manifest
                .commit
                .as_ref()
                .map(|c| c.committed_unix_ms)
                .unwrap_or(now_unix_ms);

            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn
                .transaction()
                .map_err(|e| ApiError::Io(format!("failed to begin catalog transaction: {e}")))?;

            tx.execute(
                "INSERT INTO versions (object_id, version, object_length, manifest_path, created_at_unix, durability_state)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'local')
                 ON CONFLICT(object_id, version) DO UPDATE SET
                   object_length=excluded.object_length,
                   manifest_path=excluded.manifest_path,
                   created_at_unix=excluded.created_at_unix",
                params![
                    object_id,
                    version,
                    manifest.object_length,
                    manifest_path_str,
                    created_unix_ms
                ],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert versions row: {e}")))?;

            // Do not change latest_version on import unless the object is new.
            tx.execute(
                "INSERT INTO objects (object_id, latest_version, updated_at_unix)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(object_id) DO UPDATE SET
                   updated_at_unix=excluded.updated_at_unix",
                params![object_id, version, now_unix_ms],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert objects row: {e}")))?;

            for (k, v) in manifest.tags {
                tx.execute(
                    "INSERT INTO tags (object_id, version, k, v)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(object_id, version, k) DO UPDATE SET v=excluded.v",
                    params![object_id, version, k, v],
                )
                .map_err(|e| ApiError::Io(format!("failed to upsert tags row: {e}")))?;
            }

            tx.commit()
                .map_err(|e| ApiError::Io(format!("failed to commit catalog transaction: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog upsert panicked".to_string()))?
    }

    pub(crate) async fn set_latest_version(
        &self,
        object_id: String,
        version: String,
    ) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        let now_unix_ms = unix_ms_now();
        tokio::task::spawn_blocking(move || {
            let conn = open_rw(&db_path)?;
            migrate(&conn)?;
            conn.execute(
                "INSERT INTO objects (object_id, latest_version, updated_at_unix)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(object_id) DO UPDATE SET
                   latest_version=excluded.latest_version,
                   updated_at_unix=excluded.updated_at_unix",
                params![object_id, version, now_unix_ms],
            )
            .map_err(|e| ApiError::Io(format!("failed to set latest_version: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog set_latest_version panicked".to_string()))?
    }

    pub(crate) async fn delete_version(
        &self,
        object_id: &str,
        version: &str,
    ) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        let object_id = object_id.to_string();
        let version = version.to_string();
        tokio::task::spawn_blocking(move || {
            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn.transaction().map_err(|e| {
                ApiError::Io(format!("failed to begin delete_version transaction: {e}"))
            })?;

            tx.execute(
                "DELETE FROM tags WHERE object_id = ?1 AND version = ?2",
                params![object_id, version],
            )
            .map_err(|e| ApiError::Io(format!("failed to delete tags: {e}")))?;

            tx.execute(
                "DELETE FROM versions WHERE object_id = ?1 AND version = ?2",
                params![object_id, version],
            )
            .map_err(|e| ApiError::Io(format!("failed to delete versions row: {e}")))?;

            tx.commit()
                .map_err(|e| ApiError::Io(format!("failed to commit delete_version: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog delete_version panicked".to_string()))?
    }

    pub(crate) async fn replication_reset_running_jobs(&self) -> Result<u64, ApiError> {
        let db_path = self.db_path.clone();
        let now_unix_ms = unix_ms_now();
        tokio::task::spawn_blocking(move || {
            let conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let n = conn
                .execute(
                    "UPDATE replication_jobs
                     SET state = 'retry', next_attempt_unix = ?1
                     WHERE state = 'running'",
                    params![now_unix_ms],
                )
                .map_err(|e| ApiError::Io(format!("failed to reset running jobs: {e}")))?;
            Ok::<u64, ApiError>(n.min(u64::MAX as usize) as u64)
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog replication_reset_running_jobs panicked".to_string())
        })?
    }

    pub(crate) async fn replication_enqueue_jobs(
        &self,
        object_id: &str,
        version: &str,
        peers: &[ReplicationPeer],
    ) -> Result<u64, ApiError> {
        if peers.is_empty() {
            return Ok(0);
        }

        let db_path = self.db_path.clone();
        let object_id = object_id.to_string();
        let version = version.to_string();
        let now_unix_ms = unix_ms_now();
        let peers: Vec<(String, String)> = peers
            .iter()
            .map(|p| (p.peer_id.clone(), p.base_url.clone()))
            .collect();

        tokio::task::spawn_blocking(move || {
            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn.transaction().map_err(|e| {
                ApiError::Io(format!("failed to begin replication enqueue tx: {e}"))
            })?;

            let mut inserted = 0_u64;
            for (peer_id, _base_url) in peers {
                let n = tx
                    .execute(
                        "INSERT INTO replication_jobs (
                            object_id, version, peer_id, state, attempt_count,
                            next_attempt_unix, enqueued_at_unix, last_error
                         ) VALUES (?1, ?2, ?3, 'queued', 0, ?4, ?4, NULL)
                         ON CONFLICT(object_id, version, peer_id) DO NOTHING",
                        params![object_id, version, peer_id, now_unix_ms],
                    )
                    .map_err(|e| ApiError::Io(format!("failed to enqueue replication job: {e}")))?;
                inserted = inserted.saturating_add(n.min(u64::MAX as usize) as u64);
            }

            tx.commit().map_err(|e| {
                ApiError::Io(format!("failed to commit replication enqueue tx: {e}"))
            })?;
            Ok::<u64, ApiError>(inserted)
        })
        .await
        .map_err(|_| ApiError::Internal("catalog replication_enqueue_jobs panicked".to_string()))?
    }

    pub(crate) async fn replication_claim_due_jobs_for_peer(
        &self,
        peer_id: &str,
        now_unix_ms: i64,
        limit: usize,
    ) -> Result<Vec<ReplicationJobRow>, ApiError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let peer_id = peer_id.to_string();
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn.transaction().map_err(|e| {
                ApiError::Io(format!("failed to begin replication claim transaction: {e}"))
            })?;

            let selected: Vec<ReplicationJobSelectRow> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT object_id, version, peer_id, attempt_count, next_attempt_unix, enqueued_at_unix, last_error
                         FROM replication_jobs
                         WHERE peer_id = ?1 AND state IN ('queued', 'retry') AND next_attempt_unix <= ?2
                         ORDER BY next_attempt_unix, object_id, version, peer_id
                         LIMIT ?3",
                    )
                    .map_err(|e| {
                        ApiError::Io(format!("failed to prepare replication claim: {e}"))
                    })?;

                let rows = stmt
                    .query_map(params![peer_id, now_unix_ms, limit as u64], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, u32>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, Option<String>>(6)?,
                        ))
                    })
                    .map_err(|e| ApiError::Io(format!("failed to query replication jobs: {e}")))?;

                let mut out = Vec::new();
                for row in rows {
                    out.push(
                        row.map_err(|e| {
                            ApiError::Io(format!("failed to read replication job row: {e}"))
                        })?,
                    );
                }
                out
            };

            let mut out = Vec::new();
            for (object_id, version, peer_id, attempt_count, next_attempt, enqueued_at, last_error) in
                selected
            {
                let new_attempt = attempt_count.saturating_add(1);
                tx.execute(
                    "UPDATE replication_jobs
                     SET state = 'running', attempt_count = ?4
                     WHERE object_id = ?1 AND version = ?2 AND peer_id = ?3",
                    params![object_id, version, peer_id, new_attempt],
                )
                .map_err(|e| ApiError::Io(format!("failed to mark job running: {e}")))?;

                out.push(ReplicationJobRow {
                    object_id,
                    version,
                    peer_id,
                    state: "running".to_string(),
                    attempt_count: new_attempt,
                    next_attempt_unix_ms: next_attempt,
                    enqueued_at_unix_ms: enqueued_at,
                    last_error,
                });
            }

            tx.commit().map_err(|e| {
                ApiError::Io(format!("failed to commit replication claim transaction: {e}"))
            })?;

            Ok::<Vec<ReplicationJobRow>, ApiError>(out)
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog replication_claim_due_jobs_for_peer panicked".to_string())
        })?
    }

    pub(crate) async fn replication_mark_success(
        &self,
        object_id: String,
        version: String,
        peer_id: String,
        acked_at_unix_ms: i64,
    ) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;
            let tx = conn.transaction().map_err(|e| {
                ApiError::Io(format!("failed to begin replication success tx: {e}"))
            })?;

            tx.execute(
                "UPDATE replication_jobs
                 SET state = 'success', next_attempt_unix = ?4, last_error = NULL
                 WHERE object_id = ?1 AND version = ?2 AND peer_id = ?3",
                params![object_id, version, peer_id, acked_at_unix_ms],
            )
            .map_err(|e| ApiError::Io(format!("failed to update replication job: {e}")))?;

            tx.execute(
                "INSERT INTO replication_acks (object_id, version, peer_id, acked_at_unix)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(object_id, version, peer_id) DO UPDATE SET acked_at_unix = excluded.acked_at_unix",
                params![object_id, version, peer_id, acked_at_unix_ms],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert replication ack: {e}")))?;

            tx.commit().map_err(|e| {
                ApiError::Io(format!("failed to commit replication success tx: {e}"))
            })?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog replication_mark_success panicked".to_string()))?
    }

    pub(crate) async fn replication_mark_retry_or_failed(
        &self,
        object_id: String,
        version: String,
        peer_id: String,
        next_attempt_unix_ms: i64,
        state: String,
        last_error: String,
    ) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_rw(&db_path)?;
            migrate(&conn)?;
            conn.execute(
                "UPDATE replication_jobs
                 SET state = ?4, next_attempt_unix = ?5, last_error = ?6
                 WHERE object_id = ?1 AND version = ?2 AND peer_id = ?3",
                params![
                    object_id,
                    version,
                    peer_id,
                    state,
                    next_attempt_unix_ms,
                    last_error
                ],
            )
            .map_err(|e| ApiError::Io(format!("failed to update replication job: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog replication_mark_retry_or_failed panicked".to_string())
        })?
    }

    pub(crate) async fn replication_get_status_for_version(
        &self,
        object_id: String,
        version: String,
    ) -> Result<Vec<ReplicationJobRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;
            let mut stmt = conn
                .prepare(
                    "SELECT object_id, version, peer_id, state, attempt_count, next_attempt_unix, enqueued_at_unix, last_error
                     FROM replication_jobs
                     WHERE object_id = ?1 AND version = ?2
                     ORDER BY peer_id",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare replication status: {e}")))?;
            let rows = stmt
                .query_map(params![object_id, version], |row| {
                    Ok(ReplicationJobRow {
                        object_id: row.get(0)?,
                        version: row.get(1)?,
                        peer_id: row.get(2)?,
                        state: row.get(3)?,
                        attempt_count: row.get(4)?,
                        next_attempt_unix_ms: row.get(5)?,
                        enqueued_at_unix_ms: row.get(6)?,
                        last_error: row.get(7)?,
                    })
                })
                .map_err(|e| ApiError::Io(format!("failed to query replication status: {e}")))?;

            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read job row: {e}")))?);
            }
            Ok(out)
        })
        .await
        .map_err(|_| ApiError::Internal("catalog replication_get_status_for_version panicked".to_string()))?
    }

    pub(crate) async fn replication_get_acks_for_version(
        &self,
        object_id: String,
        version: String,
    ) -> Result<Vec<ReplicationAckRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;
            let mut stmt = conn
                .prepare(
                    "SELECT object_id, version, peer_id, acked_at_unix
                     FROM replication_acks
                     WHERE object_id = ?1 AND version = ?2
                     ORDER BY peer_id",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare replication acks: {e}")))?;

            let rows = stmt
                .query_map(params![object_id, version], |row| {
                    Ok(ReplicationAckRow {
                        object_id: row.get(0)?,
                        version: row.get(1)?,
                        peer_id: row.get(2)?,
                        acked_at_unix_ms: row.get(3)?,
                    })
                })
                .map_err(|e| ApiError::Io(format!("failed to query replication acks: {e}")))?;

            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read ack row: {e}")))?);
            }
            Ok(out)
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog replication_get_acks_for_version panicked".to_string())
        })?
    }

    pub(crate) async fn replication_queue_depth_by_peer(
        &self,
    ) -> Result<Vec<(String, u64)>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;
            let mut stmt = conn
                .prepare(
                    "SELECT peer_id, COUNT(*)
                     FROM replication_jobs
                     WHERE state IN ('queued', 'retry', 'running')
                     GROUP BY peer_id
                     ORDER BY peer_id",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare queue depth query: {e}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
                })
                .map_err(|e| ApiError::Io(format!("failed to query queue depth: {e}")))?;

            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read queue depth: {e}")))?);
            }
            Ok(out)
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog replication_queue_depth_by_peer panicked".to_string())
        })?
    }

    pub(crate) async fn replication_peer_status(
        &self,
    ) -> Result<Vec<ReplicationPeerStatusRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;

            let mut counts: BTreeMap<String, ReplicationPeerStatusRow> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT peer_id, state, COUNT(*)
                         FROM replication_jobs
                         GROUP BY peer_id, state
                         ORDER BY peer_id, state",
                    )
                    .map_err(|e| {
                        ApiError::Io(format!("failed to prepare peer status query: {e}"))
                    })?;

                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, u64>(2)?,
                        ))
                    })
                    .map_err(|e| ApiError::Io(format!("failed to query peer status: {e}")))?;

                for r in rows {
                    let (peer_id, state, n) = r.map_err(|e| {
                        ApiError::Io(format!("failed to read peer status row: {e}"))
                    })?;
                    let entry =
                        counts
                            .entry(peer_id.clone())
                            .or_insert_with(|| ReplicationPeerStatusRow {
                                peer_id,
                                queued: 0,
                                retry: 0,
                                running: 0,
                                success: 0,
                                failed: 0,
                                next_attempt_unix_ms: None,
                            });

                    match state.as_str() {
                        "queued" => entry.queued = n,
                        "retry" => entry.retry = n,
                        "running" => entry.running = n,
                        "success" => entry.success = n,
                        "failed" => entry.failed = n,
                        _ => {}
                    }
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT peer_id, MIN(next_attempt_unix)
                         FROM replication_jobs
                         WHERE state IN ('queued', 'retry')
                         GROUP BY peer_id
                         ORDER BY peer_id",
                    )
                    .map_err(|e| {
                        ApiError::Io(format!("failed to prepare next attempt query: {e}"))
                    })?;

                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })
                    .map_err(|e| {
                        ApiError::Io(format!("failed to query replication next_attempt: {e}"))
                    })?;

                for r in rows {
                    let (peer_id, next_attempt) = r.map_err(|e| {
                        ApiError::Io(format!("failed to read next_attempt row: {e}"))
                    })?;
                    if let Some(entry) = counts.get_mut(&peer_id) {
                        entry.next_attempt_unix_ms = Some(next_attempt);
                    } else {
                        counts.insert(
                            peer_id.clone(),
                            ReplicationPeerStatusRow {
                                peer_id,
                                queued: 0,
                                retry: 0,
                                running: 0,
                                success: 0,
                                failed: 0,
                                next_attempt_unix_ms: Some(next_attempt),
                            },
                        );
                    }
                }
            }

            Ok::<Vec<ReplicationPeerStatusRow>, ApiError>(counts.into_values().collect())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog replication_peer_status panicked".to_string()))?
    }

    pub(crate) async fn list_objects(
        &self,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<CatalogObjectRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;

            let mut out = Vec::new();
            if let Some(cursor) = cursor {
                let mut stmt = conn
                    .prepare(
                        "SELECT object_id, latest_version, updated_at_unix
                         FROM objects
                         WHERE object_id > ?1
                         ORDER BY object_id
                         LIMIT ?2",
                    )
                    .map_err(|e| ApiError::Io(format!("failed to prepare objects query: {e}")))?;

                let rows = stmt
                    .query_map(params![cursor, limit as u64], |row| {
                        Ok(CatalogObjectRow {
                            object_id: row.get(0)?,
                            latest_version: row.get(1)?,
                            updated_at_unix: row.get(2)?,
                        })
                    })
                    .map_err(|e| ApiError::Io(format!("failed to query objects: {e}")))?;
                for r in rows {
                    out.push(
                        r.map_err(|e| ApiError::Io(format!("failed to read objects row: {e}")))?,
                    );
                }
                return Ok(out);
            }

            let mut stmt = conn
                .prepare(
                    "SELECT object_id, latest_version, updated_at_unix
                     FROM objects
                     ORDER BY object_id
                     LIMIT ?1",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare objects query: {e}")))?;

            let rows = stmt
                .query_map(params![limit as u64], |row| {
                    Ok(CatalogObjectRow {
                        object_id: row.get(0)?,
                        latest_version: row.get(1)?,
                        updated_at_unix: row.get(2)?,
                    })
                })
                .map_err(|e| ApiError::Io(format!("failed to query objects: {e}")))?;
            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read objects row: {e}")))?);
            }
            Ok(out)
        })
        .await
        .map_err(|_| ApiError::Internal("catalog list_objects panicked".to_string()))?
    }

    pub(crate) async fn list_versions(
        &self,
        object_id: String,
        limit: usize,
        cursor: Option<String>,
    ) -> Result<Vec<CatalogVersionRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;

            let mut out = Vec::new();
            if let Some(cursor) = cursor {
                let mut stmt = conn
                    .prepare(
                        "SELECT version, object_length, manifest_path, created_at_unix, durability_state
                         FROM versions
                         WHERE object_id = ?1 AND version > ?2
                         ORDER BY version
                         LIMIT ?3",
                    )
                    .map_err(|e| ApiError::Io(format!("failed to prepare versions query: {e}")))?;

                let rows = stmt
                    .query_map(params![object_id, cursor, limit as u64], |row| {
                        Ok(CatalogVersionRow {
                            version: row.get(0)?,
                            object_length: row.get::<_, u64>(1)?,
                            manifest_path: row.get(2)?,
                            created_at_unix: row.get(3)?,
                            durability_state: row.get(4)?,
                        })
                    })
                    .map_err(|e| ApiError::Io(format!("failed to query versions: {e}")))?;

                for r in rows {
                    out.push(
                        r.map_err(|e| ApiError::Io(format!("failed to read versions row: {e}")))?,
                    );
                }
                return Ok(out);
            }

            let mut stmt = conn
                .prepare(
                    "SELECT version, object_length, manifest_path, created_at_unix, durability_state
                     FROM versions
                     WHERE object_id = ?1
                     ORDER BY version
                     LIMIT ?2",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare versions query: {e}")))?;

            let rows = stmt
                .query_map(params![object_id, limit as u64], |row| {
                    Ok(CatalogVersionRow {
                        version: row.get(0)?,
                        object_length: row.get::<_, u64>(1)?,
                        manifest_path: row.get(2)?,
                        created_at_unix: row.get(3)?,
                        durability_state: row.get(4)?,
                    })
                })
                .map_err(|e| ApiError::Io(format!("failed to query versions: {e}")))?;

            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read versions row: {e}")))?);
            }

            Ok(out)
        })
        .await
        .map_err(|_| ApiError::Internal("catalog list_versions panicked".to_string()))?
    }

    pub(crate) async fn get_version_durability_state(
        &self,
        object_id: String,
        version: String,
    ) -> Result<Option<String>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;
            conn.query_row(
                "SELECT durability_state FROM versions WHERE object_id = ?1 AND version = ?2",
                params![object_id, version],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ApiError::Io(format!("failed to query durability_state: {e}")))
        })
        .await
        .map_err(|_| {
            ApiError::Internal("catalog get_version_durability_state panicked".to_string())
        })?
    }

    pub(crate) async fn mark_version_durable(
        &self,
        object_id: String,
        version: String,
    ) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_rw(&db_path)?;
            migrate(&conn)?;
            conn.execute(
                "UPDATE versions
                 SET durability_state = 'durable'
                 WHERE object_id = ?1 AND version = ?2 AND durability_state = 'quorum_pending'",
                params![object_id, version],
            )
            .map_err(|e| ApiError::Io(format!("failed to update durability_state: {e}")))?;
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog mark_version_durable panicked".to_string()))?
    }

    pub(crate) async fn part_health_get(
        &self,
        digest: String,
    ) -> Result<Option<PartHealthRow>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || -> Result<Option<PartHealthRow>, ApiError> {
            let conn = open_ro(&db_path)?;
            let mut stmt = conn
                .prepare(
                    "SELECT digest, size, last_verified_unix, last_result, last_error, last_healed_unix
                     FROM part_health WHERE digest = ?1",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare part_health query: {e}")))?;
            stmt.query_row([digest], |row| {
                Ok(PartHealthRow {
                    digest: row.get(0)?,
                    size: row.get::<_, i64>(1)?.try_into().unwrap_or(0),
                    last_verified_unix_ms: row.get(2)?,
                    last_result: row.get(3)?,
                    last_error: row.get(4)?,
                    last_healed_unix_ms: row.get(5)?,
                })
            })
            .optional()
            .map_err(|e| ApiError::Io(format!("failed to query part health: {e}")))
        })
        .await
        .map_err(|_| ApiError::Internal("catalog part_health_get panicked".to_string()))?
    }

    pub(crate) async fn part_health_upsert(&self, row: PartHealthRow) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
            let conn = open_rw(&db_path)?;
            conn.execute(
                "INSERT INTO part_health (digest, size, last_verified_unix, last_result, last_error, last_healed_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(digest) DO UPDATE SET
                    size = excluded.size,
                    last_verified_unix = excluded.last_verified_unix,
                    last_result = excluded.last_result,
                    last_error = excluded.last_error,
                    last_healed_unix = excluded.last_healed_unix",
                params![
                    row.digest,
                    i64::try_from(row.size).unwrap_or(i64::MAX),
                    row.last_verified_unix_ms,
                    row.last_result,
                    row.last_error,
                    row.last_healed_unix_ms,
                ],
            )
            .map_err(|e| ApiError::Io(format!("failed to upsert part health: {e}")))?;
            Ok(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog part_health_upsert panicked".to_string()))?
    }

    pub(crate) async fn scrub_get_state(&self) -> Result<ScrubStateRow, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || -> Result<ScrubStateRow, ApiError> {
            let conn = open_rw(&db_path)?;
            conn.execute(
                "INSERT OR IGNORE INTO scrub_state (id, cursor, bytes_verified_total, last_run_unix)
                 VALUES (1, '', 0, NULL)",
                [],
            )
            .map_err(|e| ApiError::Io(format!("failed to init scrub_state: {e}")))?;

            let mut stmt = conn
                .prepare(
                    "SELECT cursor, bytes_verified_total, last_run_unix FROM scrub_state WHERE id = 1",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare scrub_state query: {e}")))?;
            stmt.query_row([], |row| {
                Ok(ScrubStateRow {
                    cursor: row.get::<_, String>(0)?,
                    bytes_verified_total: row.get::<_, i64>(1)?.try_into().unwrap_or(0),
                    last_run_unix_ms: row.get(2)?,
                })
            })
            .map_err(|e| ApiError::Io(format!("failed to query scrub_state: {e}")))
        })
        .await
        .map_err(|_| ApiError::Internal("catalog scrub_get_state panicked".to_string()))?
    }

    pub(crate) async fn scrub_update_state(&self, row: ScrubStateRow) -> Result<(), ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
            let conn = open_rw(&db_path)?;
            conn.execute(
                "INSERT INTO scrub_state (id, cursor, bytes_verified_total, last_run_unix)
                 VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET
                    cursor = excluded.cursor,
                    bytes_verified_total = excluded.bytes_verified_total,
                    last_run_unix = excluded.last_run_unix",
                params![
                    row.cursor,
                    i64::try_from(row.bytes_verified_total).unwrap_or(i64::MAX),
                    row.last_run_unix_ms
                ],
            )
            .map_err(|e| ApiError::Io(format!("failed to update scrub_state: {e}")))?;
            Ok(())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog scrub_update_state panicked".to_string()))?
    }

    pub(crate) async fn get_latest_version(
        &self,
        object_id: String,
    ) -> Result<Option<String>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;
            conn.query_row(
                "SELECT latest_version FROM objects WHERE object_id = ?1",
                params![object_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ApiError::Io(format!("failed to query latest_version: {e}")))
        })
        .await
        .map_err(|_| ApiError::Internal("catalog get_latest_version panicked".to_string()))?
    }

    pub(crate) async fn query_by_tag(
        &self,
        tag_k: String,
        tag_v: String,
        limit: usize,
        cursor: Option<(String, String)>,
    ) -> Result<Vec<CatalogTagHit>, ApiError> {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro(&db_path)?;

            let mut out = Vec::new();
            if let Some((cursor_object_id, cursor_version)) = cursor {
                let mut stmt = conn
                    .prepare(
                        "SELECT object_id, version
                         FROM tags
                         WHERE k = ?1 AND v = ?2 AND (object_id > ?3 OR (object_id = ?3 AND version > ?4))
                         ORDER BY object_id, version
                         LIMIT ?5",
                    )
                    .map_err(|e| ApiError::Io(format!("failed to prepare tag query: {e}")))?;

                let rows = stmt
                    .query_map(
                        params![
                            tag_k,
                            tag_v,
                            cursor_object_id,
                            cursor_version,
                            limit as u64
                        ],
                        |row| {
                            Ok(CatalogTagHit {
                                object_id: row.get(0)?,
                                version: row.get(1)?,
                            })
                        },
                    )
                    .map_err(|e| ApiError::Io(format!("failed to query tags: {e}")))?;

                for r in rows {
                    out.push(
                        r.map_err(|e| ApiError::Io(format!("failed to read tags row: {e}")))?,
                    );
                }
                return Ok(out);
            }

            let mut stmt = conn
                .prepare(
                    "SELECT object_id, version
                     FROM tags
                     WHERE k = ?1 AND v = ?2
                     ORDER BY object_id, version
                     LIMIT ?3",
                )
                .map_err(|e| ApiError::Io(format!("failed to prepare tag query: {e}")))?;

            let rows = stmt
                .query_map(params![tag_k, tag_v, limit as u64], |row| {
                    Ok(CatalogTagHit {
                        object_id: row.get(0)?,
                        version: row.get(1)?,
                    })
                })
                .map_err(|e| ApiError::Io(format!("failed to query tags: {e}")))?;

            for r in rows {
                out.push(r.map_err(|e| ApiError::Io(format!("failed to read tags row: {e}")))?);
            }

            Ok(out)
        })
        .await
        .map_err(|_| ApiError::Internal("catalog query_by_tag panicked".to_string()))?
    }

    async fn rebuild(&self, cfg: &ServiceConfig) -> Result<RebuildCounts, ApiError> {
        let snapshot = scan_manifests(cfg).await?;

        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = open_rw(&db_path)?;
            migrate(&conn)?;

            let tx = conn
                .transaction()
                .map_err(|e| ApiError::Io(format!("failed to begin catalog rebuild: {e}")))?;

            tx.execute("DELETE FROM tags", [])
                .map_err(|e| ApiError::Io(format!("failed to clear tags: {e}")))?;
            tx.execute("DELETE FROM versions", [])
                .map_err(|e| ApiError::Io(format!("failed to clear versions: {e}")))?;
            tx.execute("DELETE FROM objects", [])
                .map_err(|e| ApiError::Io(format!("failed to clear objects: {e}")))?;

            for ver in &snapshot.versions {
                tx.execute(
                    "INSERT INTO versions (object_id, version, object_length, manifest_path, created_at_unix, durability_state)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'local')",
                    params![
                        ver.object_id,
                        ver.version,
                        ver.object_length,
                        ver.manifest_path,
                        ver.created_at_unix
                    ],
                )
                .map_err(|e| ApiError::Io(format!("failed to insert versions row: {e}")))?;

                for (k, v) in &ver.tags {
                    tx.execute(
                        "INSERT INTO tags (object_id, version, k, v)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![ver.object_id, ver.version, k, v],
                    )
                    .map_err(|e| ApiError::Io(format!("failed to insert tags row: {e}")))?;
                }
            }

            for obj in &snapshot.objects {
                tx.execute(
                    "INSERT INTO objects (object_id, latest_version, updated_at_unix)
                     VALUES (?1, ?2, ?3)",
                    params![obj.object_id, obj.latest_version, obj.updated_at_unix],
                )
                .map_err(|e| ApiError::Io(format!("failed to insert objects row: {e}")))?;
            }

            tx.commit()
                .map_err(|e| ApiError::Io(format!("failed to commit catalog rebuild: {e}")))?;

            Ok::<_, ApiError>(snapshot.counts())
        })
        .await
        .map_err(|_| ApiError::Internal("catalog rebuild panicked".to_string()))?
    }
}

#[derive(Clone, Debug)]
struct ScannedVersion {
    object_id: String,
    version: String,
    object_length: u64,
    manifest_path: String,
    created_at_unix: i64,
    tags: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
struct ScannedObject {
    object_id: String,
    latest_version: String,
    updated_at_unix: i64,
}

#[derive(Clone, Debug)]
struct ScanSnapshot {
    objects: Vec<ScannedObject>,
    versions: Vec<ScannedVersion>,
}

impl ScanSnapshot {
    fn counts(&self) -> RebuildCounts {
        let tags = self
            .versions
            .iter()
            .map(|v| v.tags.len() as u64)
            .sum::<u64>();
        RebuildCounts {
            objects: self.objects.len() as u64,
            versions: self.versions.len() as u64,
            tags,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RebuildCounts {
    objects: u64,
    versions: u64,
    tags: u64,
}

async fn scan_manifests(cfg: &ServiceConfig) -> Result<ScanSnapshot, ApiError> {
    let objects_root = cfg.manifests_root.join("objects");
    if !objects_root.is_dir() {
        return Ok(ScanSnapshot {
            objects: Vec::new(),
            versions: Vec::new(),
        });
    }

    let mut objects = Vec::new();
    let mut versions = Vec::new();

    let mut obj_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut rd = tokio::fs::read_dir(&objects_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read objects dir: {e}")))?;
    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list objects dir: {e}")))?
    {
        let obj_dir = entry.path();
        if !obj_dir.is_dir() {
            continue;
        }
        let Some(object_id) = obj_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if object_id.starts_with('_') {
            continue;
        }
        obj_entries.push((object_id.to_string(), obj_dir));
    }

    obj_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (object_id, obj_dir) in obj_entries {
        let versions_dir = obj_dir.join("versions");
        if !versions_dir.is_dir() {
            continue;
        }

        let mut found_versions: Vec<String> = Vec::new();
        let mut version_committed_unix_ms: std::collections::BTreeMap<String, i64> =
            std::collections::BTreeMap::new();
        let mut ver_entries: Vec<(String, PathBuf)> = Vec::new();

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
            if !is_hex_64(version) {
                continue;
            }
            ver_entries.push((version.to_string(), ver_dir));
        }

        ver_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

        for (version, ver_dir) in ver_entries {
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

            let manifest = pbv1::ObjectManifest::decode(bytes.as_slice())
                .map_err(|e| ApiError::CorruptData(format!("manifest decode failed: {e}")))?;

            let created_unix_ms = manifest
                .commit
                .as_ref()
                .map(|c| c.committed_unix_ms)
                .unwrap_or(0);

            let manifest_rel = manifest_path
                .strip_prefix(&cfg.manifests_root)
                .unwrap_or(manifest_path.as_path())
                .display()
                .to_string();

            let tags = manifest.tags.into_iter().collect::<Vec<_>>();

            versions.push(ScannedVersion {
                object_id: object_id.clone(),
                version: version.clone(),
                object_length: manifest.object_length,
                manifest_path: manifest_rel,
                created_at_unix: created_unix_ms,
                tags,
            });
            found_versions.push(version.clone());
            version_committed_unix_ms.insert(version, created_unix_ms);
        }

        if found_versions.is_empty() {
            continue;
        }

        let pointer = read_latest_pointer(&obj_dir)
            .await?
            .filter(|v| is_hex_64(v) && version_committed_unix_ms.contains_key(v));
        let latest_version = pointer
            .or_else(|| found_versions.iter().max().cloned())
            .unwrap();
        let updated_at_unix = version_committed_unix_ms
            .get(&latest_version)
            .copied()
            .unwrap_or(0);

        objects.push(ScannedObject {
            object_id,
            latest_version,
            updated_at_unix,
        });
    }

    Ok(ScanSnapshot { objects, versions })
}

async fn read_latest_pointer(obj_dir: &Path) -> Result<Option<String>, ApiError> {
    let path = obj_dir.join("latest");
    if !path.is_file() {
        return Ok(None);
    }
    let text = tokio::fs::read_to_string(&path)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read latest pointer: {e}")))?;
    Ok(Some(text.trim().to_string()))
}

pub(crate) async fn list_objects_fs(
    cfg: &ServiceConfig,
    limit: usize,
    cursor: Option<String>,
) -> Result<Vec<CatalogObjectRow>, ApiError> {
    let objects_root = cfg.manifests_root.join("objects");
    if !objects_root.is_dir() {
        return Ok(Vec::new());
    }

    let mut obj_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut rd = tokio::fs::read_dir(&objects_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read objects dir: {e}")))?;
    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list objects dir: {e}")))?
    {
        let obj_dir = entry.path();
        if !obj_dir.is_dir() {
            continue;
        }
        let Some(object_id) = obj_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if object_id.starts_with('_') {
            continue;
        }
        obj_entries.push((object_id.to_string(), obj_dir));
    }
    obj_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut out = Vec::new();
    for (object_id, obj_dir) in obj_entries {
        if let Some(cursor) = &cursor {
            if object_id <= *cursor {
                continue;
            }
        }
        if out.len() >= limit {
            break;
        }

        let versions_dir = obj_dir.join("versions");
        if !versions_dir.is_dir() {
            continue;
        }

        let pointer = read_latest_pointer(&obj_dir)
            .await?
            .filter(|v| is_hex_64(v));
        let latest_version = match pointer {
            Some(v) => v,
            None => {
                let mut versions: Vec<String> = Vec::new();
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
                    if !is_hex_64(version) {
                        continue;
                    }
                    versions.push(version.to_string());
                }
                versions.sort();
                let Some(v) = versions.last().cloned() else {
                    continue;
                };
                v
            }
        };

        let manifest_path = obj_dir
            .join("versions")
            .join(&latest_version)
            .join("manifest.pb");
        let updated_at_unix = if manifest_path.is_file() {
            let bytes = tokio::fs::read(&manifest_path).await.map_err(|e| {
                ApiError::Io(format!(
                    "failed to read manifest {}: {e}",
                    manifest_path.display()
                ))
            })?;
            let manifest = pbv1::ObjectManifest::decode(bytes.as_slice())
                .map_err(|e| ApiError::CorruptData(format!("manifest decode failed: {e}")))?;
            manifest
                .commit
                .as_ref()
                .map(|c| c.committed_unix_ms)
                .unwrap_or(0)
        } else {
            0
        };

        out.push(CatalogObjectRow {
            object_id,
            latest_version,
            updated_at_unix,
        });
    }

    Ok(out)
}

pub(crate) async fn list_versions_fs(
    cfg: &ServiceConfig,
    object_id: &str,
    limit: usize,
    cursor: Option<String>,
) -> Result<Vec<CatalogVersionRow>, ApiError> {
    let versions_dir = cfg
        .manifests_root
        .join("objects")
        .join(object_id)
        .join("versions");
    if !versions_dir.is_dir() {
        return Err(ApiError::NotFound(format!("object not found: {object_id}")));
    }

    let mut ver_entries: Vec<(String, PathBuf)> = Vec::new();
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
        if !is_hex_64(version) {
            continue;
        }
        ver_entries.push((version.to_string(), ver_dir));
    }
    ver_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut out = Vec::new();
    for (version, ver_dir) in ver_entries {
        if let Some(cursor) = &cursor {
            if version <= *cursor {
                continue;
            }
        }
        if out.len() >= limit {
            break;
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
        let manifest = pbv1::ObjectManifest::decode(bytes.as_slice())
            .map_err(|e| ApiError::CorruptData(format!("manifest decode failed: {e}")))?;
        let created_at_unix = manifest
            .commit
            .as_ref()
            .map(|c| c.committed_unix_ms)
            .unwrap_or(0);

        let manifest_rel = manifest_path
            .strip_prefix(&cfg.manifests_root)
            .unwrap_or(manifest_path.as_path())
            .display()
            .to_string();

        out.push(CatalogVersionRow {
            version,
            object_length: manifest.object_length,
            manifest_path: manifest_rel,
            created_at_unix,
            durability_state: "local".to_string(),
        });
    }

    Ok(out)
}

pub(crate) async fn get_latest_version_fs(
    cfg: &ServiceConfig,
    object_id: &str,
) -> Result<Option<String>, ApiError> {
    let obj_dir = cfg.manifests_root.join("objects").join(object_id);
    if !obj_dir.is_dir() {
        return Ok(None);
    }

    if let Some(v) = read_latest_pointer(&obj_dir)
        .await?
        .filter(|v| is_hex_64(v))
    {
        return Ok(Some(v));
    }

    let versions_dir = obj_dir.join("versions");
    if !versions_dir.is_dir() {
        return Ok(None);
    }

    let mut versions: Vec<String> = Vec::new();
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
        if !is_hex_64(version) {
            continue;
        }
        versions.push(version.to_string());
    }
    versions.sort();
    Ok(versions.last().cloned())
}

pub(crate) async fn query_by_tag_fs(
    cfg: &ServiceConfig,
    tag_k: &str,
    tag_v: &str,
    limit: usize,
    cursor: Option<(String, String)>,
) -> Result<Vec<CatalogTagHit>, ApiError> {
    let objects_root = cfg.manifests_root.join("objects");
    if !objects_root.is_dir() {
        return Ok(Vec::new());
    }

    let (cursor_object_id, cursor_version) = cursor.unwrap_or_default();

    let mut obj_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut rd = tokio::fs::read_dir(&objects_root)
        .await
        .map_err(|e| ApiError::Io(format!("failed to read objects dir: {e}")))?;
    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| ApiError::Io(format!("failed to list objects dir: {e}")))?
    {
        let obj_dir = entry.path();
        if !obj_dir.is_dir() {
            continue;
        }
        let Some(object_id) = obj_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if object_id.starts_with('_') {
            continue;
        }
        obj_entries.push((object_id.to_string(), obj_dir));
    }
    obj_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut out = Vec::new();
    for (object_id, obj_dir) in obj_entries {
        if !cursor_object_id.is_empty() && object_id < cursor_object_id {
            continue;
        }

        let versions_dir = obj_dir.join("versions");
        if !versions_dir.is_dir() {
            continue;
        }

        let mut ver_entries: Vec<(String, PathBuf)> = Vec::new();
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
            if !is_hex_64(version) {
                continue;
            }
            ver_entries.push((version.to_string(), ver_dir));
        }
        ver_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

        for (version, ver_dir) in ver_entries {
            if object_id == cursor_object_id
                && !cursor_version.is_empty()
                && version <= cursor_version
            {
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
            let manifest = pbv1::ObjectManifest::decode(bytes.as_slice())
                .map_err(|e| ApiError::CorruptData(format!("manifest decode failed: {e}")))?;

            if manifest.tags.get(tag_k).is_some_and(|v| v == tag_v) {
                out.push(CatalogTagHit {
                    object_id: object_id.clone(),
                    version: version.clone(),
                });
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
    }

    Ok(out)
}

fn migrate(conn: &Connection) -> Result<(), ApiError> {
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| ApiError::Io(format!("failed to read catalog schema version: {e}")))?;
    let expected: i64 = CATALOG_SCHEMA_VERSION as i64;
    if version > expected {
        return Err(ApiError::Internal(format!(
            "catalog schema version too new (have={version} want={expected})"
        )));
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS objects (
            object_id TEXT PRIMARY KEY,
            latest_version TEXT NOT NULL,
            updated_at_unix INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS versions (
            object_id TEXT NOT NULL,
            version TEXT NOT NULL,
            object_length INTEGER NOT NULL,
            manifest_path TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL,
            durability_state TEXT NOT NULL DEFAULT 'local',
            PRIMARY KEY (object_id, version)
        );

        CREATE TABLE IF NOT EXISTS tags (
            object_id TEXT NOT NULL,
            version TEXT NOT NULL,
            k TEXT NOT NULL,
            v TEXT NOT NULL,
            PRIMARY KEY (object_id, version, k)
        );

        CREATE INDEX IF NOT EXISTS tags_kv_idx ON tags(k, v, object_id, version);
        CREATE INDEX IF NOT EXISTS tags_object_version_idx ON tags(object_id, version);",
    )
    .map_err(|e| ApiError::Io(format!("failed to migrate catalog schema: {e}")))?;

    // Backfill column for older schemas.
    if !table_has_column(conn, "versions", "durability_state")? {
        conn.execute_batch(
            "ALTER TABLE versions ADD COLUMN durability_state TEXT NOT NULL DEFAULT 'local';",
        )
        .map_err(|e| ApiError::Io(format!("failed to add durability_state column: {e}")))?;
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS replication_jobs (
            object_id TEXT NOT NULL,
            version TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            state TEXT NOT NULL,
            attempt_count INTEGER NOT NULL,
            next_attempt_unix INTEGER NOT NULL,
            enqueued_at_unix INTEGER NOT NULL,
            last_error TEXT,
            PRIMARY KEY (object_id, version, peer_id)
        );

        CREATE TABLE IF NOT EXISTS replication_acks (
            object_id TEXT NOT NULL,
            version TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            acked_at_unix INTEGER NOT NULL,
            PRIMARY KEY (object_id, version, peer_id)
        );

        CREATE INDEX IF NOT EXISTS replication_jobs_due_idx
            ON replication_jobs(state, next_attempt_unix, peer_id);
        CREATE INDEX IF NOT EXISTS replication_acks_object_idx
            ON replication_acks(object_id, version, peer_id);",
    )
    .map_err(|e| ApiError::Io(format!("failed to migrate replication schema: {e}")))?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS part_health (
            digest TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            last_verified_unix INTEGER,
            last_result TEXT,
            last_error TEXT,
            last_healed_unix INTEGER
        );

        CREATE INDEX IF NOT EXISTS part_health_verified_idx
            ON part_health(last_verified_unix, digest);

        CREATE TABLE IF NOT EXISTS scrub_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            cursor TEXT NOT NULL,
            bytes_verified_total INTEGER NOT NULL,
            last_run_unix INTEGER
        );",
    )
    .map_err(|e| ApiError::Io(format!("failed to migrate scrubber schema: {e}")))?;

    if version != expected {
        conn.pragma_update(None, "user_version", expected)
            .map_err(|e| ApiError::Io(format!("failed to update catalog schema version: {e}")))?;
    }

    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, ApiError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| ApiError::Io(format!("failed to inspect table {table}: {e}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| ApiError::Io(format!("failed to query table info for {table}: {e}")))?;

    while let Some(row) = rows
        .next()
        .map_err(|e| ApiError::Io(format!("failed to read table info row: {e}")))?
    {
        let name: String = row
            .get(1)
            .map_err(|e| ApiError::Io(format!("failed to read table info column name: {e}")))?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn open_ro(path: &Path) -> Result<Connection, ApiError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| ApiError::Io(format!("failed to open catalog db (ro): {e}")))?;
    apply_pragmas_ro(&conn)?;
    Ok(conn)
}

fn open_rw(path: &Path) -> Result<Connection, ApiError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| ApiError::Io(format!("failed to open catalog db (rw): {e}")))?;
    apply_pragmas_rw(&conn)?;
    Ok(conn)
}

fn apply_pragmas_ro(conn: &Connection) -> Result<(), ApiError> {
    conn.pragma_update(None, "busy_timeout", 5000_i64)
        .map_err(|e| ApiError::Io(format!("failed to set sqlite busy_timeout: {e}")))?;
    Ok(())
}

fn apply_pragmas_rw(conn: &Connection) -> Result<(), ApiError> {
    conn.pragma_update(None, "busy_timeout", 5000_i64)
        .map_err(|e| ApiError::Io(format!("failed to set sqlite busy_timeout: {e}")))?;
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    Ok(())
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
