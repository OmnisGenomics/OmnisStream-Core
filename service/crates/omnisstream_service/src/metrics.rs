use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};

use crate::error::ApiError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Healthz,
    Metrics,
    ObjectsList,
    ObjectsQuery,
    ObjectsVersions,
    ObjectsLatest,
    Manifest,
    Part,
    Cat,
    UploadCreate,
    UploadGet,
    UploadAbort,
    UploadPutPart,
    UploadComplete,
    AdminGcRun,
    AdminGcStatus,
    AdminUploadsExpire,
    AdminCatalogRebuild,
    AdminCatalogStatus,
    AdminScrubRun,
    AdminScrubStatus,
    AdminPartHealth,
    AdminReplicationStatus,
    AdminReplicationVersionStatus,
    AdminStorageGeometry,
    ReplicationPutPart,
    ReplicationPutManifest,
    ReplicationSetLatest,
    Unknown,
}

impl Route {
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Healthz => "healthz",
            Route::Metrics => "metrics",
            Route::ObjectsList => "objects_list",
            Route::ObjectsQuery => "objects_query",
            Route::ObjectsVersions => "objects_versions",
            Route::ObjectsLatest => "objects_latest",
            Route::Manifest => "manifest",
            Route::Part => "part",
            Route::Cat => "cat",
            Route::UploadCreate => "upload_create",
            Route::UploadGet => "upload_get",
            Route::UploadAbort => "upload_abort",
            Route::UploadPutPart => "upload_put_part",
            Route::UploadComplete => "upload_complete",
            Route::AdminGcRun => "admin_gc_run",
            Route::AdminGcStatus => "admin_gc_status",
            Route::AdminUploadsExpire => "admin_uploads_expire",
            Route::AdminCatalogRebuild => "admin_catalog_rebuild",
            Route::AdminCatalogStatus => "admin_catalog_status",
            Route::AdminScrubRun => "admin_scrub_run",
            Route::AdminScrubStatus => "admin_scrub_status",
            Route::AdminPartHealth => "admin_part_health",
            Route::AdminReplicationStatus => "admin_replication_status",
            Route::AdminReplicationVersionStatus => "admin_replication_version_status",
            Route::AdminStorageGeometry => "admin_storage_geometry",
            Route::ReplicationPutPart => "replication_put_part",
            Route::ReplicationPutManifest => "replication_put_manifest",
            Route::ReplicationSetLatest => "replication_set_latest",
            Route::Unknown => "unknown",
        }
    }

    pub fn is_read(self) -> bool {
        matches!(self, Route::Manifest | Route::Part | Route::Cat)
    }

    pub fn from_request(method: &Method, path: &str) -> Self {
        if path == "/healthz" {
            return Route::Healthz;
        }
        if path == "/metrics" {
            return Route::Metrics;
        }

        if path == "/v1/objects" && method == Method::GET {
            return Route::ObjectsList;
        }
        if path == "/v1/objects/query" && method == Method::GET {
            return Route::ObjectsQuery;
        }
        if path.starts_with("/v1/objects/") && path.ends_with("/versions") && method == Method::GET
        {
            return Route::ObjectsVersions;
        }
        if path.starts_with("/v1/objects/") && path.ends_with("/latest") && method == Method::GET {
            return Route::ObjectsLatest;
        }

        if path.starts_with("/v1/parts/") {
            return Route::Part;
        }
        if path.starts_with("/v1/objects/") && path.ends_with("/manifest") {
            return Route::Manifest;
        }
        if path.starts_with("/v1/objects/") && path.ends_with("/cat") {
            return Route::Cat;
        }

        if path == "/v1/admin/gc/run" && method == Method::POST {
            return Route::AdminGcRun;
        }
        if path == "/v1/admin/gc/status" && method == Method::GET {
            return Route::AdminGcStatus;
        }
        if path == "/v1/admin/uploads/expire" && method == Method::POST {
            return Route::AdminUploadsExpire;
        }
        if path == "/v1/admin/catalog/rebuild" && method == Method::POST {
            return Route::AdminCatalogRebuild;
        }
        if path == "/v1/admin/catalog/status" && method == Method::GET {
            return Route::AdminCatalogStatus;
        }
        if path == "/v1/admin/scrub/run" && method == Method::POST {
            return Route::AdminScrubRun;
        }
        if path == "/v1/admin/scrub/status" && method == Method::GET {
            return Route::AdminScrubStatus;
        }
        if path.starts_with("/v1/admin/parts/")
            && path.ends_with("/health")
            && method == Method::GET
        {
            return Route::AdminPartHealth;
        }
        if path == "/v1/admin/replication/status" && method == Method::GET {
            return Route::AdminReplicationStatus;
        }
        if path.starts_with("/v1/admin/objects/")
            && path.ends_with("/replication")
            && method == Method::GET
        {
            return Route::AdminReplicationVersionStatus;
        }
        if path == "/v1/admin/storage/geometry" && method == Method::GET {
            return Route::AdminStorageGeometry;
        }

        if path.starts_with("/v1/replication/parts/") && method == Method::PUT {
            return Route::ReplicationPutPart;
        }
        if path.starts_with("/v1/replication/objects/") && method == Method::PUT {
            if path.ends_with("/manifest") {
                return Route::ReplicationPutManifest;
            }
            if path.ends_with("/latest") {
                return Route::ReplicationSetLatest;
            }
        }

        if path == "/v1/uploads" && method == Method::POST {
            return Route::UploadCreate;
        }

        if path.starts_with("/v1/uploads/") {
            if path.ends_with("/complete") && method == Method::POST {
                return Route::UploadComplete;
            }
            if path.contains("/parts/") && method == Method::PUT {
                return Route::UploadPutPart;
            }

            if method == Method::GET {
                return Route::UploadGet;
            }
            if method == Method::DELETE {
                return Route::UploadAbort;
            }
        }

        Route::Unknown
    }

    fn idx(self) -> usize {
        match self {
            Route::Healthz => 0,
            Route::Metrics => 1,
            Route::ObjectsList => 2,
            Route::ObjectsQuery => 3,
            Route::ObjectsVersions => 4,
            Route::ObjectsLatest => 5,
            Route::Manifest => 6,
            Route::Part => 7,
            Route::Cat => 8,
            Route::UploadCreate => 9,
            Route::UploadGet => 10,
            Route::UploadAbort => 11,
            Route::UploadPutPart => 12,
            Route::UploadComplete => 13,
            Route::AdminGcRun => 14,
            Route::AdminGcStatus => 15,
            Route::AdminUploadsExpire => 16,
            Route::AdminCatalogRebuild => 17,
            Route::AdminCatalogStatus => 18,
            Route::AdminScrubRun => 19,
            Route::AdminScrubStatus => 20,
            Route::AdminPartHealth => 21,
            Route::AdminReplicationStatus => 22,
            Route::AdminReplicationVersionStatus => 23,
            Route::AdminStorageGeometry => 24,
            Route::ReplicationPutPart => 25,
            Route::ReplicationPutManifest => 26,
            Route::ReplicationSetLatest => 27,
            Route::Unknown => 28,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusLabel {
    S200,
    S206,
    S304,
    S400,
    S401,
    S403,
    S404,
    S409,
    S413,
    S416,
    S429,
    S500,
    Other,
}

impl StatusLabel {
    fn as_str(self) -> &'static str {
        match self {
            StatusLabel::S200 => "200",
            StatusLabel::S206 => "206",
            StatusLabel::S304 => "304",
            StatusLabel::S400 => "400",
            StatusLabel::S401 => "401",
            StatusLabel::S403 => "403",
            StatusLabel::S404 => "404",
            StatusLabel::S409 => "409",
            StatusLabel::S413 => "413",
            StatusLabel::S416 => "416",
            StatusLabel::S429 => "429",
            StatusLabel::S500 => "500",
            StatusLabel::Other => "other",
        }
    }

    fn from_status(status: StatusCode) -> Self {
        match status.as_u16() {
            200 => StatusLabel::S200,
            206 => StatusLabel::S206,
            304 => StatusLabel::S304,
            400 => StatusLabel::S400,
            401 => StatusLabel::S401,
            403 => StatusLabel::S403,
            404 => StatusLabel::S404,
            409 => StatusLabel::S409,
            413 => StatusLabel::S413,
            416 => StatusLabel::S416,
            429 => StatusLabel::S429,
            500 => StatusLabel::S500,
            _ => StatusLabel::Other,
        }
    }

    fn idx(self) -> usize {
        match self {
            StatusLabel::S200 => 0,
            StatusLabel::S206 => 1,
            StatusLabel::S304 => 2,
            StatusLabel::S400 => 3,
            StatusLabel::S401 => 4,
            StatusLabel::S403 => 5,
            StatusLabel::S404 => 6,
            StatusLabel::S409 => 7,
            StatusLabel::S413 => 8,
            StatusLabel::S416 => 9,
            StatusLabel::S429 => 10,
            StatusLabel::S500 => 11,
            StatusLabel::Other => 12,
        }
    }
}

const ROUTE_COUNT: usize = 29;
const STATUS_COUNT: usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageRootLabel {
    Parts,
    Manifests,
}

impl StorageRootLabel {
    fn as_str(self) -> &'static str {
        match self {
            StorageRootLabel::Parts => "parts",
            StorageRootLabel::Manifests => "manifests",
        }
    }

    fn idx(self) -> usize {
        match self {
            StorageRootLabel::Parts => 0,
            StorageRootLabel::Manifests => 1,
        }
    }
}

const STORAGE_ROOT_COUNT: usize = 2;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StorageGeometryGaugeValues {
    pub filesystem_block_bytes: Option<u64>,
    pub device_logical_block_bytes: Option<u64>,
    pub device_physical_block_bytes: Option<u64>,
    pub device_optimal_io_bytes: Option<u64>,
    pub mdraid_chunk_bytes: Option<u64>,
    pub mdraid_stripe_bytes: Option<u64>,
    pub alignment_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskBackendLabel {
    Posix,
    Uring,
}

impl DiskBackendLabel {
    fn as_str(self) -> &'static str {
        match self {
            DiskBackendLabel::Posix => "posix",
            DiskBackendLabel::Uring => "uring",
        }
    }

    fn idx(self) -> usize {
        match self {
            DiskBackendLabel::Posix => 0,
            DiskBackendLabel::Uring => 1,
        }
    }

    fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "uring" => DiskBackendLabel::Uring,
            _ => DiskBackendLabel::Posix,
        }
    }
}

const DISK_BACKEND_COUNT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthRejectReason {
    Disabled,
    MissingHeader,
    InvalidHeader,
    InvalidToken,
    MissingPeerIdentity,
    UnknownPeerIdentity,
}

impl AuthRejectReason {
    fn as_str(self) -> &'static str {
        match self {
            AuthRejectReason::Disabled => "disabled",
            AuthRejectReason::MissingHeader => "missing_header",
            AuthRejectReason::InvalidHeader => "invalid_header",
            AuthRejectReason::InvalidToken => "invalid_token",
            AuthRejectReason::MissingPeerIdentity => "missing_peer_identity",
            AuthRejectReason::UnknownPeerIdentity => "unknown_peer_identity",
        }
    }

    fn idx(self) -> usize {
        match self {
            AuthRejectReason::Disabled => 0,
            AuthRejectReason::MissingHeader => 1,
            AuthRejectReason::InvalidHeader => 2,
            AuthRejectReason::InvalidToken => 3,
            AuthRejectReason::MissingPeerIdentity => 4,
            AuthRejectReason::UnknownPeerIdentity => 5,
        }
    }
}

const AUTH_REJECT_REASON_COUNT: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HealFailReason {
    Http,
    Timeout,
    DigestMismatch,
    NotAllowed,
}

impl HealFailReason {
    fn as_str(self) -> &'static str {
        match self {
            HealFailReason::Http => "http",
            HealFailReason::Timeout => "timeout",
            HealFailReason::DigestMismatch => "digest_mismatch",
            HealFailReason::NotAllowed => "not_allowed",
        }
    }

    fn idx(self) -> usize {
        match self {
            HealFailReason::Http => 0,
            HealFailReason::Timeout => 1,
            HealFailReason::DigestMismatch => 2,
            HealFailReason::NotAllowed => 3,
        }
    }
}

const HEAL_FAIL_REASON_COUNT: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuorumCompleteResult {
    Ok,
    Timeout,
    Error,
}

impl QuorumCompleteResult {
    fn as_str(self) -> &'static str {
        match self {
            QuorumCompleteResult::Ok => "ok",
            QuorumCompleteResult::Timeout => "timeout",
            QuorumCompleteResult::Error => "error",
        }
    }

    fn idx(self) -> usize {
        match self {
            QuorumCompleteResult::Ok => 0,
            QuorumCompleteResult::Timeout => 1,
            QuorumCompleteResult::Error => 2,
        }
    }
}

const QUORUM_COMPLETE_RESULT_COUNT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScrubPartResult {
    Ok,
    Corrupt,
    IoError,
}

impl ScrubPartResult {
    fn as_str(self) -> &'static str {
        match self {
            ScrubPartResult::Ok => "ok",
            ScrubPartResult::Corrupt => "corrupt",
            ScrubPartResult::IoError => "io_error",
        }
    }

    fn idx(self) -> usize {
        match self {
            ScrubPartResult::Ok => 0,
            ScrubPartResult::Corrupt => 1,
            ScrubPartResult::IoError => 2,
        }
    }
}

const SCRUB_PART_RESULT_COUNT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScrubHealResult {
    Success,
    Failure,
}

impl ScrubHealResult {
    fn as_str(self) -> &'static str {
        match self {
            ScrubHealResult::Success => "success",
            ScrubHealResult::Failure => "failure",
        }
    }

    fn idx(self) -> usize {
        match self {
            ScrubHealResult::Success => 0,
            ScrubHealResult::Failure => 1,
        }
    }
}

const SCRUB_HEAL_RESULT_COUNT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplicationFailReason {
    Unauthorized,
    Forbidden,
    InvalidArgument,
    NotFound,
    Conflict,
    CorruptData,
    PayloadTooLarge,
    TooManyRequests,
    IoError,
    Internal,
}

impl ReplicationFailReason {
    fn as_str(self) -> &'static str {
        match self {
            ReplicationFailReason::Unauthorized => "unauthorized",
            ReplicationFailReason::Forbidden => "forbidden",
            ReplicationFailReason::InvalidArgument => "invalid_argument",
            ReplicationFailReason::NotFound => "not_found",
            ReplicationFailReason::Conflict => "conflict",
            ReplicationFailReason::CorruptData => "corrupt_data",
            ReplicationFailReason::PayloadTooLarge => "payload_too_large",
            ReplicationFailReason::TooManyRequests => "too_many_requests",
            ReplicationFailReason::IoError => "io_error",
            ReplicationFailReason::Internal => "internal",
        }
    }

    fn idx(self) -> usize {
        match self {
            ReplicationFailReason::Unauthorized => 0,
            ReplicationFailReason::Forbidden => 1,
            ReplicationFailReason::InvalidArgument => 2,
            ReplicationFailReason::NotFound => 3,
            ReplicationFailReason::Conflict => 4,
            ReplicationFailReason::CorruptData => 5,
            ReplicationFailReason::PayloadTooLarge => 6,
            ReplicationFailReason::TooManyRequests => 7,
            ReplicationFailReason::IoError => 8,
            ReplicationFailReason::Internal => 9,
        }
    }

    fn from_error(err: &ApiError) -> Self {
        match err {
            ApiError::Unauthorized(_) => ReplicationFailReason::Unauthorized,
            ApiError::Forbidden(_) => ReplicationFailReason::Forbidden,
            ApiError::InvalidArgument(_) => ReplicationFailReason::InvalidArgument,
            ApiError::NotFound(_) => ReplicationFailReason::NotFound,
            ApiError::Conflict(_) => ReplicationFailReason::Conflict,
            ApiError::RangeNotSatisfiable(_) => ReplicationFailReason::InvalidArgument,
            ApiError::CorruptData(_) => ReplicationFailReason::CorruptData,
            ApiError::PayloadTooLarge(_) => ReplicationFailReason::PayloadTooLarge,
            ApiError::TooManyRequests(_) => ReplicationFailReason::TooManyRequests,
            ApiError::Io(_) => ReplicationFailReason::IoError,
            ApiError::Internal(_) => ReplicationFailReason::Internal,
        }
    }
}

const REPLICATION_FAIL_REASON_COUNT: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogQueryRoute {
    Objects,
    Versions,
    Latest,
    TagQuery,
}

impl CatalogQueryRoute {
    fn as_str(self) -> &'static str {
        match self {
            CatalogQueryRoute::Objects => "objects",
            CatalogQueryRoute::Versions => "versions",
            CatalogQueryRoute::Latest => "latest",
            CatalogQueryRoute::TagQuery => "tag_query",
        }
    }

    fn idx(self) -> usize {
        match self {
            CatalogQueryRoute::Objects => 0,
            CatalogQueryRoute::Versions => 1,
            CatalogQueryRoute::Latest => 2,
            CatalogQueryRoute::TagQuery => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogQueryResult {
    Ok,
    NotFound,
    Disabled,
    Error,
}

impl CatalogQueryResult {
    fn as_str(self) -> &'static str {
        match self {
            CatalogQueryResult::Ok => "ok",
            CatalogQueryResult::NotFound => "not_found",
            CatalogQueryResult::Disabled => "disabled",
            CatalogQueryResult::Error => "error",
        }
    }

    fn idx(self) -> usize {
        match self {
            CatalogQueryResult::Ok => 0,
            CatalogQueryResult::NotFound => 1,
            CatalogQueryResult::Disabled => 2,
            CatalogQueryResult::Error => 3,
        }
    }
}

const CATALOG_QUERY_ROUTE_COUNT: usize = 4;
const CATALOG_QUERY_RESULT_COUNT: usize = 4;

const HIST_BUCKETS_MICROS: &[u64] = &[
    1_000,      // 1ms
    5_000,      // 5ms
    10_000,     // 10ms
    50_000,     // 50ms
    100_000,    // 100ms
    500_000,    // 500ms
    1_000_000,  // 1s
    5_000_000,  // 5s
    10_000_000, // 10s
];

#[derive(Debug)]
pub struct Metrics {
    requests_total: [AtomicU64; ROUTE_COUNT * STATUS_COUNT],
    bytes_served_total: [AtomicU64; ROUTE_COUNT],
    bytes_received_total: AtomicU64,

    healed_parts_total: AtomicU64,
    healed_bytes_total: AtomicU64,
    healed_fail_total: [AtomicU64; HEAL_FAIL_REASON_COUNT],
    healed_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    healed_seconds_sum_micros: AtomicU64,
    healed_seconds_count: AtomicU64,

    quorum_complete_total: [AtomicU64; QUORUM_COMPLETE_RESULT_COUNT],
    quorum_complete_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    quorum_complete_seconds_sum_micros: AtomicU64,
    quorum_complete_seconds_count: AtomicU64,
    quorum_waiting_current: AtomicU64,

    scrub_verified_bytes_total: AtomicU64,
    scrub_verified_parts_total: [AtomicU64; SCRUB_PART_RESULT_COUNT],
    scrub_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    scrub_seconds_sum_micros: AtomicU64,
    scrub_seconds_count: AtomicU64,
    scrub_heal_total: [AtomicU64; SCRUB_HEAL_RESULT_COUNT],

    auth_reject_total: [AtomicU64; ROUTE_COUNT * AUTH_REJECT_REASON_COUNT],

    replication_runs_success_total: AtomicU64,
    replication_runs_failure_total: AtomicU64,
    replication_bytes_sent_total: AtomicU64,
    replication_parts_sent_total: AtomicU64,
    replication_missing_parts_total: AtomicU64,
    replication_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    replication_seconds_sum_micros: AtomicU64,
    replication_seconds_count: AtomicU64,
    replication_fail_total: [AtomicU64; REPLICATION_FAIL_REASON_COUNT],

    replication_peer_metrics: Mutex<BTreeMap<String, Arc<PeerReplicationMetrics>>>,

    uploads_created_total: AtomicU64,
    uploads_completed_total: AtomicU64,
    uploads_aborted_total: AtomicU64,

    parts_received_total: AtomicU64,
    part_put_idempotent_total: AtomicU64,
    part_put_conflict_total: AtomicU64,
    part_put_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    part_put_seconds_sum_micros: AtomicU64,
    part_put_seconds_count: AtomicU64,

    part_verify_fail_total: AtomicU64,
    part_verify_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    part_verify_seconds_sum_micros: AtomicU64,
    part_verify_seconds_count: AtomicU64,

    disk_read_seconds_bucket:
        [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT * HIST_BUCKETS_MICROS.len()],
    disk_read_seconds_sum_micros: [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT],
    disk_read_seconds_count: [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT],

    disk_write_seconds_bucket:
        [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT * HIST_BUCKETS_MICROS.len()],
    disk_write_seconds_sum_micros: [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT],
    disk_write_seconds_count: [AtomicU64; DISK_BACKEND_COUNT * ROUTE_COUNT],

    uring_inflight: AtomicU64,
    uring_queue_depth: AtomicU64,
    uring_buffer_wait_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    uring_buffer_wait_seconds_sum_micros: AtomicU64,
    uring_buffer_wait_seconds_count: AtomicU64,

    gc_runs_success_total: AtomicU64,
    gc_runs_failure_total: AtomicU64,
    gc_marked_parts: AtomicU64,
    gc_swept_parts: AtomicU64,
    gc_swept_bytes_total: AtomicU64,

    uploads_expired_total: AtomicU64,
    quota_reject_total: AtomicU64,

    catalog_rebuild_success_total: AtomicU64,
    catalog_rebuild_failure_total: AtomicU64,
    catalog_rebuild_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    catalog_rebuild_seconds_sum_micros: AtomicU64,
    catalog_rebuild_seconds_count: AtomicU64,

    catalog_query_total: [AtomicU64; CATALOG_QUERY_ROUTE_COUNT * CATALOG_QUERY_RESULT_COUNT],
    catalog_db_errors_total: AtomicU64,

    parts_bytes_current: AtomicU64,
    parts_soft_limit_bytes: AtomicU64,
    parts_hard_limit_bytes: AtomicU64,
    parts_soft_exceeded: AtomicU64,

    storage_fs_block_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_dev_logical_block_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_dev_physical_block_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_dev_optimal_io_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_mdraid_chunk_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_mdraid_stripe_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
    storage_alignment_bytes: [AtomicU64; STORAGE_ROOT_COUNT],
}

#[derive(Debug)]
struct PeerReplicationMetrics {
    queue_depth: AtomicU64,
    job_success_total: AtomicU64,
    job_failure_total: AtomicU64,
    job_retry_total: AtomicU64,
    lag_seconds_bucket: [AtomicU64; HIST_BUCKETS_MICROS.len()],
    lag_seconds_sum_micros: AtomicU64,
    lag_seconds_count: AtomicU64,
}

impl PeerReplicationMetrics {
    fn new() -> Self {
        Self {
            queue_depth: AtomicU64::new(0),
            job_success_total: AtomicU64::new(0),
            job_failure_total: AtomicU64::new(0),
            job_retry_total: AtomicU64::new(0),
            lag_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            lag_seconds_sum_micros: AtomicU64::new(0),
            lag_seconds_count: AtomicU64::new(0),
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            requests_total: std::array::from_fn(|_| AtomicU64::new(0)),
            bytes_served_total: std::array::from_fn(|_| AtomicU64::new(0)),
            bytes_received_total: AtomicU64::new(0),

            healed_parts_total: AtomicU64::new(0),
            healed_bytes_total: AtomicU64::new(0),
            healed_fail_total: std::array::from_fn(|_| AtomicU64::new(0)),
            healed_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            healed_seconds_sum_micros: AtomicU64::new(0),
            healed_seconds_count: AtomicU64::new(0),

            quorum_complete_total: std::array::from_fn(|_| AtomicU64::new(0)),
            quorum_complete_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            quorum_complete_seconds_sum_micros: AtomicU64::new(0),
            quorum_complete_seconds_count: AtomicU64::new(0),
            quorum_waiting_current: AtomicU64::new(0),

            scrub_verified_bytes_total: AtomicU64::new(0),
            scrub_verified_parts_total: std::array::from_fn(|_| AtomicU64::new(0)),
            scrub_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            scrub_seconds_sum_micros: AtomicU64::new(0),
            scrub_seconds_count: AtomicU64::new(0),
            scrub_heal_total: std::array::from_fn(|_| AtomicU64::new(0)),

            auth_reject_total: std::array::from_fn(|_| AtomicU64::new(0)),

            replication_runs_success_total: AtomicU64::new(0),
            replication_runs_failure_total: AtomicU64::new(0),
            replication_bytes_sent_total: AtomicU64::new(0),
            replication_parts_sent_total: AtomicU64::new(0),
            replication_missing_parts_total: AtomicU64::new(0),
            replication_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            replication_seconds_sum_micros: AtomicU64::new(0),
            replication_seconds_count: AtomicU64::new(0),
            replication_fail_total: std::array::from_fn(|_| AtomicU64::new(0)),

            replication_peer_metrics: Mutex::new(BTreeMap::new()),

            uploads_created_total: AtomicU64::new(0),
            uploads_completed_total: AtomicU64::new(0),
            uploads_aborted_total: AtomicU64::new(0),
            parts_received_total: AtomicU64::new(0),
            part_put_idempotent_total: AtomicU64::new(0),
            part_put_conflict_total: AtomicU64::new(0),
            part_put_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            part_put_seconds_sum_micros: AtomicU64::new(0),
            part_put_seconds_count: AtomicU64::new(0),
            part_verify_fail_total: AtomicU64::new(0),
            part_verify_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            part_verify_seconds_sum_micros: AtomicU64::new(0),
            part_verify_seconds_count: AtomicU64::new(0),

            disk_read_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            disk_read_seconds_sum_micros: std::array::from_fn(|_| AtomicU64::new(0)),
            disk_read_seconds_count: std::array::from_fn(|_| AtomicU64::new(0)),

            disk_write_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            disk_write_seconds_sum_micros: std::array::from_fn(|_| AtomicU64::new(0)),
            disk_write_seconds_count: std::array::from_fn(|_| AtomicU64::new(0)),

            uring_inflight: AtomicU64::new(0),
            uring_queue_depth: AtomicU64::new(0),
            uring_buffer_wait_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            uring_buffer_wait_seconds_sum_micros: AtomicU64::new(0),
            uring_buffer_wait_seconds_count: AtomicU64::new(0),

            gc_runs_success_total: AtomicU64::new(0),
            gc_runs_failure_total: AtomicU64::new(0),
            gc_marked_parts: AtomicU64::new(0),
            gc_swept_parts: AtomicU64::new(0),
            gc_swept_bytes_total: AtomicU64::new(0),

            uploads_expired_total: AtomicU64::new(0),
            quota_reject_total: AtomicU64::new(0),

            catalog_rebuild_success_total: AtomicU64::new(0),
            catalog_rebuild_failure_total: AtomicU64::new(0),
            catalog_rebuild_seconds_bucket: std::array::from_fn(|_| AtomicU64::new(0)),
            catalog_rebuild_seconds_sum_micros: AtomicU64::new(0),
            catalog_rebuild_seconds_count: AtomicU64::new(0),

            catalog_query_total: std::array::from_fn(|_| AtomicU64::new(0)),
            catalog_db_errors_total: AtomicU64::new(0),

            parts_bytes_current: AtomicU64::new(0),
            parts_soft_limit_bytes: AtomicU64::new(0),
            parts_hard_limit_bytes: AtomicU64::new(0),
            parts_soft_exceeded: AtomicU64::new(0),

            storage_fs_block_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_dev_logical_block_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_dev_physical_block_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_dev_optimal_io_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_mdraid_chunk_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_mdraid_stripe_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            storage_alignment_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl Metrics {
    fn peer_replication_metrics(&self, peer_id: &str) -> Arc<PeerReplicationMetrics> {
        let mut map = self
            .replication_peer_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(peer_id.to_string())
            .or_insert_with(|| Arc::new(PeerReplicationMetrics::new()))
            .clone()
    }

    pub fn inc_request(&self, route: Route, status: StatusCode) {
        let route_idx = route.idx();
        let status_label = StatusLabel::from_status(status);
        let status_idx = status_label.idx();
        self.requests_total[route_idx * STATUS_COUNT + status_idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_reject_total(&self, route: Route, reason: AuthRejectReason) {
        let route_idx = route.idx();
        let reason_idx = reason.idx();
        self.auth_reject_total[route_idx * AUTH_REJECT_REASON_COUNT + reason_idx]
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_bytes_served(&self, route: Route, bytes: u64) {
        self.bytes_served_total[route.idx()].fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_bytes_received(&self, bytes: u64) {
        self.bytes_received_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_healed_parts_total(&self) {
        self.healed_parts_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_healed_bytes_total(&self, bytes: u64) {
        self.healed_bytes_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_healed_fail_total(&self, reason: HealFailReason) {
        self.healed_fail_total[reason.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_healed_seconds(&self, micros: u64) {
        self.healed_seconds_count.fetch_add(1, Ordering::Relaxed);
        self.healed_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.healed_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_quorum_complete_total(&self, result: QuorumCompleteResult) {
        self.quorum_complete_total[result.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_quorum_complete_seconds(&self, micros: u64) {
        self.quorum_complete_seconds_count
            .fetch_add(1, Ordering::Relaxed);
        self.quorum_complete_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.quorum_complete_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_quorum_waiting_current(&self) {
        self.quorum_waiting_current.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_quorum_waiting_current(&self) {
        let mut cur = self.quorum_waiting_current.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(1);
            match self.quorum_waiting_current.compare_exchange(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }

    pub fn add_scrub_verified_bytes_total(&self, bytes: u64) {
        self.scrub_verified_bytes_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_scrub_verified_parts_total(&self, result: ScrubPartResult) {
        self.scrub_verified_parts_total[result.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_scrub_seconds(&self, micros: u64) {
        self.scrub_seconds_count.fetch_add(1, Ordering::Relaxed);
        self.scrub_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.scrub_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_scrub_heal_total(&self, result: ScrubHealResult) {
        self.scrub_heal_total[result.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_replication_run_success(&self) {
        self.replication_runs_success_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_replication_run_failure(&self) {
        self.replication_runs_failure_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_replication_bytes_sent_total(&self, bytes: u64) {
        self.replication_bytes_sent_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_replication_parts_sent_total(&self) {
        self.replication_parts_sent_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_replication_missing_parts_total(&self) {
        self.replication_missing_parts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_replication_seconds(&self, micros: u64) {
        self.replication_seconds_count
            .fetch_add(1, Ordering::Relaxed);
        self.replication_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.replication_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_replication_fail_total(&self, err: &ApiError) {
        let reason = ReplicationFailReason::from_error(err);
        self.replication_fail_total[reason.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_replication_queue_depth(&self, peer_id: &str, depth: u64) {
        let peer = self.peer_replication_metrics(peer_id);
        peer.queue_depth.store(depth, Ordering::Relaxed);
    }

    pub fn inc_replication_job_success_total(&self, peer_id: &str) {
        let peer = self.peer_replication_metrics(peer_id);
        peer.job_success_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_replication_job_failure_total(&self, peer_id: &str) {
        let peer = self.peer_replication_metrics(peer_id);
        peer.job_failure_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_replication_job_retry_total(&self, peer_id: &str) {
        let peer = self.peer_replication_metrics(peer_id);
        peer.job_retry_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_replication_lag_seconds(&self, peer_id: &str, micros: u64) {
        let peer = self.peer_replication_metrics(peer_id);
        peer.lag_seconds_count.fetch_add(1, Ordering::Relaxed);
        peer.lag_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                peer.lag_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_uploads_created(&self) {
        self.uploads_created_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_uploads_completed(&self) {
        self.uploads_completed_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_uploads_aborted(&self) {
        self.uploads_aborted_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_parts_received(&self) {
        self.parts_received_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_part_put_idempotent(&self) {
        self.part_put_idempotent_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_part_put_conflict(&self) {
        self.part_put_conflict_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_part_put_seconds(&self, micros: u64) {
        self.part_put_seconds_count.fetch_add(1, Ordering::Relaxed);
        self.part_put_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.part_put_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_part_verify_fail(&self) {
        self.part_verify_fail_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_part_verify_seconds(&self, micros: u64) {
        self.part_verify_seconds_count
            .fetch_add(1, Ordering::Relaxed);
        self.part_verify_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.part_verify_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn observe_disk_read_seconds(&self, backend: &str, route: Route, micros: u64) {
        let backend = DiskBackendLabel::from_str(backend);
        let idx = backend.idx() * ROUTE_COUNT + route.idx();

        self.disk_read_seconds_count[idx].fetch_add(1, Ordering::Relaxed);
        self.disk_read_seconds_sum_micros[idx].fetch_add(micros, Ordering::Relaxed);

        let base = idx * HIST_BUCKETS_MICROS.len();
        for (bucket, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.disk_read_seconds_bucket[base + bucket].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn observe_disk_write_seconds(&self, backend: &str, route: Route, micros: u64) {
        let backend = DiskBackendLabel::from_str(backend);
        let idx = backend.idx() * ROUTE_COUNT + route.idx();

        self.disk_write_seconds_count[idx].fetch_add(1, Ordering::Relaxed);
        self.disk_write_seconds_sum_micros[idx].fetch_add(micros, Ordering::Relaxed);

        let base = idx * HIST_BUCKETS_MICROS.len();
        for (bucket, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.disk_write_seconds_bucket[base + bucket].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn set_uring_inflight(&self, inflight: u64) {
        self.uring_inflight.store(inflight, Ordering::Relaxed);
    }

    pub fn set_uring_queue_depth(&self, depth: u64) {
        self.uring_queue_depth.store(depth, Ordering::Relaxed);
    }

    pub fn observe_uring_buffer_wait_seconds(&self, micros: u64) {
        self.uring_buffer_wait_seconds_count
            .fetch_add(1, Ordering::Relaxed);
        self.uring_buffer_wait_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.uring_buffer_wait_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_gc_run_success(&self) {
        self.gc_runs_success_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_gc_run_failure(&self) {
        self.gc_runs_failure_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_gc_marked_parts(&self, parts: u64) {
        self.gc_marked_parts.store(parts, Ordering::Relaxed);
    }

    pub fn set_gc_swept_parts(&self, parts: u64) {
        self.gc_swept_parts.store(parts, Ordering::Relaxed);
    }

    pub fn add_gc_swept_bytes_total(&self, bytes: u64) {
        self.gc_swept_bytes_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_uploads_expired_total(&self, n: u64) {
        self.uploads_expired_total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_quota_reject_total(&self) {
        self.quota_reject_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_catalog_rebuild_success_total(&self) {
        self.catalog_rebuild_success_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_catalog_rebuild_failure_total(&self) {
        self.catalog_rebuild_failure_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_catalog_rebuild_seconds(&self, micros: u64) {
        self.catalog_rebuild_seconds_count
            .fetch_add(1, Ordering::Relaxed);
        self.catalog_rebuild_seconds_sum_micros
            .fetch_add(micros, Ordering::Relaxed);

        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            if micros <= bound {
                self.catalog_rebuild_seconds_bucket[idx].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    pub fn inc_catalog_query_total(&self, route: CatalogQueryRoute, result: CatalogQueryResult) {
        let idx = route.idx() * CATALOG_QUERY_RESULT_COUNT + result.idx();
        self.catalog_query_total[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_catalog_db_errors_total(&self) {
        self.catalog_db_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_parts_bytes_current(&self, bytes: u64) {
        self.parts_bytes_current.store(bytes, Ordering::Relaxed);
    }

    pub fn set_parts_limits(&self, soft: Option<u64>, hard: Option<u64>) {
        self.parts_soft_limit_bytes
            .store(soft.unwrap_or(0), Ordering::Relaxed);
        self.parts_hard_limit_bytes
            .store(hard.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn set_parts_soft_exceeded(&self, exceeded: bool) {
        self.parts_soft_exceeded
            .store(if exceeded { 1 } else { 0 }, Ordering::Relaxed);
    }

    pub(crate) fn set_storage_geometry_gauges(
        &self,
        root: StorageRootLabel,
        v: StorageGeometryGaugeValues,
    ) {
        let idx = root.idx();
        self.storage_fs_block_bytes[idx]
            .store(v.filesystem_block_bytes.unwrap_or(0), Ordering::Relaxed);
        self.storage_dev_logical_block_bytes[idx]
            .store(v.device_logical_block_bytes.unwrap_or(0), Ordering::Relaxed);
        self.storage_dev_physical_block_bytes[idx].store(
            v.device_physical_block_bytes.unwrap_or(0),
            Ordering::Relaxed,
        );
        self.storage_dev_optimal_io_bytes[idx]
            .store(v.device_optimal_io_bytes.unwrap_or(0), Ordering::Relaxed);
        self.storage_mdraid_chunk_bytes[idx]
            .store(v.mdraid_chunk_bytes.unwrap_or(0), Ordering::Relaxed);
        self.storage_mdraid_stripe_bytes[idx]
            .store(v.mdraid_stripe_bytes.unwrap_or(0), Ordering::Relaxed);
        self.storage_alignment_bytes[idx].store(v.alignment_bytes, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();

        // Requests counter.
        out.push_str("# HELP omnisstream_requests_total Total HTTP requests.\n");
        out.push_str("# TYPE omnisstream_requests_total counter\n");
        for route in [
            Route::Healthz,
            Route::Metrics,
            Route::ObjectsList,
            Route::ObjectsQuery,
            Route::ObjectsVersions,
            Route::ObjectsLatest,
            Route::Manifest,
            Route::Part,
            Route::Cat,
            Route::UploadCreate,
            Route::UploadGet,
            Route::UploadAbort,
            Route::UploadPutPart,
            Route::UploadComplete,
            Route::AdminGcRun,
            Route::AdminGcStatus,
            Route::AdminUploadsExpire,
            Route::AdminCatalogRebuild,
            Route::AdminCatalogStatus,
            Route::AdminScrubRun,
            Route::AdminScrubStatus,
            Route::AdminPartHealth,
            Route::AdminReplicationStatus,
            Route::AdminReplicationVersionStatus,
            Route::AdminStorageGeometry,
            Route::ReplicationPutPart,
            Route::ReplicationPutManifest,
            Route::ReplicationSetLatest,
            Route::Unknown,
        ] {
            for status in [
                StatusLabel::S200,
                StatusLabel::S206,
                StatusLabel::S304,
                StatusLabel::S400,
                StatusLabel::S401,
                StatusLabel::S403,
                StatusLabel::S404,
                StatusLabel::S409,
                StatusLabel::S413,
                StatusLabel::S416,
                StatusLabel::S429,
                StatusLabel::S500,
                StatusLabel::Other,
            ] {
                let v = self.requests_total[route.idx() * STATUS_COUNT + status.idx()]
                    .load(Ordering::Relaxed);
                if v == 0 {
                    continue;
                }
                out.push_str("omnisstream_requests_total{route=\"");
                out.push_str(route.as_str());
                out.push_str("\",status=\"");
                out.push_str(status.as_str());
                out.push_str("\"} ");
                out.push_str(&v.to_string());
                out.push('\n');
            }
        }

        // Auth rejects.
        out.push_str(
            "# HELP omnisstream_auth_reject_total Total authentication rejects by route.\n",
        );
        out.push_str("# TYPE omnisstream_auth_reject_total counter\n");
        for route in [
            Route::Healthz,
            Route::Metrics,
            Route::ObjectsList,
            Route::ObjectsQuery,
            Route::ObjectsVersions,
            Route::ObjectsLatest,
            Route::Manifest,
            Route::Part,
            Route::Cat,
            Route::UploadCreate,
            Route::UploadGet,
            Route::UploadAbort,
            Route::UploadPutPart,
            Route::UploadComplete,
            Route::AdminGcRun,
            Route::AdminGcStatus,
            Route::AdminUploadsExpire,
            Route::AdminCatalogRebuild,
            Route::AdminCatalogStatus,
            Route::AdminScrubRun,
            Route::AdminScrubStatus,
            Route::AdminPartHealth,
            Route::AdminReplicationStatus,
            Route::AdminReplicationVersionStatus,
            Route::AdminStorageGeometry,
            Route::ReplicationPutPart,
            Route::ReplicationPutManifest,
            Route::ReplicationSetLatest,
            Route::Unknown,
        ] {
            for reason in [
                AuthRejectReason::Disabled,
                AuthRejectReason::MissingHeader,
                AuthRejectReason::InvalidHeader,
                AuthRejectReason::InvalidToken,
                AuthRejectReason::MissingPeerIdentity,
                AuthRejectReason::UnknownPeerIdentity,
            ] {
                let v = self.auth_reject_total
                    [route.idx() * AUTH_REJECT_REASON_COUNT + reason.idx()]
                .load(Ordering::Relaxed);
                if v == 0 {
                    continue;
                }
                out.push_str("omnisstream_auth_reject_total{route=\"");
                out.push_str(route.as_str());
                out.push_str("\",reason=\"");
                out.push_str(reason.as_str());
                out.push_str("\"} ");
                out.push_str(&v.to_string());
                out.push('\n');
            }
        }

        // Bytes counter.
        out.push_str("# HELP omnisstream_bytes_served_total Total bytes served.\n");
        out.push_str("# TYPE omnisstream_bytes_served_total counter\n");
        for route in [
            Route::Healthz,
            Route::Metrics,
            Route::ObjectsList,
            Route::ObjectsQuery,
            Route::ObjectsVersions,
            Route::ObjectsLatest,
            Route::Manifest,
            Route::Part,
            Route::Cat,
            Route::UploadCreate,
            Route::UploadGet,
            Route::UploadAbort,
            Route::UploadPutPart,
            Route::UploadComplete,
            Route::AdminGcRun,
            Route::AdminGcStatus,
            Route::AdminUploadsExpire,
            Route::AdminCatalogRebuild,
            Route::AdminCatalogStatus,
            Route::AdminScrubRun,
            Route::AdminScrubStatus,
            Route::AdminPartHealth,
            Route::AdminReplicationStatus,
            Route::AdminReplicationVersionStatus,
            Route::AdminStorageGeometry,
            Route::ReplicationPutPart,
            Route::ReplicationPutManifest,
            Route::ReplicationSetLatest,
            Route::Unknown,
        ] {
            let v = self.bytes_served_total[route.idx()].load(Ordering::Relaxed);
            if v == 0 {
                continue;
            }
            out.push_str("omnisstream_bytes_served_total{route=\"");
            out.push_str(route.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        // Upload counters.
        out.push_str("# HELP omnisstream_uploads_created_total Upload sessions created.\n");
        out.push_str("# TYPE omnisstream_uploads_created_total counter\n");
        out.push_str("omnisstream_uploads_created_total ");
        out.push_str(
            &self
                .uploads_created_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str("# HELP omnisstream_uploads_completed_total Upload sessions completed.\n");
        out.push_str("# TYPE omnisstream_uploads_completed_total counter\n");
        out.push_str("omnisstream_uploads_completed_total ");
        out.push_str(
            &self
                .uploads_completed_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str("# HELP omnisstream_uploads_aborted_total Upload sessions aborted.\n");
        out.push_str("# TYPE omnisstream_uploads_aborted_total counter\n");
        out.push_str("omnisstream_uploads_aborted_total ");
        out.push_str(
            &self
                .uploads_aborted_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        // Quorum complete metrics.
        out.push_str(
            "# HELP omnisstream_quorum_complete_total Quorum durability complete results.\n",
        );
        out.push_str("# TYPE omnisstream_quorum_complete_total counter\n");
        for result in [
            QuorumCompleteResult::Ok,
            QuorumCompleteResult::Timeout,
            QuorumCompleteResult::Error,
        ] {
            out.push_str("omnisstream_quorum_complete_total{result=\"");
            out.push_str(result.as_str());
            out.push_str("\"} ");
            out.push_str(
                &self.quorum_complete_total[result.idx()]
                    .load(Ordering::Relaxed)
                    .to_string(),
            );
            out.push('\n');
        }

        out.push_str(
            "# HELP omnisstream_quorum_waiting_current In-flight quorum complete waits.\n",
        );
        out.push_str("# TYPE omnisstream_quorum_waiting_current gauge\n");
        out.push_str("omnisstream_quorum_waiting_current ");
        out.push_str(
            &self
                .quorum_waiting_current
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_quorum_complete_seconds Quorum durability complete wall time.\n",
        );
        out.push_str("# TYPE omnisstream_quorum_complete_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.quorum_complete_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_quorum_complete_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.quorum_complete_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_quorum_complete_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self
            .quorum_complete_seconds_sum_micros
            .load(Ordering::Relaxed);
        out.push_str("omnisstream_quorum_complete_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_quorum_complete_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // Part PUT counters.
        out.push_str(
            "# HELP omnisstream_parts_received_total Parts stored from upload requests.\n",
        );
        out.push_str("# TYPE omnisstream_parts_received_total counter\n");
        out.push_str("omnisstream_parts_received_total ");
        out.push_str(
            &self
                .parts_received_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_bytes_received_total Bytes received on upload requests.\n",
        );
        out.push_str("# TYPE omnisstream_bytes_received_total counter\n");
        out.push_str("omnisstream_bytes_received_total ");
        out.push_str(
            &self
                .bytes_received_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        // Read-through healing metrics.
        out.push_str(
            "# HELP omnisstream_healed_parts_total Parts healed from peer read-through fetch.\n",
        );
        out.push_str("# TYPE omnisstream_healed_parts_total counter\n");
        out.push_str("omnisstream_healed_parts_total ");
        out.push_str(&self.healed_parts_total.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_healed_bytes_total Bytes healed from peer read-through fetch.\n",
        );
        out.push_str("# TYPE omnisstream_healed_bytes_total counter\n");
        out.push_str("omnisstream_healed_bytes_total ");
        out.push_str(&self.healed_bytes_total.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_healed_fail_total Read-through healing failures by reason.\n",
        );
        out.push_str("# TYPE omnisstream_healed_fail_total counter\n");
        for reason in [
            HealFailReason::Http,
            HealFailReason::Timeout,
            HealFailReason::DigestMismatch,
            HealFailReason::NotAllowed,
        ] {
            out.push_str("omnisstream_healed_fail_total{reason=\"");
            out.push_str(reason.as_str());
            out.push_str("\"} ");
            out.push_str(
                &self.healed_fail_total[reason.idx()]
                    .load(Ordering::Relaxed)
                    .to_string(),
            );
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_healed_seconds Read-through healing wall time.\n");
        out.push_str("# TYPE omnisstream_healed_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.healed_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_healed_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.healed_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_healed_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self.healed_seconds_sum_micros.load(Ordering::Relaxed);
        out.push_str("omnisstream_healed_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_healed_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // Scrubber metrics.
        out.push_str(
            "# HELP omnisstream_scrub_verified_bytes_total Bytes verified by background scrubber.\n",
        );
        out.push_str("# TYPE omnisstream_scrub_verified_bytes_total counter\n");
        out.push_str("omnisstream_scrub_verified_bytes_total ");
        out.push_str(
            &self
                .scrub_verified_bytes_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_scrub_verified_parts_total Parts verified by background scrubber.\n",
        );
        out.push_str("# TYPE omnisstream_scrub_verified_parts_total counter\n");
        for result in [
            ScrubPartResult::Ok,
            ScrubPartResult::Corrupt,
            ScrubPartResult::IoError,
        ] {
            out.push_str("omnisstream_scrub_verified_parts_total{result=\"");
            out.push_str(result.as_str());
            out.push_str("\"} ");
            out.push_str(
                &self.scrub_verified_parts_total[result.idx()]
                    .load(Ordering::Relaxed)
                    .to_string(),
            );
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_scrub_heal_total Scrubber heal attempts by result.\n");
        out.push_str("# TYPE omnisstream_scrub_heal_total counter\n");
        for result in [ScrubHealResult::Success, ScrubHealResult::Failure] {
            out.push_str("omnisstream_scrub_heal_total{result=\"");
            out.push_str(result.as_str());
            out.push_str("\"} ");
            out.push_str(
                &self.scrub_heal_total[result.idx()]
                    .load(Ordering::Relaxed)
                    .to_string(),
            );
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_scrub_seconds Scrubber run wall time.\n");
        out.push_str("# TYPE omnisstream_scrub_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.scrub_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_scrub_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.scrub_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_scrub_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self.scrub_seconds_sum_micros.load(Ordering::Relaxed);
        out.push_str("omnisstream_scrub_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_scrub_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // Replication metrics.
        out.push_str(
            "# HELP omnisstream_replication_runs_total Replication manifest imports by result.\n",
        );
        out.push_str("# TYPE omnisstream_replication_runs_total counter\n");
        out.push_str("omnisstream_replication_runs_total{result=\"ok\"} ");
        out.push_str(
            &self
                .replication_runs_success_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');
        out.push_str("omnisstream_replication_runs_total{result=\"error\"} ");
        out.push_str(
            &self
                .replication_runs_failure_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_replication_bytes_sent_total Total bytes received via replication endpoints.\n",
        );
        out.push_str("# TYPE omnisstream_replication_bytes_sent_total counter\n");
        out.push_str("omnisstream_replication_bytes_sent_total ");
        out.push_str(
            &self
                .replication_bytes_sent_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_replication_parts_sent_total Total replication part PUT requests.\n",
        );
        out.push_str("# TYPE omnisstream_replication_parts_sent_total counter\n");
        out.push_str("omnisstream_replication_parts_sent_total ");
        out.push_str(
            &self
                .replication_parts_sent_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_replication_missing_parts_total Replication parts that were missing/corrupt on this node.\n",
        );
        out.push_str("# TYPE omnisstream_replication_missing_parts_total counter\n");
        out.push_str("omnisstream_replication_missing_parts_total ");
        out.push_str(
            &self
                .replication_missing_parts_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_replication_seconds Replication manifest import wall time.\n",
        );
        out.push_str("# TYPE omnisstream_replication_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.replication_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_replication_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.replication_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_replication_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self.replication_seconds_sum_micros.load(Ordering::Relaxed);
        out.push_str("omnisstream_replication_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_replication_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_replication_fail_total Replication endpoint failures by reason.\n",
        );
        out.push_str("# TYPE omnisstream_replication_fail_total counter\n");
        for reason in [
            ReplicationFailReason::Unauthorized,
            ReplicationFailReason::Forbidden,
            ReplicationFailReason::InvalidArgument,
            ReplicationFailReason::NotFound,
            ReplicationFailReason::Conflict,
            ReplicationFailReason::CorruptData,
            ReplicationFailReason::PayloadTooLarge,
            ReplicationFailReason::TooManyRequests,
            ReplicationFailReason::IoError,
            ReplicationFailReason::Internal,
        ] {
            let v = self.replication_fail_total[reason.idx()].load(Ordering::Relaxed);
            if v == 0 {
                continue;
            }
            out.push_str("omnisstream_replication_fail_total{reason=\"");
            out.push_str(reason.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        let peer_metrics: Vec<(String, Arc<PeerReplicationMetrics>)> = self
            .replication_peer_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        out.push_str(
            "# HELP omnisstream_replication_queue_depth Replication queue depth per peer.\n",
        );
        out.push_str("# TYPE omnisstream_replication_queue_depth gauge\n");
        for (peer_id, peer) in &peer_metrics {
            out.push_str("omnisstream_replication_queue_depth{peer=\"");
            out.push_str(peer_id);
            out.push_str("\"} ");
            out.push_str(&peer.queue_depth.load(Ordering::Relaxed).to_string());
            out.push('\n');
        }

        out.push_str(
            "# HELP omnisstream_replication_job_total Replication jobs by peer and result.\n",
        );
        out.push_str("# TYPE omnisstream_replication_job_total counter\n");
        for (peer_id, peer) in &peer_metrics {
            let success = peer.job_success_total.load(Ordering::Relaxed);
            if success > 0 {
                out.push_str("omnisstream_replication_job_total{peer=\"");
                out.push_str(peer_id);
                out.push_str("\",result=\"success\"} ");
                out.push_str(&success.to_string());
                out.push('\n');
            }

            let failure = peer.job_failure_total.load(Ordering::Relaxed);
            if failure > 0 {
                out.push_str("omnisstream_replication_job_total{peer=\"");
                out.push_str(peer_id);
                out.push_str("\",result=\"failure\"} ");
                out.push_str(&failure.to_string());
                out.push('\n');
            }
        }

        out.push_str(
            "# HELP omnisstream_replication_job_retry_total Replication job retries per peer.\n",
        );
        out.push_str("# TYPE omnisstream_replication_job_retry_total counter\n");
        for (peer_id, peer) in &peer_metrics {
            let v = peer.job_retry_total.load(Ordering::Relaxed);
            if v == 0 {
                continue;
            }
            out.push_str("omnisstream_replication_job_retry_total{peer=\"");
            out.push_str(peer_id);
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_replication_lag_seconds Replication job enqueue-to-ack lag per peer.\n");
        out.push_str("# TYPE omnisstream_replication_lag_seconds histogram\n");
        for (peer_id, peer) in &peer_metrics {
            let mut cumulative = 0_u64;
            for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
                cumulative += peer.lag_seconds_bucket[idx].load(Ordering::Relaxed);
                out.push_str("omnisstream_replication_lag_seconds_bucket{peer=\"");
                out.push_str(peer_id);
                out.push_str("\",le=\"");
                out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
                out.push_str("\"} ");
                out.push_str(&cumulative.to_string());
                out.push('\n');
            }

            let count = peer.lag_seconds_count.load(Ordering::Relaxed);
            out.push_str("omnisstream_replication_lag_seconds_bucket{peer=\"");
            out.push_str(peer_id);
            out.push_str("\",le=\"+Inf\"} ");
            out.push_str(&count.to_string());
            out.push('\n');

            let sum_micros = peer.lag_seconds_sum_micros.load(Ordering::Relaxed);
            out.push_str("omnisstream_replication_lag_seconds_sum{peer=\"");
            out.push_str(peer_id);
            out.push_str("\"} ");
            out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
            out.push('\n');

            out.push_str("omnisstream_replication_lag_seconds_count{peer=\"");
            out.push_str(peer_id);
            out.push_str("\"} ");
            out.push_str(&count.to_string());
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_part_put_idempotent_total Idempotent PutPart requests.\n");
        out.push_str("# TYPE omnisstream_part_put_idempotent_total counter\n");
        out.push_str("omnisstream_part_put_idempotent_total ");
        out.push_str(
            &self
                .part_put_idempotent_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str("# HELP omnisstream_part_put_conflict_total Conflicting PutPart requests.\n");
        out.push_str("# TYPE omnisstream_part_put_conflict_total counter\n");
        out.push_str("omnisstream_part_put_conflict_total ");
        out.push_str(
            &self
                .part_put_conflict_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        // Part PUT latency histogram.
        out.push_str("# HELP omnisstream_part_put_seconds Upload part put wall time.\n");
        out.push_str("# TYPE omnisstream_part_put_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.part_put_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_part_put_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.part_put_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_part_put_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self.part_put_seconds_sum_micros.load(Ordering::Relaxed);
        out.push_str("omnisstream_part_put_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_part_put_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // Part verification histogram.
        out.push_str(
            "# HELP omnisstream_part_verify_seconds Part digest verification wall time.\n",
        );
        out.push_str("# TYPE omnisstream_part_verify_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.part_verify_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_part_verify_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.part_verify_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_part_verify_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self.part_verify_seconds_sum_micros.load(Ordering::Relaxed);
        out.push_str("omnisstream_part_verify_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_part_verify_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // Fail counter.
        out.push_str(
            "# HELP omnisstream_part_verify_fail_total Part digest verification failures.\n",
        );
        out.push_str("# TYPE omnisstream_part_verify_fail_total counter\n");
        out.push_str("omnisstream_part_verify_fail_total ");
        out.push_str(
            &self
                .part_verify_fail_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        // Disk IO histograms.
        out.push_str("# HELP omnisstream_disk_read_seconds Disk read wall time.\n");
        out.push_str("# TYPE omnisstream_disk_read_seconds histogram\n");
        for backend in [DiskBackendLabel::Posix, DiskBackendLabel::Uring] {
            for route in [
                Route::Healthz,
                Route::Metrics,
                Route::ObjectsList,
                Route::ObjectsQuery,
                Route::ObjectsVersions,
                Route::ObjectsLatest,
                Route::Manifest,
                Route::Part,
                Route::Cat,
                Route::UploadCreate,
                Route::UploadGet,
                Route::UploadAbort,
                Route::UploadPutPart,
                Route::UploadComplete,
                Route::AdminGcRun,
                Route::AdminGcStatus,
                Route::AdminUploadsExpire,
                Route::AdminCatalogRebuild,
                Route::AdminCatalogStatus,
                Route::AdminScrubRun,
                Route::AdminScrubStatus,
                Route::AdminPartHealth,
                Route::AdminReplicationStatus,
                Route::AdminReplicationVersionStatus,
                Route::AdminStorageGeometry,
                Route::ReplicationPutPart,
                Route::ReplicationPutManifest,
                Route::ReplicationSetLatest,
                Route::Unknown,
            ] {
                let idx = backend.idx() * ROUTE_COUNT + route.idx();
                let count = self.disk_read_seconds_count[idx].load(Ordering::Relaxed);
                if count == 0 {
                    continue;
                }
                let mut cumulative = 0_u64;
                let base = idx * HIST_BUCKETS_MICROS.len();
                for (bucket, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
                    cumulative +=
                        self.disk_read_seconds_bucket[base + bucket].load(Ordering::Relaxed);
                    out.push_str("omnisstream_disk_read_seconds_bucket{backend=\"");
                    out.push_str(backend.as_str());
                    out.push_str("\",route=\"");
                    out.push_str(route.as_str());
                    out.push_str("\",le=\"");
                    out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
                    out.push_str("\"} ");
                    out.push_str(&cumulative.to_string());
                    out.push('\n');
                }
                out.push_str("omnisstream_disk_read_seconds_bucket{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\",le=\"+Inf\"} ");
                out.push_str(&count.to_string());
                out.push('\n');

                let sum_micros = self.disk_read_seconds_sum_micros[idx].load(Ordering::Relaxed);
                out.push_str("omnisstream_disk_read_seconds_sum{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\"} ");
                out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
                out.push('\n');
                out.push_str("omnisstream_disk_read_seconds_count{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\"} ");
                out.push_str(&count.to_string());
                out.push('\n');
            }
        }

        out.push_str("# HELP omnisstream_disk_write_seconds Disk write wall time.\n");
        out.push_str("# TYPE omnisstream_disk_write_seconds histogram\n");
        for backend in [DiskBackendLabel::Posix, DiskBackendLabel::Uring] {
            for route in [
                Route::Healthz,
                Route::Metrics,
                Route::ObjectsList,
                Route::ObjectsQuery,
                Route::ObjectsVersions,
                Route::ObjectsLatest,
                Route::Manifest,
                Route::Part,
                Route::Cat,
                Route::UploadCreate,
                Route::UploadGet,
                Route::UploadAbort,
                Route::UploadPutPart,
                Route::UploadComplete,
                Route::AdminGcRun,
                Route::AdminGcStatus,
                Route::AdminUploadsExpire,
                Route::AdminCatalogRebuild,
                Route::AdminCatalogStatus,
                Route::AdminScrubRun,
                Route::AdminScrubStatus,
                Route::AdminPartHealth,
                Route::AdminReplicationStatus,
                Route::AdminReplicationVersionStatus,
                Route::AdminStorageGeometry,
                Route::ReplicationPutPart,
                Route::ReplicationPutManifest,
                Route::ReplicationSetLatest,
                Route::Unknown,
            ] {
                let idx = backend.idx() * ROUTE_COUNT + route.idx();
                let count = self.disk_write_seconds_count[idx].load(Ordering::Relaxed);
                if count == 0 {
                    continue;
                }
                let mut cumulative = 0_u64;
                let base = idx * HIST_BUCKETS_MICROS.len();
                for (bucket, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
                    cumulative +=
                        self.disk_write_seconds_bucket[base + bucket].load(Ordering::Relaxed);
                    out.push_str("omnisstream_disk_write_seconds_bucket{backend=\"");
                    out.push_str(backend.as_str());
                    out.push_str("\",route=\"");
                    out.push_str(route.as_str());
                    out.push_str("\",le=\"");
                    out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
                    out.push_str("\"} ");
                    out.push_str(&cumulative.to_string());
                    out.push('\n');
                }
                out.push_str("omnisstream_disk_write_seconds_bucket{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\",le=\"+Inf\"} ");
                out.push_str(&count.to_string());
                out.push('\n');

                let sum_micros = self.disk_write_seconds_sum_micros[idx].load(Ordering::Relaxed);
                out.push_str("omnisstream_disk_write_seconds_sum{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\"} ");
                out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
                out.push('\n');
                out.push_str("omnisstream_disk_write_seconds_count{backend=\"");
                out.push_str(backend.as_str());
                out.push_str("\",route=\"");
                out.push_str(route.as_str());
                out.push_str("\"} ");
                out.push_str(&count.to_string());
                out.push('\n');
            }
        }

        // io_uring status.
        out.push_str("# HELP omnisstream_uring_inflight Current in-flight io_uring operations.\n");
        out.push_str("# TYPE omnisstream_uring_inflight gauge\n");
        out.push_str("omnisstream_uring_inflight ");
        out.push_str(&self.uring_inflight.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str("# HELP omnisstream_uring_queue_depth Configured io_uring queue depth.\n");
        out.push_str("# TYPE omnisstream_uring_queue_depth gauge\n");
        out.push_str("omnisstream_uring_queue_depth ");
        out.push_str(&self.uring_queue_depth.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_uring_buffer_wait_seconds Time waiting for a pooled read buffer.\n",
        );
        out.push_str("# TYPE omnisstream_uring_buffer_wait_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.uring_buffer_wait_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_uring_buffer_wait_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.uring_buffer_wait_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_uring_buffer_wait_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');
        let sum_micros = self
            .uring_buffer_wait_seconds_sum_micros
            .load(Ordering::Relaxed);
        out.push_str("omnisstream_uring_buffer_wait_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_uring_buffer_wait_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        // GC metrics.
        out.push_str("# HELP omnisstream_gc_runs_total GC runs by result.\n");
        out.push_str("# TYPE omnisstream_gc_runs_total counter\n");
        out.push_str("omnisstream_gc_runs_total{result=\"success\"} ");
        out.push_str(
            &self
                .gc_runs_success_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');
        out.push_str("omnisstream_gc_runs_total{result=\"failure\"} ");
        out.push_str(
            &self
                .gc_runs_failure_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_gc_marked_parts Parts marked live in the most recent GC run.\n",
        );
        out.push_str("# TYPE omnisstream_gc_marked_parts gauge\n");
        out.push_str("omnisstream_gc_marked_parts ");
        out.push_str(&self.gc_marked_parts.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str("# HELP omnisstream_gc_swept_parts Parts swept (moved to trash) in the most recent GC run.\n");
        out.push_str("# TYPE omnisstream_gc_swept_parts gauge\n");
        out.push_str("omnisstream_gc_swept_parts ");
        out.push_str(&self.gc_swept_parts.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str("# HELP omnisstream_gc_swept_bytes_total Total bytes swept (moved to trash) across GC runs.\n");
        out.push_str("# TYPE omnisstream_gc_swept_bytes_total counter\n");
        out.push_str("omnisstream_gc_swept_bytes_total ");
        out.push_str(
            &self
                .gc_swept_bytes_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_uploads_expired_total Upload sessions expired due to inactivity.\n",
        );
        out.push_str("# TYPE omnisstream_uploads_expired_total counter\n");
        out.push_str("omnisstream_uploads_expired_total ");
        out.push_str(
            &self
                .uploads_expired_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_quota_reject_total Upload requests rejected due to quota.\n",
        );
        out.push_str("# TYPE omnisstream_quota_reject_total counter\n");
        out.push_str("omnisstream_quota_reject_total ");
        out.push_str(&self.quota_reject_total.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str("# HELP omnisstream_catalog_rebuild_total Catalog rebuild runs by result.\n");
        out.push_str("# TYPE omnisstream_catalog_rebuild_total counter\n");
        out.push_str("omnisstream_catalog_rebuild_total{result=\"success\"} ");
        out.push_str(
            &self
                .catalog_rebuild_success_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');
        out.push_str("omnisstream_catalog_rebuild_total{result=\"failure\"} ");
        out.push_str(
            &self
                .catalog_rebuild_failure_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str("# HELP omnisstream_catalog_rebuild_seconds Catalog rebuild wall time.\n");
        out.push_str("# TYPE omnisstream_catalog_rebuild_seconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, bound) in HIST_BUCKETS_MICROS.iter().copied().enumerate() {
            cumulative += self.catalog_rebuild_seconds_bucket[idx].load(Ordering::Relaxed);
            out.push_str("omnisstream_catalog_rebuild_seconds_bucket{le=\"");
            out.push_str(&format!("{:.3}", (bound as f64) / 1_000_000.0));
            out.push_str("\"} ");
            out.push_str(&cumulative.to_string());
            out.push('\n');
        }
        let count = self.catalog_rebuild_seconds_count.load(Ordering::Relaxed);
        out.push_str("omnisstream_catalog_rebuild_seconds_bucket{le=\"+Inf\"} ");
        out.push_str(&count.to_string());
        out.push('\n');

        let sum_micros = self
            .catalog_rebuild_seconds_sum_micros
            .load(Ordering::Relaxed);
        out.push_str("omnisstream_catalog_rebuild_seconds_sum ");
        out.push_str(&format!("{:.6}", (sum_micros as f64) / 1_000_000.0));
        out.push('\n');
        out.push_str("omnisstream_catalog_rebuild_seconds_count ");
        out.push_str(&count.to_string());
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_catalog_query_total Catalog queries by route and result.\n",
        );
        out.push_str("# TYPE omnisstream_catalog_query_total counter\n");
        for route in [
            CatalogQueryRoute::Objects,
            CatalogQueryRoute::Versions,
            CatalogQueryRoute::Latest,
            CatalogQueryRoute::TagQuery,
        ] {
            for result in [
                CatalogQueryResult::Ok,
                CatalogQueryResult::NotFound,
                CatalogQueryResult::Disabled,
                CatalogQueryResult::Error,
            ] {
                let v = self.catalog_query_total
                    [route.idx() * CATALOG_QUERY_RESULT_COUNT + result.idx()]
                .load(Ordering::Relaxed);
                out.push_str("omnisstream_catalog_query_total{route=\"");
                out.push_str(route.as_str());
                out.push_str("\",result=\"");
                out.push_str(result.as_str());
                out.push_str("\"} ");
                out.push_str(&v.to_string());
                out.push('\n');
            }
        }

        out.push_str("# HELP omnisstream_catalog_db_errors_total Catalog database errors.\n");
        out.push_str("# TYPE omnisstream_catalog_db_errors_total counter\n");
        out.push_str("omnisstream_catalog_db_errors_total ");
        out.push_str(
            &self
                .catalog_db_errors_total
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        // Parts quota + usage gauges.
        out.push_str("# HELP omnisstream_parts_bytes_current Current bytes under parts_root.\n");
        out.push_str("# TYPE omnisstream_parts_bytes_current gauge\n");
        out.push_str("omnisstream_parts_bytes_current ");
        out.push_str(&self.parts_bytes_current.load(Ordering::Relaxed).to_string());
        out.push('\n');

        out.push_str("# HELP omnisstream_parts_soft_limit_bytes Soft watermark for parts_root (0 means unset).\n");
        out.push_str("# TYPE omnisstream_parts_soft_limit_bytes gauge\n");
        out.push_str("omnisstream_parts_soft_limit_bytes ");
        out.push_str(
            &self
                .parts_soft_limit_bytes
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str(
            "# HELP omnisstream_parts_hard_limit_bytes Hard cap for parts_root (0 means unset).\n",
        );
        out.push_str("# TYPE omnisstream_parts_hard_limit_bytes gauge\n");
        out.push_str("omnisstream_parts_hard_limit_bytes ");
        out.push_str(
            &self
                .parts_hard_limit_bytes
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');

        out.push_str("# HELP omnisstream_parts_soft_exceeded Whether parts_root exceeds the soft watermark.\n");
        out.push_str("# TYPE omnisstream_parts_soft_exceeded gauge\n");
        out.push_str("omnisstream_parts_soft_exceeded ");
        out.push_str(&self.parts_soft_exceeded.load(Ordering::Relaxed).to_string());
        out.push('\n');

        // Storage geometry gauges (0 means unknown unless otherwise specified).
        out.push_str(
            "# HELP omnisstream_fs_block_bytes Filesystem block size (0 means unknown).\n",
        );
        out.push_str("# TYPE omnisstream_fs_block_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_fs_block_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_fs_block_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_dev_logical_block_bytes Device logical block size (0 means unknown).\n");
        out.push_str("# TYPE omnisstream_dev_logical_block_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_dev_logical_block_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_dev_logical_block_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_dev_physical_block_bytes Device physical block size (0 means unknown).\n");
        out.push_str("# TYPE omnisstream_dev_physical_block_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_dev_physical_block_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_dev_physical_block_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str(
            "# HELP omnisstream_dev_optimal_io_bytes Device optimal IO size (0 means unknown).\n",
        );
        out.push_str("# TYPE omnisstream_dev_optimal_io_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_dev_optimal_io_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_dev_optimal_io_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str(
            "# HELP omnisstream_mdraid_chunk_bytes mdraid chunk size (0 means unknown).\n",
        );
        out.push_str("# TYPE omnisstream_mdraid_chunk_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_mdraid_chunk_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_mdraid_chunk_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str("# HELP omnisstream_mdraid_stripe_bytes mdraid stripe width in bytes (0 means unknown).\n");
        out.push_str("# TYPE omnisstream_mdraid_stripe_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_mdraid_stripe_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_mdraid_stripe_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out.push_str(
            "# HELP omnisstream_alignment_bytes Chosen IO alignment for the root path (bytes).\n",
        );
        out.push_str("# TYPE omnisstream_alignment_bytes gauge\n");
        for root in [StorageRootLabel::Parts, StorageRootLabel::Manifests] {
            let v = self.storage_alignment_bytes[root.idx()].load(Ordering::Relaxed);
            out.push_str("omnisstream_alignment_bytes{root=\"");
            out.push_str(root.as_str());
            out.push_str("\"} ");
            out.push_str(&v.to_string());
            out.push('\n');
        }

        out
    }
}
