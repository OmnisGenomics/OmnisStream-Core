use std::io::Write;
use std::path::Path;

#[cfg(feature = "backend-unstable")]
use omnisstream_backend_api::IngestBackend;

pub use crate::hashing::{Blake3Digest, Crc32c, HashSummary};
pub use crate::manifest::PartSpan;
pub use crate::manifest::{Manifest, ManifestDecodeError, ManifestValidationError};
pub use crate::part_store::PartStore;
#[doc(hidden)]
pub use crate::reader::{ReadIndex, ReadPart};
pub use crate::reader::{ReaderError, VerifySummary};
pub use crate::repo::{IngestError, IngestResult};
pub use crate::upload::UploadError;

/// Benchmark-only toggle to skip durability barriers (`fsync`, directory `fsync`) so the ingest
/// pipeline can be profiled as CPU/memory-bound.
///
/// This API is only available when `omnisstream` is built with the `bench-relaxed-durability`
/// feature (intended for `omnisstream_bench`).
#[cfg(feature = "bench-relaxed-durability")]
pub fn set_relaxed_durability(enabled: bool) {
    crate::durability::set_relaxed_durability(enabled);
}

/// Prototype-only configuration for group commit durability batching.
///
/// This API is only available when `omnisstream` is built with the `group-commit` feature.
#[cfg(feature = "group-commit")]
pub use crate::durability::{GroupCommitConfig, GroupCommitMetrics};

/// Enable/disable group commit batching for newly created `PartStore`s.
///
/// This is intended for benchmark prototypes only. When enabled, part writes are made durable via
/// a batched filesystem barrier rather than per-part `fsync`/dir `fsync`.
#[cfg(feature = "group-commit")]
pub fn set_group_commit_config(config: Option<GroupCommitConfig>) {
    crate::durability::set_group_commit_config(config);
}

/// Return a best-effort snapshot of group commit instrumentation counters.
#[cfg(feature = "group-commit")]
pub fn group_commit_metrics() -> Option<GroupCommitMetrics> {
    #[cfg(target_os = "linux")]
    {
        Some(crate::group_commit::metrics_snapshot())
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Reset group commit instrumentation counters (benchmarking only).
#[cfg(feature = "group-commit")]
pub fn reset_group_commit_metrics() {
    #[cfg(target_os = "linux")]
    {
        crate::group_commit::reset_metrics();
    }
}

/// Compression configuration for stored payload bytes (benchmarking / experiments).
#[cfg(feature = "compression")]
pub use crate::compression::CompressionConfig;

/// Enable/disable compression for newly ingested parts (benchmarking / experiments).
#[cfg(feature = "compression")]
pub fn set_compression_config(config: Option<CompressionConfig>) {
    crate::compression::set_compression_config(config);
}

/// Supported manifest schema range for this build of OmnisStream core.
pub const SUPPORTED_MANIFEST_SCHEMA: &str = "0.1.x";

/// Stable, minimal reader API for reconstructing/validating an object described by a `Manifest`.
#[derive(Clone, Debug)]
pub struct Reader {
    manifest: Manifest,
    resolver: crate::reader::PartResolver,
}

impl Reader {
    pub fn new(manifest: Manifest, base_dir: impl AsRef<Path>) -> Self {
        Self {
            manifest,
            resolver: crate::reader::PartResolver::new(base_dir),
        }
    }

    pub fn with_part_store(mut self, part_store: PartStore) -> Self {
        self.resolver = self.resolver.clone().with_part_store(part_store);
        self
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Verify each stored part before emitting its logical bytes. A later error
    /// can leave a verified prefix in the writer. Discard output on error.
    pub fn cat(&self, out: &mut impl Write) -> Result<(), ReaderError> {
        crate::reader::cat(&self.manifest, &self.resolver, out)
    }

    pub fn verify(&self) -> Result<VerifySummary, ReaderError> {
        crate::reader::verify(&self.manifest, &self.resolver)
    }

    /// Verify the full stored bytes of each overlapping part. Untouched parts
    /// are not read. As with cat, discard any partial output on error.
    pub fn range(&self, offset: u64, len: u64, out: &mut impl Write) -> Result<(), ReaderError> {
        crate::reader::range(&self.manifest, &self.resolver, offset, len, out)
    }
}

/// Stable, minimal upload session API.
#[derive(Clone, Debug)]
pub struct UploadSession {
    uploads: crate::upload::UploadManager,
    upload_id: String,
}

impl UploadSession {
    pub fn create(repo_root: impl AsRef<Path>, object_id: &str) -> Result<Self, UploadError> {
        let repo_root = repo_root.as_ref();
        let part_store = PartStore::new(repo_root.join("parts"))?;
        let uploads = crate::upload::UploadManager::new(repo_root.join("uploads"), part_store)?;
        let upload_id = uploads.create(object_id)?;
        Ok(Self { uploads, upload_id })
    }

    pub fn open(
        repo_root: impl AsRef<Path>,
        upload_id: impl Into<String>,
    ) -> Result<Self, UploadError> {
        let repo_root = repo_root.as_ref();
        let upload_id = upload_id.into();
        crate::upload::validate_upload_id(&upload_id)?;

        let part_store = PartStore::new(repo_root.join("parts"))?;
        let uploads = crate::upload::UploadManager::new(repo_root.join("uploads"), part_store)?;
        Ok(Self { uploads, upload_id })
    }

    pub fn upload_id(&self) -> &str {
        &self.upload_id
    }

    pub fn put_part(&self, part_number: u32, bytes: &[u8]) -> Result<String, UploadError> {
        self.uploads.put_part(&self.upload_id, part_number, bytes)
    }

    pub fn complete(&self) -> Result<(Manifest, String), UploadError> {
        self.uploads.complete(&self.upload_id)
    }
}

pub fn ingest_file(
    repo_root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    part_size: u64,
) -> Result<IngestResult, IngestError> {
    let repo = crate::repo::Repository::open(repo_root)?;
    repo.ingest_file(path, part_size)
}

/// Ingest using a custom backend (positional reads only).
///
/// # Stability
/// This API is **unstable** and gated behind the `backend-unstable` Cargo feature. It exists so
/// external backends (e.g. io_uring) can plug into core ingest without forking core logic.
#[cfg(feature = "backend-unstable")]
pub fn ingest_file_with_backend<B: IngestBackend>(
    repo_root: impl AsRef<Path>,
    path: impl AsRef<Path>,
    part_size: u64,
    backend: B,
) -> Result<IngestResult, IngestError> {
    let repo = crate::repo::Repository::open(repo_root)?;
    let path = path.as_ref();
    let file_len = std::fs::metadata(path)?.len();
    crate::repo::ingest_file_with_backend(&repo, path, file_len, part_size, backend)
}

impl Manifest {
    /// Stable human-readable output, intended for `omnisstream inspect`.
    pub fn inspect(&self) -> String {
        crate::inspect::format_manifest(self)
    }
}
