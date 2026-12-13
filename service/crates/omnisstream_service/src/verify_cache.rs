use std::num::NonZeroUsize;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lru::LruCache;

use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::metrics::{Metrics, Route};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified_unix_nanos: Option<u64>,
}

impl FileFingerprint {
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        let modified_unix_nanos = meta.modified().ok().and_then(|t| to_unix_nanos(t).ok());
        Self {
            len: meta.len(),
            modified_unix_nanos,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct VerifiedEntry {
    verified_at: Instant,
    fingerprint: FileFingerprint,
}

#[derive(Debug)]
pub struct VerifiedPartCache {
    ttl: Duration,
    inner: Option<std::sync::Mutex<LruCache<String, VerifiedEntry>>>,
}

impl VerifiedPartCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        let inner = NonZeroUsize::new(max_entries)
            .map(LruCache::new)
            .map(std::sync::Mutex::new);
        Self { ttl, inner }
    }

    pub fn is_verified(&self, digest_hex: &str, fingerprint: FileFingerprint) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };

        let mut cache = inner.lock().expect("verified part cache mutex poisoned");

        let Some(entry) = cache.get(digest_hex) else {
            return false;
        };

        if self.ttl.is_zero() {
            cache.pop(digest_hex);
            return false;
        }

        if entry.fingerprint != fingerprint {
            cache.pop(digest_hex);
            return false;
        }

        if entry.verified_at.elapsed() > self.ttl {
            cache.pop(digest_hex);
            return false;
        }

        true
    }

    pub fn insert_verified(&self, digest_hex: String, fingerprint: FileFingerprint) {
        let Some(inner) = &self.inner else {
            return;
        };

        let mut cache = inner.lock().expect("verified part cache mutex poisoned");

        cache.put(
            digest_hex,
            VerifiedEntry {
                verified_at: Instant::now(),
                fingerprint,
            },
        );
    }

    pub fn invalidate(&self, digest_hex: &str) {
        let Some(inner) = &self.inner else {
            return;
        };

        let mut cache = inner.lock().expect("verified part cache mutex poisoned");
        cache.pop(digest_hex);
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn ensure_part_verified(
    cache: &VerifiedPartCache,
    disk_io: &DiskIo,
    metrics: &Metrics,
    expected_digest: [u8; 32],
    digest_hex: &str,
    path: &Path,
    fingerprint: FileFingerprint,
    route: Route,
) -> Result<(), ApiError> {
    if cache.is_verified(digest_hex, fingerprint) {
        return Ok(());
    }

    let path = path.to_path_buf();
    let start = Instant::now();

    let actual = disk_io.blake3_digest(&path, fingerprint.len, route).await?;

    let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    metrics.observe_part_verify_seconds(micros);

    if actual != expected_digest {
        metrics.inc_part_verify_fail();
        return Err(ApiError::CorruptData(format!(
            "part digest mismatch for {}",
            path.display()
        )));
    }

    cache.insert_verified(digest_hex.to_string(), fingerprint);
    Ok(())
}

fn to_unix_nanos(t: SystemTime) -> Result<u64, std::time::SystemTimeError> {
    Ok(t.duration_since(UNIX_EPOCH)?
        .as_nanos()
        .min(u64::MAX as u128) as u64)
}
