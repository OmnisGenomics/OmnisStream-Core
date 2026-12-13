use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::fs_util::{fsync_dir, sync_file};
use crate::hashing::{blake3_256_bytes, hash_reader, Blake3Digest, HashSummary};

#[cfg(all(feature = "group-commit", target_os = "linux"))]
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct PartStore {
    root: PathBuf,
    #[cfg(all(feature = "group-commit", target_os = "linux"))]
    group_commit: Option<Arc<crate::group_commit::DurabilityBatcher>>,
}

impl PartStore {
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(root.join("_tmp"))?;

        #[cfg(all(feature = "group-commit", target_os = "linux"))]
        let group_commit = match crate::durability::group_commit_config() {
            Some(cfg) => Some(crate::group_commit::DurabilityBatcher::start(&root, cfg)?),
            None => None,
        };

        Ok(Self {
            root,
            #[cfg(all(feature = "group-commit", target_os = "linux"))]
            group_commit,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn exists(&self, digest: Blake3Digest) -> bool {
        self.path_for_digest(digest).is_file()
    }

    pub fn open(&self, digest: Blake3Digest) -> io::Result<File> {
        File::open(self.path_for_digest(digest))
    }

    pub fn put_bytes(&self, bytes: &[u8]) -> io::Result<Blake3Digest> {
        let digest = blake3_256_bytes(bytes);
        self.put_bytes_with_verified_digest(digest, bytes)?;
        Ok(digest)
    }

    pub fn put_bytes_with_digest(&self, digest: Blake3Digest, bytes: &[u8]) -> io::Result<()> {
        if blake3_256_bytes(bytes) != digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "part digest does not match bytes",
            ));
        }
        self.put_bytes_with_verified_digest(digest, bytes)
    }

    // A filename alone is not evidence that the payload is intact. Leave a
    // damaged shared part untouched for an explicit repair operation.
    fn verify_existing(&self, digest: Blake3Digest) -> io::Result<()> {
        if hash_reader(&mut self.open(digest)?)?.blake3_256 != digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("stored part {} failed BLAKE3 verification", digest.to_hex()),
            ));
        }
        Ok(())
    }

    fn put_bytes_with_verified_digest(&self, digest: Blake3Digest, bytes: &[u8]) -> io::Result<()> {
        let final_path = self.path_for_digest(digest);

        #[cfg(all(feature = "group-commit", target_os = "linux"))]
        if let Some(batcher) = self.group_commit.as_ref() {
            return self.put_bytes_with_digest_group_commit(batcher, &final_path, digest, bytes);
        }

        if final_path.is_file() {
            return self.verify_existing(digest);
        }

        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut tmp = tempfile::NamedTempFile::new_in(self.tmp_dir())?;
        tmp.as_file_mut().write_all(bytes)?;
        tmp.as_file_mut().flush()?;
        sync_file(tmp.as_file())?;

        self.rename_atomic_strict(tmp.into_temp_path(), &final_path, digest)
    }

    pub fn put_reader(&self, reader: &mut impl Read) -> io::Result<(Blake3Digest, HashSummary)> {
        let mut tmp = tempfile::NamedTempFile::new_in(self.tmp_dir())?;
        let summary = copy_and_hash(reader, tmp.as_file_mut())?;
        tmp.as_file_mut().flush()?;

        let digest = summary.blake3_256;
        let final_path = self.path_for_digest(digest);

        #[cfg(all(feature = "group-commit", target_os = "linux"))]
        if let Some(batcher) = self.group_commit.as_ref() {
            return self.put_reader_group_commit(batcher, tmp, summary, &final_path);
        }

        if final_path.is_file() {
            self.verify_existing(digest)?;
            return Ok((digest, summary));
        }

        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        sync_file(tmp.as_file())?;

        self.rename_atomic_strict(tmp.into_temp_path(), &final_path, digest)?;
        Ok((digest, summary))
    }

    fn path_for_digest(&self, digest: Blake3Digest) -> PathBuf {
        let hex = digest.to_hex();
        let (p1, p2) = (&hex[0..2], &hex[2..4]);
        self.root.join(p1).join(p2).join(hex)
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("_tmp")
    }

    fn rename_atomic_strict(
        &self,
        tmp_path: tempfile::TempPath,
        final_path: &Path,
        digest: Blake3Digest,
    ) -> io::Result<()> {
        match std::fs::rename(&tmp_path, final_path) {
            Ok(()) => {
                if let Some(parent) = final_path.parent() {
                    fsync_dir(parent)?;
                }
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => self.verify_existing(digest),
            Err(e) => Err(e),
        }
    }

    #[cfg(all(feature = "group-commit", target_os = "linux"))]
    fn ensure_durable_if_exists_group_commit(
        &self,
        batcher: &crate::group_commit::DurabilityBatcher,
        final_path: &Path,
    ) -> io::Result<bool> {
        let token = {
            let _guard = batcher.lock_submission();
            if !final_path.is_file() {
                return Ok(false);
            }
            batcher.flush_if_pending_locked()?
        };
        if let Some(token) = token {
            token.wait()?;
        }
        Ok(true)
    }

    #[cfg(all(feature = "group-commit", target_os = "linux"))]
    fn put_bytes_with_digest_group_commit(
        &self,
        batcher: &Arc<crate::group_commit::DurabilityBatcher>,
        final_path: &Path,
        digest: Blake3Digest,
        bytes: &[u8],
    ) -> io::Result<()> {
        if self.ensure_durable_if_exists_group_commit(batcher, final_path)? {
            return self.verify_existing(digest);
        }

        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut tmp = tempfile::NamedTempFile::new_in(self.tmp_dir())?;
        tmp.as_file_mut().write_all(bytes)?;
        tmp.as_file_mut().flush()?;

        let tmp_path = tmp.into_temp_path();
        let token = {
            let _guard = batcher.lock_submission();
            match std::fs::rename(&tmp_path, final_path) {
                Ok(()) => Some(batcher.submit_write_locked()?),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    self.verify_existing(digest)?;
                    batcher.flush_if_pending_locked()?
                }
                Err(e) => return Err(e),
            }
        };

        if let Some(token) = token {
            token.wait()?;
        }
        Ok(())
    }

    #[cfg(all(feature = "group-commit", target_os = "linux"))]
    fn put_reader_group_commit(
        &self,
        batcher: &Arc<crate::group_commit::DurabilityBatcher>,
        tmp: tempfile::NamedTempFile,
        summary: HashSummary,
        final_path: &Path,
    ) -> io::Result<(Blake3Digest, HashSummary)> {
        let digest = summary.blake3_256;

        if self.ensure_durable_if_exists_group_commit(batcher, final_path)? {
            self.verify_existing(digest)?;
            return Ok((digest, summary));
        }

        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let tmp_path = tmp.into_temp_path();
        let token = {
            let _guard = batcher.lock_submission();
            match std::fs::rename(&tmp_path, final_path) {
                Ok(()) => Some(batcher.submit_write_locked()?),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    self.verify_existing(digest)?;
                    batcher.flush_if_pending_locked()?
                }
                Err(e) => return Err(e),
            }
        };

        if let Some(token) = token {
            token.wait()?;
        }
        Ok((digest, summary))
    }
}

fn copy_and_hash(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<HashSummary> {
    let mut crc = 0_u32;
    let mut hasher = blake3::Hasher::new();

    let mut buf = [0_u8; 64 * 1024];
    let mut len = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        len += n as u64;
        crc = crc32c::crc32c_append(crc, &buf[..n]);
        hasher.update(&buf[..n]);
    }

    Ok(HashSummary {
        len,
        crc32c: crate::hashing::Crc32c::from_u32(crc),
        blake3_256: Blake3Digest::from_bytes(*hasher.finalize().as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_bytes_is_deduped() {
        let dir = tempfile::tempdir().unwrap();
        let store = PartStore::new(dir.path()).unwrap();

        let d1 = store.put_bytes(b"hello").unwrap();
        let d2 = store.put_bytes(b"hello").unwrap();
        assert_eq!(d1, d2);

        let path = store.path_for_digest(d1);
        assert!(path.is_file());
    }

    #[test]
    fn put_bytes_with_digest_rejects_mismatched_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = PartStore::new(dir.path()).unwrap();
        let digest = blake3_256_bytes(b"different bytes");
        let path = store.path_for_digest(digest);

        let err = store
            .put_bytes_with_digest(digest, b"stored bytes")
            .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!path.exists());
    }

    #[test]
    fn put_reader_is_atomic_and_deduped() {
        let dir = tempfile::tempdir().unwrap();
        let store = PartStore::new(dir.path()).unwrap();

        let mut r1: &mut dyn Read = &mut &b"abc123"[..];
        let (d1, _s1) = store.put_reader(&mut r1).unwrap();
        let mut r2: &mut dyn Read = &mut &b"abc123"[..];
        let (d2, _s2) = store.put_reader(&mut r2).unwrap();
        assert_eq!(d1, d2);

        assert!(store.exists(d1));
        let mut f = store.open(d1).unwrap();
        let mut out = Vec::new();
        f.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc123");
    }

    #[test]
    fn damaged_duplicates_are_not_silently_reused_or_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let store = PartStore::new(dir.path()).unwrap();
        let original = b"verified payload";
        let digest = store.put_bytes(original).unwrap();
        let path = store.path_for_digest(digest);
        for bad in [
            b"verified payloae".as_slice(),
            b"verified",
            b"verified payload!",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(
                store.put_bytes(original).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                store.put_reader(&mut &original[..]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(std::fs::read(&path).unwrap(), bad);
        }
    }
}
