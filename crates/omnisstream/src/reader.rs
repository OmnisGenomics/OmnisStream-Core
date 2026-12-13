use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use rayon::prelude::*;

use crate::hashing::{hash_reader_with, Blake3Digest, Crc32c, HashSummary};
use crate::manifest::{Manifest, ManifestValidationError};
use crate::object_version::{compute_object_version, ObjectVersionEntry};
use crate::part_store::PartStore;
use crate::pb::omnisstream::v1 as pbv1;

/// Compact metadata for the version-pinned Service. No stored bytes or verification results.
#[doc(hidden)]
pub struct ReadIndex {
    pub object_id: Box<str>,
    pub commit_id: Option<Box<str>>,
    pub version: String,
    pub object_length: u64,
    pub parts: Box<[ReadPart]>,
}

#[doc(hidden)]
pub struct ReadPart {
    pub part_number: u32,
    pub offset: u64,
    pub length: u64,
    pub stored_length: u64,
    pub compression: i32,
    pub relative_path: Box<str>,
    pub digest: [u8; 32],
    pub crc32c: u32,
}

impl Manifest {
    /// Project the already decoded protobuf after validating all part metadata.
    /// The caller still has to bind object and version and verify every payload.
    #[doc(hidden)]
    pub fn native_read_index(&self) -> Result<ReadIndex, ReaderError> {
        let version = self.native_object_version()?.to_hex();
        let pb = self.pb();
        let mut parts = Vec::with_capacity(pb.parts.len());
        for p in &pb.parts {
            parts.push(ReadPart {
                part_number: p.part_number,
                offset: p.offset,
                length: p.length,
                stored_length: p.stored_length,
                compression: p.compression,
                relative_path: p.relative_path.as_str().into(),
                digest: *blake3_digest_from_part(p)?.as_bytes(),
                crc32c: crc32c_digest_from_part(p)?.value(),
            });
        }
        Ok(ReadIndex {
            object_id: pb.object_id.as_str().into(),
            commit_id: pb.commit.as_ref().map(|c| c.commit_id.as_str().into()),
            version,
            object_length: pb.object_length,
            parts: parts.into_boxed_slice(),
        })
    }

    /// Recompute the native repository version from the ordered part list.
    /// This checks metadata only. Reads must still verify the stored bytes.
    #[doc(hidden)]
    pub fn native_object_version(&self) -> Result<Blake3Digest, ReaderError> {
        self.validate_basic()?;
        let mut entries = Vec::with_capacity(self.parts_len());
        for part in &self.pb().parts {
            entries.push(ObjectVersionEntry {
                part_number: part.part_number,
                length: part.length,
                blake3_256: blake3_digest_from_part(part)?,
            });
        }
        Ok(compute_object_version(&entries))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PartResolver {
    base_dir: PathBuf,
    part_store: Option<PartStore>,
}

impl PartResolver {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
            part_store: None,
        }
    }

    pub fn with_part_store(mut self, part_store: PartStore) -> Self {
        self.part_store = Some(part_store);
        self
    }

    fn open_part(&self, part: &pbv1::PartMeta) -> Result<File, ReaderError> {
        if !part.relative_path.is_empty() {
            let path = self.base_dir.join(&part.relative_path);
            return Ok(File::open(path)?);
        }

        let Some(part_store) = &self.part_store else {
            return Err(ReaderError::NoPartStoreForDigest);
        };

        let blake3 = blake3_digest_from_part(part)?;
        Ok(part_store.open(blake3)?)
    }
}

pub(crate) fn cat(
    manifest: &Manifest,
    resolver: &PartResolver,
    out: &mut impl Write,
) -> Result<(), ReaderError> {
    range(manifest, resolver, 0, manifest.pb().object_length, out)
}

// Read each touched part once. Retain only the requested stored bytes until
// both hashes and the exact length pass, so a replaced file cannot change
// the bytes between validation and output. Large snapshots spill to disk.
fn checked_slice(
    resolver: &PartResolver,
    part: &pbv1::PartMeta,
    start: u64,
    len: u64,
) -> Result<tempfile::SpooledTempFile, ReaderError> {
    let end = start
        .checked_add(len)
        .ok_or(ReaderError::RangeOutOfBounds)?;
    if end > part.stored_length {
        return Err(ReaderError::RangeOutOfBounds);
    }
    let mut snapshot = tempfile::spooled_tempfile(8 * 1024 * 1024);
    let mut file = resolver.open_part(part)?;
    let summary = hash_reader_exact(&mut file, part.stored_length, |pos, chunk| {
        let n = chunk.len() as u64;
        let lo = start.saturating_sub(pos).min(n) as usize;
        let hi = end.saturating_sub(pos).min(n) as usize;
        if lo < hi {
            snapshot.write_all(&chunk[lo..hi])?;
        }
        Ok(())
    })?;
    check_digests(part, &summary)?;
    snapshot.rewind()?;
    Ok(snapshot)
}

fn check_digests(part: &pbv1::PartMeta, summary: &HashSummary) -> Result<(), ReaderError> {
    let expected_crc32c = crc32c_digest_from_part(part)?;
    let expected_blake3 = blake3_digest_from_part(part)?;

    if summary.crc32c.to_be_bytes() != expected_crc32c.to_be_bytes() {
        return Err(ReaderError::HashMismatch {
            part_number: part.part_number,
            alg: "crc32c",
            expected_hex: expected_crc32c.to_be_hex(),
            actual_hex: summary.crc32c.to_be_hex(),
        });
    }
    if summary.blake3_256.as_bytes() != expected_blake3.as_bytes() {
        return Err(ReaderError::HashMismatch {
            part_number: part.part_number,
            alg: "blake3-256",
            expected_hex: expected_blake3.to_hex(),
            actual_hex: summary.blake3_256.to_hex(),
        });
    }

    Ok(())
}

pub(crate) fn verify(
    manifest: &Manifest,
    resolver: &PartResolver,
) -> Result<VerifySummary, ReaderError> {
    manifest.validate_basic()?;

    let parts = &manifest.pb().parts;
    let total_bytes = parts
        .par_iter()
        .try_fold(
            || 0_u64,
            |acc, part| -> Result<u64, ReaderError> {
                let mut f = resolver.open_part(part)?;
                let summary = hash_reader_exact(&mut f, part.stored_length, |_, _| Ok(()))?;

                check_digests(part, &summary)?;
                Ok(acc.saturating_add(part.stored_length))
            },
        )
        .try_reduce(|| 0_u64, |a, b| Ok(a.saturating_add(b)))?;

    Ok(VerifySummary {
        parts: parts.len(),
        bytes: total_bytes,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifySummary {
    pub parts: usize,
    pub bytes: u64,
}

pub(crate) fn range(
    manifest: &Manifest,
    resolver: &PartResolver,
    offset: u64,
    len: u64,
    out: &mut impl Write,
) -> Result<(), ReaderError> {
    manifest.validate_basic()?;

    if len == 0 {
        if offset > manifest.pb().object_length {
            return Err(ReaderError::RangeOutOfBounds);
        }
        return Ok(());
    }
    let end = offset
        .checked_add(len)
        .ok_or(ReaderError::RangeOutOfBounds)?;
    if end > manifest.pb().object_length {
        return Err(ReaderError::RangeOutOfBounds);
    }

    let mut remaining = len;
    let mut cur = offset;

    while remaining > 0 {
        let (idx, within) =
            locate_part(&manifest.pb().parts, cur).ok_or(ReaderError::RangeOutOfBounds)?;
        let part = &manifest.pb().parts[idx];

        let available = part.length.saturating_sub(within);
        let to_read = available.min(remaining);

        match part.compression {
            c if c == pbv1::CompressionAlgorithm::None as i32 => {
                let mut verified = checked_slice(resolver, part, within, to_read)?;
                copy_exact(&mut verified, out, to_read)?;
            }
            c if c == pbv1::CompressionAlgorithm::ZstdSeekable as i32 => {
                #[cfg(feature = "compression")]
                {
                    let mut verified = checked_slice(resolver, part, 0, part.stored_length)?;
                    let table = zstd_framed::table::read_seek_table(&mut verified)?;
                    verified.rewind()?;
                    let builder = zstd_framed::ZstdReader::builder(verified);
                    let mut decoder = match table {
                        Some(table) => builder.with_seek_table(table),
                        None => builder,
                    }
                    .build()?;
                    decoder.seek(io::SeekFrom::Start(within))?;
                    copy_exact(&mut decoder, out, to_read)?;
                }
                #[cfg(not(feature = "compression"))]
                {
                    return Err(ReaderError::UnsupportedCompression {
                        part_number: part.part_number,
                        compression: c,
                    });
                }
            }
            c => {
                return Err(ReaderError::UnsupportedCompression {
                    part_number: part.part_number,
                    compression: c,
                });
            }
        }

        remaining -= to_read;
        cur += to_read;
    }

    Ok(())
}

fn locate_part(parts: &[pbv1::PartMeta], offset: u64) -> Option<(usize, u64)> {
    let mut lo = 0_usize;
    let mut hi = parts.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let p = &parts[mid];
        let start = p.offset;
        let end = p.offset.saturating_add(p.length);
        if offset < start {
            hi = mid;
        } else if offset >= end {
            lo = mid + 1;
        } else {
            return Some((mid, offset - start));
        }
    }
    None
}

fn copy_exact(reader: &mut impl Read, writer: &mut impl Write, mut n: u64) -> io::Result<()> {
    let mut buf = [0_u8; 64 * 1024];
    while n > 0 {
        let chunk = (buf.len() as u64).min(n) as usize;
        let got = reader.read(&mut buf[..chunk])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            ));
        }
        writer.write_all(&buf[..got])?;
        n -= got as u64;
    }
    Ok(())
}

fn hash_reader_exact(
    reader: &mut impl Read,
    n: u64,
    consume: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> Result<HashSummary, ReaderError> {
    let summary = {
        let mut limited = reader.take(n);
        let summary = hash_reader_with(&mut limited, consume)?;
        if summary.len != n {
            return Err(ReaderError::UnexpectedEof);
        }
        summary
    };

    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "part payload has trailing bytes beyond manifest stored_length",
        )
        .into());
    }
    Ok(summary)
}

fn blake3_digest_from_part(part: &pbv1::PartMeta) -> Result<Blake3Digest, ReaderError> {
    let hash = part
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .ok_or(ReaderError::MissingDigest { alg: "blake3-256" })?;
    if hash.digest.len() != 32 {
        return Err(ReaderError::InvalidDigestLength {
            alg: "blake3-256",
            expected: 32,
            actual: hash.digest.len(),
        });
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hash.digest);
    Ok(Blake3Digest::from_bytes(out))
}

fn crc32c_digest_from_part(part: &pbv1::PartMeta) -> Result<Crc32c, ReaderError> {
    let hash = part
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Crc32c as i32)
        .ok_or(ReaderError::MissingDigest { alg: "crc32c" })?;
    if hash.digest.len() != 4 {
        return Err(ReaderError::InvalidDigestLength {
            alg: "crc32c",
            expected: 4,
            actual: hash.digest.len(),
        });
    }
    let mut out = [0_u8; 4];
    out.copy_from_slice(&hash.digest);
    Ok(Crc32c::from_u32(u32::from_be_bytes(out)))
}

#[derive(Debug, thiserror::Error)]
pub enum ReaderError {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    ManifestValidation(#[from] ManifestValidationError),

    #[error("part store is required for digest-addressed parts")]
    NoPartStoreForDigest,

    #[error("unsupported compression for part_number={part_number}: {compression}")]
    UnsupportedCompression { part_number: u32, compression: i32 },

    #[error("missing required digest: {alg}")]
    MissingDigest { alg: &'static str },

    #[error("invalid digest length for {alg}: expected {expected}, got {actual}")]
    InvalidDigestLength {
        alg: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("hash mismatch for part_number={part_number} ({alg}): expected={expected_hex} actual={actual_hex}")]
    HashMismatch {
        part_number: u32,
        alg: &'static str,
        expected_hex: String,
        actual_hex: String,
    },

    #[error("range out of bounds")]
    RangeOutOfBounds,

    #[error("unexpected EOF while reading part payload")]
    UnexpectedEof,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn spec_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/omnisstream-spec")
    }

    fn load_manifest(vector: &str) -> Manifest {
        let bytes = std::fs::read(
            spec_root()
                .join("test-vectors")
                .join(vector)
                .join("manifest.pb"),
        )
        .unwrap();
        Manifest::from_pb_bytes(&bytes).unwrap()
    }

    fn copy_vector_to_temp(vector: &str) -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let src = spec_root().join("test-vectors").join(vector);
        let dst = temp.path().join(vector);

        std::fs::create_dir_all(dst.join("parts")).unwrap();
        std::fs::copy(src.join("manifest.pb"), dst.join("manifest.pb")).unwrap();
        for ent in std::fs::read_dir(src.join("parts")).unwrap() {
            let ent = ent.unwrap();
            if ent.file_type().unwrap().is_file() {
                std::fs::copy(ent.path(), dst.join("parts").join(ent.file_name())).unwrap();
            }
        }

        (temp, dst)
    }

    #[test]
    fn cat_matches_vector_minimal_bytes() {
        let manifest = load_manifest("vector-minimal");
        let base_dir = spec_root().join("test-vectors/vector-minimal");
        let resolver = PartResolver::new(&base_dir);

        let mut out = Vec::new();
        cat(&manifest, &resolver, &mut out).unwrap();

        let mut expected = Vec::new();
        for part in &manifest.pb().parts {
            let bytes = std::fs::read(base_dir.join(&part.relative_path)).unwrap();
            expected.extend_from_slice(&bytes);
        }

        assert_eq!(out, expected);
        assert_eq!(out.len() as u64, manifest.pb().object_length);
    }

    #[test]
    fn range_spans_part_boundaries() {
        let manifest = load_manifest("vector-minimal");
        let base_dir = spec_root().join("test-vectors/vector-minimal");
        let resolver = PartResolver::new(&base_dir);

        let mut full = Vec::new();
        cat(&manifest, &resolver, &mut full).unwrap();

        let offset = 4_u64;
        let len = 5_u64;
        let mut got = Vec::new();
        range(&manifest, &resolver, offset, len, &mut got).unwrap();

        let expected = &full[offset as usize..(offset + len) as usize];
        assert_eq!(got, expected);
    }

    #[test]
    fn verify_detects_corruption() {
        let (_temp, dst) = copy_vector_to_temp("vector-minimal");

        let bytes = std::fs::read(dst.join("manifest.pb")).unwrap();
        let manifest = Manifest::from_pb_bytes(&bytes).unwrap();
        let resolver = PartResolver::new(&dst);

        verify(&manifest, &resolver).unwrap();

        // Flip one byte.
        let part_path = dst.join("parts/part-0002.bin");
        let mut part_bytes = std::fs::read(&part_path).unwrap();
        part_bytes[0] ^= 0xFF;
        std::fs::write(&part_path, part_bytes).unwrap();

        let err = verify(&manifest, &resolver).unwrap_err();
        assert!(matches!(err, ReaderError::HashMismatch { .. }));
    }

    #[test]
    fn verify_detects_truncated_part() {
        let (_temp, dst) = copy_vector_to_temp("vector-minimal");

        let bytes = std::fs::read(dst.join("manifest.pb")).unwrap();
        let manifest = Manifest::from_pb_bytes(&bytes).unwrap();
        let resolver = PartResolver::new(&dst);

        verify(&manifest, &resolver).unwrap();

        // Truncate a part.
        let part_path = dst.join("parts/part-0001.bin");
        let mut part_bytes = std::fs::read(&part_path).unwrap();
        part_bytes.pop();
        std::fs::write(&part_path, part_bytes).unwrap();

        let err = verify(&manifest, &resolver).unwrap_err();
        assert!(matches!(err, ReaderError::UnexpectedEof));
    }

    #[test]
    fn verify_detects_trailing_part_bytes() {
        let (_temp, dst) = copy_vector_to_temp("vector-minimal");

        let bytes = std::fs::read(dst.join("manifest.pb")).unwrap();
        let manifest = Manifest::from_pb_bytes(&bytes).unwrap();
        let resolver = PartResolver::new(&dst);

        verify(&manifest, &resolver).unwrap();

        let part_path = dst.join("parts/part-0001.bin");
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&part_path)
            .unwrap();
        f.write_all(b"extra").unwrap();

        let err = verify(&manifest, &resolver).unwrap_err();
        assert!(matches!(err, ReaderError::Io(e) if e.kind() == io::ErrorKind::InvalidData));
    }

    #[test]
    fn range_zero_length_at_object_end_is_ok() {
        let manifest = load_manifest("vector-minimal");
        let base_dir = spec_root().join("test-vectors/vector-minimal");
        let resolver = PartResolver::new(&base_dir);

        let mut got = Vec::new();
        range(
            &manifest,
            &resolver,
            manifest.pb().object_length,
            0,
            &mut got,
        )
        .unwrap();
        assert!(got.is_empty());
    }

    #[test]
    fn range_zero_length_past_object_end_is_out_of_bounds() {
        let manifest = load_manifest("vector-minimal");
        let base_dir = spec_root().join("test-vectors/vector-minimal");
        let resolver = PartResolver::new(&base_dir);

        let mut got = Vec::new();
        let err = range(
            &manifest,
            &resolver,
            manifest.pb().object_length + 1,
            0,
            &mut got,
        )
        .unwrap_err();
        assert!(matches!(err, ReaderError::RangeOutOfBounds));
    }

    #[test]
    fn verify_passes_vector_compressed() {
        let manifest = load_manifest("vector-compressed");
        let base_dir = spec_root().join("test-vectors/vector-compressed");
        let resolver = PartResolver::new(&base_dir);

        verify(&manifest, &resolver).unwrap();
    }

    #[test]
    fn range_checks_the_entire_touched_part_only() {
        let (_tmp, dir) = copy_vector_to_temp("vector-minimal");
        let manifest = load_manifest("vector-minimal");
        let resolver = PartResolver::new(&dir);
        let first = &manifest.pb().parts[0];
        let path = dir.join(&first.relative_path);
        let mut bytes = std::fs::read(&path).unwrap();
        let mut out = Vec::new();
        assert!(bytes.len() > 1);
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            range(&manifest, &resolver, 0, 1, &mut out),
            Err(ReaderError::HashMismatch { .. })
        ));
        assert!(out.is_empty());
        assert!(cat(&manifest, &resolver, &mut out).is_err());
        assert!(out.is_empty());
        range(&manifest, &resolver, first.length, 1, &mut out).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn range_rejects_a_mismatched_blake3_even_with_valid_crc() {
        let (_tmp, dir) = copy_vector_to_temp("vector-minimal");
        let mut pb = load_manifest("vector-minimal").into_pb();
        let hash = pb.parts[0]
            .hashes
            .iter_mut()
            .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
            .unwrap();
        hash.digest[0] ^= 1;
        let mut out = Vec::new();
        let result = range(&Manifest::new(pb), &PartResolver::new(&dir), 0, 1, &mut out);
        assert!(matches!(
            result,
            Err(ReaderError::HashMismatch {
                alg: "blake3-256",
                ..
            })
        ));
        assert!(out.is_empty());
    }

    #[test]
    fn large_checked_slices_spill_and_survive_source_replacement() {
        let (_tmp, dir) = copy_vector_to_temp("vector-minimal");
        let mut part = load_manifest("vector-minimal").into_pb().parts.remove(0);
        let mut bytes = vec![42; 8 * 1024 * 1024 + 17];
        bytes[65536] = 11;
        let path = dir.join(&part.relative_path);
        std::fs::write(&path, &bytes).unwrap();
        part.length = bytes.len() as u64;
        part.stored_length = part.length;
        for h in &mut part.hashes {
            if h.alg == pbv1::HashAlgorithm::Blake3256 as i32 {
                h.digest = blake3::hash(&bytes).as_bytes().to_vec();
            } else if h.alg == pbv1::HashAlgorithm::Crc32c as i32 {
                h.digest = crc32c::crc32c(&bytes).to_be_bytes().to_vec();
            }
        }
        let resolver = PartResolver::new(&dir);
        let mut snapshot = checked_slice(&resolver, &part, 0, part.length).unwrap();
        assert!(snapshot.is_rolled());
        let mut tiny = checked_slice(&resolver, &part, 65535, 3).unwrap();
        assert!(!tiny.is_rolled());
        std::fs::write(path, b"changed").unwrap();
        let mut out = Vec::new();
        tiny.read_to_end(&mut out).unwrap();
        assert_eq!(&out, &[42, 11, 42]);
        out.clear();
        snapshot.read_to_end(&mut out).unwrap();
        assert_eq!(out, bytes);
    }
}
