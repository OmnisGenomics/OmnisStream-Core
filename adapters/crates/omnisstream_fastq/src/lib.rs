#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use omnisstream::api::{Blake3Digest, Crc32c};
use omnisstream::PartStore;
use prost::Message as _;

use crate::pb::omnisstream::v1 as pbv1;

mod pb;

#[derive(Clone, Copy, Debug)]
pub enum PartCompression {
    None,
    /// Experimental adapter framing. Core and Service cannot reconstruct it.
    ZstdSeekable {
        frame_size: usize,
        level: i32,
    },
}

#[derive(Clone, Debug)]
pub struct FastqIngestOptions {
    pub part_size_bytes: usize,
    pub sample: Option<String>,
    pub lane: Option<String>,
    pub read_group: Option<String>,
    pub compression: PartCompression,
}

impl Default for FastqIngestOptions {
    fn default() -> Self {
        Self {
            part_size_bytes: 4 * 1024 * 1024,
            sample: None,
            lane: None,
            read_group: None,
            compression: PartCompression::None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FastqIngestResult {
    pub object_id: String,
    pub object_version: String,
    pub manifest_path: PathBuf,
    pub record_count: u64,
}

pub fn ingest_fastq_single(
    repo_root: impl AsRef<Path>,
    input_path: impl AsRef<Path>,
    opts: &FastqIngestOptions,
) -> anyhow::Result<FastqIngestResult> {
    let repo_root = repo_root.as_ref();
    let input_path = input_path.as_ref();
    let object_id = object_id_from_path(input_path);

    let part_store = PartStore::new(repo_root.join("parts"))?;
    let ingest = ingest_one_file(&part_store, input_path, &object_id, opts, None)?;

    let manifest_path = manifest_path(repo_root, &ingest.object_id, &ingest.object_version);
    write_manifest(&manifest_path, &ingest.manifest_bytes)?;
    write_latest(repo_root, &ingest)?;

    Ok(FastqIngestResult {
        object_id: ingest.object_id,
        object_version: ingest.object_version,
        manifest_path,
        record_count: ingest.record_count,
    })
}

pub fn ingest_fastq_paired(
    repo_root: impl AsRef<Path>,
    r1_path: impl AsRef<Path>,
    r2_path: impl AsRef<Path>,
    opts: &FastqIngestOptions,
) -> anyhow::Result<(FastqIngestResult, FastqIngestResult)> {
    let repo_root = repo_root.as_ref();
    let r1_path = r1_path.as_ref();
    let r2_path = r2_path.as_ref();

    let r1_id = object_id_from_path(r1_path);
    let r2_id = object_id_from_path(r2_path);
    // Each object has a single latest pointer, even for files in different directories.
    anyhow::ensure!(
        r1_id != r2_id,
        "paired FASTQ inputs need distinct file names because file names are object IDs"
    );

    let part_store = PartStore::new(repo_root.join("parts"))?;
    let (r1, r2) = ingest_pair(&part_store, r1_path, r2_path, &r1_id, &r2_id, opts)?;

    let r1_manifest_path = manifest_path(repo_root, &r1.object_id, &r1.object_version);
    let r2_manifest_path = manifest_path(repo_root, &r2.object_id, &r2.object_version);

    // A metadata conflict in either mate must stop both publications.
    check_existing_manifest(&r1_manifest_path, &r1.manifest_bytes)?;
    check_existing_manifest(&r2_manifest_path, &r2.manifest_bytes)?;
    write_manifest(&r1_manifest_path, &r1.manifest_bytes)?;
    write_manifest(&r2_manifest_path, &r2.manifest_bytes)?;
    write_latest(repo_root, &r1)?;
    write_latest(repo_root, &r2)?;

    Ok((
        FastqIngestResult {
            object_id: r1.object_id,
            object_version: r1.object_version,
            manifest_path: r1_manifest_path,
            record_count: r1.record_count,
        },
        FastqIngestResult {
            object_id: r2.object_id,
            object_version: r2.object_version,
            manifest_path: r2_manifest_path,
            record_count: r2.record_count,
        },
    ))
}

struct IngestedObject {
    object_id: String,
    object_version: String,
    record_count: u64,
    manifest_bytes: Vec<u8>,
}

fn ingest_one_file(
    part_store: &PartStore,
    input_path: &Path,
    object_id: &str,
    opts: &FastqIngestOptions,
    read_end: Option<&str>,
) -> anyhow::Result<IngestedObject> {
    anyhow::ensure!(opts.part_size_bytes > 0, "part_size_bytes must be > 0");

    let f = std::fs::File::open(input_path)?;
    let mut r = BufReader::new(f);

    let mut parts = Vec::new();
    let mut version_entries = Vec::new();

    let mut buf = Vec::new();
    let mut part_start_record = 0_u64;
    let mut record_index = 0_u64;
    let mut part_number = 1_u32;
    let mut offset = 0_u64;

    loop {
        let Some(record_bytes) = read_fastq_record(&mut r)
            .with_context(|| format!("FASTQ record {}", record_index + 1))?
        else {
            break;
        };

        if buf.is_empty() {
            part_start_record = record_index;
        } else if buf.len().saturating_add(record_bytes.len()) > opts.part_size_bytes {
            finalize_part(
                part_store,
                &mut parts,
                &mut version_entries,
                part_number,
                offset,
                part_start_record,
                record_index,
                &buf,
                opts,
            )?;
            offset = offset.saturating_add(buf.len() as u64);
            part_number = part_number.saturating_add(1);
            buf.clear();
            part_start_record = record_index;
        }

        buf.extend_from_slice(&record_bytes);
        record_index = record_index.saturating_add(1);
    }

    if !buf.is_empty() {
        finalize_part(
            part_store,
            &mut parts,
            &mut version_entries,
            part_number,
            offset,
            part_start_record,
            record_index,
            &buf,
            opts,
        )?;
        offset = offset.saturating_add(buf.len() as u64);
    }

    anyhow::ensure!(!parts.is_empty(), "input produced zero parts");

    let object_version = compute_object_version(&version_entries);
    let object_version_hex = object_version.to_hex();

    let mut tags = base_object_tags(opts);
    tags.insert("fastq.record_count".to_string(), record_index.to_string());
    if let Some(end) = read_end {
        tags.insert("fastq.read_end".to_string(), end.to_string());
    }

    let manifest = pbv1::ObjectManifest {
        manifest_version: "0.1.0".to_string(),
        object_id: object_id.to_string(),
        object_length: offset,
        parts,
        upload_session: None,
        commit: Some(pbv1::CommitMeta {
            commit_id: object_version_hex.clone(),
            committed_unix_ms: 0,
        }),
        tags,
        extensions: Default::default(),
    };

    Ok(IngestedObject {
        object_id: object_id.to_string(),
        object_version: object_version_hex,
        record_count: record_index,
        manifest_bytes: manifest.encode_to_vec(),
    })
}

fn ingest_pair(
    part_store: &PartStore,
    r1_path: &Path,
    r2_path: &Path,
    r1_id: &str,
    r2_id: &str,
    opts: &FastqIngestOptions,
) -> anyhow::Result<(IngestedObject, IngestedObject)> {
    anyhow::ensure!(opts.part_size_bytes > 0, "part_size_bytes must be > 0");

    let f1 = std::fs::File::open(r1_path)?;
    let f2 = std::fs::File::open(r2_path)?;
    let mut r1 = BufReader::new(f1);
    let mut r2 = BufReader::new(f2);

    let mut parts1 = Vec::new();
    let mut parts2 = Vec::new();
    let mut ver1 = Vec::new();
    let mut ver2 = Vec::new();

    let mut buf1 = Vec::new();
    let mut buf2 = Vec::new();

    let mut part_start_record = 0_u64;
    let mut record_index = 0_u64;
    let mut part_number = 1_u32;
    let mut offset1 = 0_u64;
    let mut offset2 = 0_u64;

    loop {
        let rec1 = read_fastq_record(&mut r1)
            .with_context(|| format!("R1 FASTQ record {}", record_index + 1))?;
        let rec2 = read_fastq_record(&mut r2)
            .with_context(|| format!("R2 FASTQ record {}", record_index + 1))?;

        match (rec1, rec2) {
            (None, None) => break,
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("paired FASTQ inputs have different record counts")
            }
            (Some(rec1), Some(rec2)) => {
                if buf1.is_empty() {
                    part_start_record = record_index;
                } else {
                    let next1 = buf1.len().saturating_add(rec1.len());
                    let next2 = buf2.len().saturating_add(rec2.len());
                    if next1 > opts.part_size_bytes || next2 > opts.part_size_bytes {
                        finalize_part(
                            part_store,
                            &mut parts1,
                            &mut ver1,
                            part_number,
                            offset1,
                            part_start_record,
                            record_index,
                            &buf1,
                            opts,
                        )?;
                        finalize_part(
                            part_store,
                            &mut parts2,
                            &mut ver2,
                            part_number,
                            offset2,
                            part_start_record,
                            record_index,
                            &buf2,
                            opts,
                        )?;
                        offset1 = offset1.saturating_add(buf1.len() as u64);
                        offset2 = offset2.saturating_add(buf2.len() as u64);
                        part_number = part_number.saturating_add(1);
                        buf1.clear();
                        buf2.clear();
                        part_start_record = record_index;
                    }
                }

                buf1.extend_from_slice(&rec1);
                buf2.extend_from_slice(&rec2);
                record_index = record_index.saturating_add(1);
            }
        }
    }

    if !buf1.is_empty() {
        finalize_part(
            part_store,
            &mut parts1,
            &mut ver1,
            part_number,
            offset1,
            part_start_record,
            record_index,
            &buf1,
            opts,
        )?;
        finalize_part(
            part_store,
            &mut parts2,
            &mut ver2,
            part_number,
            offset2,
            part_start_record,
            record_index,
            &buf2,
            opts,
        )?;
        offset1 = offset1.saturating_add(buf1.len() as u64);
        offset2 = offset2.saturating_add(buf2.len() as u64);
    }

    anyhow::ensure!(
        !parts1.is_empty() && !parts2.is_empty(),
        "input produced zero parts"
    );

    let v1 = compute_object_version(&ver1).to_hex();
    let v2 = compute_object_version(&ver2).to_hex();

    let mut tags1 = base_object_tags(opts);
    tags1.insert("fastq.record_count".to_string(), record_index.to_string());
    tags1.insert("fastq.read_end".to_string(), "1".to_string());

    let mut tags2 = base_object_tags(opts);
    tags2.insert("fastq.record_count".to_string(), record_index.to_string());
    tags2.insert("fastq.read_end".to_string(), "2".to_string());

    let m1 = pbv1::ObjectManifest {
        manifest_version: "0.1.0".to_string(),
        object_id: r1_id.to_string(),
        object_length: offset1,
        parts: parts1,
        upload_session: None,
        commit: Some(pbv1::CommitMeta {
            commit_id: v1.clone(),
            committed_unix_ms: 0,
        }),
        tags: tags1,
        extensions: Default::default(),
    };
    let m2 = pbv1::ObjectManifest {
        manifest_version: "0.1.0".to_string(),
        object_id: r2_id.to_string(),
        object_length: offset2,
        parts: parts2,
        upload_session: None,
        commit: Some(pbv1::CommitMeta {
            commit_id: v2.clone(),
            committed_unix_ms: 0,
        }),
        tags: tags2,
        extensions: Default::default(),
    };

    Ok((
        IngestedObject {
            object_id: r1_id.to_string(),
            object_version: v1,
            record_count: record_index,
            manifest_bytes: m1.encode_to_vec(),
        },
        IngestedObject {
            object_id: r2_id.to_string(),
            object_version: v2,
            record_count: record_index,
            manifest_bytes: m2.encode_to_vec(),
        },
    ))
}

fn base_object_tags(opts: &FastqIngestOptions) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    if let Some(v) = &opts.sample {
        tags.insert("sample".to_string(), v.clone());
    }
    if let Some(v) = &opts.lane {
        tags.insert("lane".to_string(), v.clone());
    }
    if let Some(v) = &opts.read_group {
        tags.insert("read_group".to_string(), v.clone());
    }
    tags.insert("format".to_string(), "fastq".to_string());
    tags
}

// Recheck the stored bytes before publishing either FASTQ manifest.
// Read back after the put so the check also covers a racing deduplication hit.
fn verify_stored_part(
    store: &PartStore,
    digest: Blake3Digest,
    expected: &[u8],
) -> anyhow::Result<()> {
    use std::io::Read as _;

    let mut file = store.open(digest)?;
    let mut buf = [0_u8; 64 * 1024];
    for chunk in expected.chunks(buf.len()) {
        let got = &mut buf[..chunk.len()];
        file.read_exact(got)?;
        anyhow::ensure!(got == chunk, "stored bytes differ from input");
    }
    anyhow::ensure!(file.read(&mut buf[..1])? == 0, "unexpected trailing bytes");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_part(
    part_store: &PartStore,
    parts: &mut Vec<pbv1::PartMeta>,
    version_entries: &mut Vec<ObjectVersionEntry>,
    part_number: u32,
    offset: u64,
    record_start: u64,
    record_end: u64,
    logical_bytes: &[u8],
    opts: &FastqIngestOptions,
) -> anyhow::Result<()> {
    anyhow::ensure!(record_end > record_start, "empty part");

    let logical_len = logical_bytes.len() as u64;

    let (stored_bytes, stored_len, compression, mut extensions) = match opts.compression {
        PartCompression::None => (
            logical_bytes.to_vec(),
            logical_len,
            pbv1::CompressionAlgorithm::None as i32,
            BTreeMap::new(),
        ),
        PartCompression::ZstdSeekable { frame_size, level } => {
            let compressed =
                omnisstream_framing::compress_zstd_seekable(logical_bytes, frame_size, level)?;
            let stored_len = compressed.stored_bytes.len() as u64;
            let mut ext = BTreeMap::new();
            ext.insert(
                omnisstream_framing::EXT_SEEK_TABLE_V1.to_string(),
                omnisstream_framing::seek_table_to_bytes(&compressed.seek_table)?,
            );
            (
                compressed.stored_bytes,
                stored_len,
                pbv1::CompressionAlgorithm::ZstdSeekable as i32,
                ext,
            )
        }
    };

    let crc = Crc32c::from_u32(crc32c::crc32c(&stored_bytes));
    let blake = blake3::hash(&stored_bytes);
    let digest = Blake3Digest::from_bytes(*blake.as_bytes());

    part_store
        .put_bytes_with_digest(digest, &stored_bytes)
        .with_context(|| {
            format!(
                "verifying stored part {} before publication",
                digest.to_hex()
            )
        })?;
    verify_stored_part(part_store, digest, &stored_bytes).with_context(|| {
        format!(
            "verifying stored part {} before publication",
            digest.to_hex()
        )
    })?;

    version_entries.push(ObjectVersionEntry {
        part_number,
        length: logical_len,
        blake3_256: digest,
    });

    let mut tags = BTreeMap::new();
    tags.insert("fastq.record_start".to_string(), record_start.to_string());
    tags.insert("fastq.record_end".to_string(), record_end.to_string());
    tags.insert(
        "fastq.record_count".to_string(),
        record_end.saturating_sub(record_start).to_string(),
    );

    let hashes = vec![
        pbv1::HashDigest {
            alg: pbv1::HashAlgorithm::Blake3256 as i32,
            digest: digest.as_bytes().to_vec(),
        },
        pbv1::HashDigest {
            alg: pbv1::HashAlgorithm::Crc32c as i32,
            digest: crc.to_be_bytes().to_vec(),
        },
    ];

    // Keep extension map key order stable.
    extensions
        .entry("omnisstream_adapters.schema".to_string())
        .or_insert_with(|| b"1".to_vec());

    parts.push(pbv1::PartMeta {
        part_number,
        offset,
        length: logical_len,
        stored_length: stored_len,
        compression,
        hashes,
        relative_path: String::new(),
        tags,
        extensions,
    });
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct ObjectVersionEntry {
    part_number: u32,
    length: u64,
    blake3_256: Blake3Digest,
}

fn compute_object_version(entries: &[ObjectVersionEntry]) -> Blake3Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"omnisstream.object_version.v0\n");
    for e in entries {
        hasher.update(&e.part_number.to_be_bytes());
        hasher.update(&e.length.to_be_bytes());
        hasher.update(e.blake3_256.as_bytes());
    }
    Blake3Digest::from_bytes(*hasher.finalize().as_bytes())
}

fn object_id_from_path(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "object".to_string())
}

fn manifest_path(repo_root: &Path, object_id: &str, object_version: &str) -> PathBuf {
    repo_root
        .join("objects")
        .join(object_id)
        .join("versions")
        .join(object_version)
        .join("manifest.pb")
}

// Versions hash the part layout and payload, excluding sample and lane.
fn check_existing_manifest(path: &Path, expected: &[u8]) -> anyhow::Result<()> {
    match std::fs::read(path) {
        Ok(bytes) => anyhow::ensure!(
            bytes == expected,
            "existing FASTQ version has a different manifest at {}",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn write_manifest(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    // A concurrent publisher may have won since the paired preflight.
    match staged_file(path, bytes)?.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::ensure!(
                std::fs::read(path)? == bytes,
                "existing FASTQ version has a different manifest at {}",
                path.display()
            );
            Ok(())
        }
        Err(e) => Err(e.error.into()),
    }
}

fn write_latest(repo_root: &Path, object: &IngestedObject) -> anyhow::Result<()> {
    let path = repo_root
        .join("objects")
        .join(&object.object_id)
        .join("latest");
    staged_file(&path, object.object_version.as_bytes())?
        .persist(path)
        .map_err(|e| e.error)?;
    Ok(())
}

fn staged_file(path: &Path, bytes: &[u8]) -> anyhow::Result<tempfile::NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::Write::write_all(tmp.as_file_mut(), bytes)?;
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

fn read_fastq_record(r: &mut impl BufRead) -> anyhow::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut sequence_len = 0;
    for field in 0..4 {
        let start = out.len();
        if r.read_until(b'\n', &mut out)? == 0 {
            if field == 0 {
                return Ok(None);
            }
            anyhow::bail!("unexpected EOF inside FASTQ record");
        }
        // Validate a borrowed slice so hashing and reconstruction retain the original bytes.
        let raw = &out[start..];
        let line = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        match field {
            0 => anyhow::ensure!(
                line.starts_with(b"@") && line.get(1).is_some_and(u8::is_ascii_graphic),
                "expected an @ header with a read identifier"
            ),
            1 => {
                anyhow::ensure!(
                    !line.is_empty() && line.iter().all(u8::is_ascii_graphic),
                    "expected a nonempty unwrapped sequence without whitespace"
                );
                sequence_len = line.len();
            }
            2 => anyhow::ensure!(line.starts_with(b"+"), "expected a + separator"),
            _ => {
                anyhow::ensure!(
                    line.len() == sequence_len,
                    "quality length {} differs from sequence length {sequence_len}",
                    line.len()
                );
                anyhow::ensure!(
                    line.iter().all(u8::is_ascii_graphic),
                    "expected printable FASTQ quality scores in ASCII range 33 through 126"
                );
            }
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    fn write_fastq(path: &Path, records: &[(&str, &str, &str)]) {
        let mut s = String::new();
        for (h, seq, qual) in records {
            s.push_str(&format!("@{h}\n{seq}\n+\n{qual}\n"));
        }
        std::fs::write(path, s).unwrap();
    }

    fn seed_part(repo: &Path, bytes: &[u8]) -> PathBuf {
        let store = PartStore::new(repo.join("parts")).unwrap();
        let id = store.put_bytes(bytes).unwrap().to_hex();
        store.root().join(&id[..2]).join(&id[2..4]).join(&id)
    }

    #[test]
    fn damaged_duplicate_cannot_replace_a_healthy_latest() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let input = dir.path().join("reads.fastq");
        let opts = FastqIngestOptions::default();
        write_fastq(&input, &[("old", "AC", "!!")]);
        let old = ingest_fastq_single(&repo, &input, &opts).unwrap();
        let old_manifest = std::fs::read(&old.manifest_path).unwrap();
        let object = repo.join("objects").join(&old.object_id);
        let latest = object.join("latest");
        let version = std::fs::read(&latest).unwrap();

        write_fastq(&input, &[("new", "TG", "##")]);
        let good = std::fs::read(&input).unwrap();
        let stored = seed_part(&repo, &good);
        let mut flipped = good.clone();
        flipped[0] ^= 1;
        for bad in [
            flipped,
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), b"x"].concat(),
        ] {
            std::fs::write(&stored, &bad).unwrap();
            let err = ingest_fastq_single(&repo, &input, &opts).unwrap_err();
            assert!(err.to_string().contains("verifying stored part"));
            assert_eq!(std::fs::read(&stored).unwrap(), bad);
            assert_eq!(std::fs::read(&latest).unwrap(), version);
            assert_eq!(std::fs::read(&old.manifest_path).unwrap(), old_manifest);
            assert_eq!(
                std::fs::read_dir(object.join("versions")).unwrap().count(),
                1
            );
        }
        std::fs::write(&stored, &good).unwrap();
        let new = ingest_fastq_single(&repo, &input, &opts).unwrap();
        assert_ne!(old.object_version, new.object_version);
        assert_eq!(
            std::fs::read_to_string(&latest).unwrap(),
            new.object_version
        );
    }

    #[test]
    fn damaged_duplicate_in_second_mate_blocks_both_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let r1 = dir.path().join("r1.fastq");
        let r2 = dir.path().join("r2.fastq");
        write_fastq(&r1, &[("p", "AC", "!!")]);
        write_fastq(&r2, &[("p", "GT", "##")]);
        let good = std::fs::read(&r2).unwrap();
        let stored = seed_part(&repo, &good);
        let mut damaged = good.clone();
        damaged[1] ^= 1;
        std::fs::write(&stored, &damaged).unwrap();

        let opts = FastqIngestOptions::default();
        let err = ingest_fastq_paired(&repo, &r1, &r2, &opts).unwrap_err();
        assert!(err.to_string().contains("verifying stored part"));
        assert_eq!(std::fs::read(&stored).unwrap(), damaged);
        assert!(!repo.join("objects").exists());

        std::fs::write(&stored, good).unwrap();
        let (one, two) = ingest_fastq_paired(&repo, &r1, &r2, &opts).unwrap();
        assert!(one.manifest_path.exists() && two.manifest_path.exists());
    }

    #[test]
    fn sample_change_cannot_replace_a_retained_fastq_version() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let input = dir.path().join("sample.fastq");
        write_fastq(&input, &[("read", "AC", "!!")]);
        let mut opts = FastqIngestOptions {
            sample: Some("first".to_string()),
            ..Default::default()
        };
        let old = ingest_fastq_single(&repo, &input, &opts).unwrap();
        let retained = std::fs::read(&old.manifest_path).unwrap();
        let same = ingest_fastq_single(&repo, &input, &opts).unwrap();
        assert_eq!(same.object_version, old.object_version);
        opts.sample = Some("second".to_string());
        assert!(ingest_fastq_single(&repo, &input, &opts).is_err());
        assert_eq!(std::fs::read(&old.manifest_path).unwrap(), retained);
    }

    #[test]
    fn second_mate_manifest_conflict_stops_both_publications() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let r1 = dir.path().join("r1.fastq");
        let r2 = dir.path().join("r2.fastq");
        write_fastq(&r1, &[("pair", "AC", "!!")]);
        write_fastq(&r2, &[("pair", "GT", "##")]);
        let mut opts = FastqIngestOptions::default();
        let (one, two) = ingest_fastq_paired(&repo, &r1, &r2, &opts).unwrap();
        let retained = std::fs::read(&two.manifest_path).unwrap();
        write_fastq(&r1, &[("pair", "AT", "!!")]);
        opts.lane = Some("different".to_string());
        assert!(ingest_fastq_paired(&repo, &r1, &r2, &opts).is_err());
        let first = repo.join("objects").join(one.object_id);
        assert_eq!(
            std::fs::read_to_string(first.join("latest")).unwrap(),
            one.object_version
        );
        assert_eq!(
            std::fs::read_dir(first.join("versions")).unwrap().count(),
            1
        );
        assert_eq!(std::fs::read(&two.manifest_path).unwrap(), retained);
    }

    #[test]
    fn rejects_ambiguous_pair_before_creating_store() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let r1 = dir.path().join("one/reads.fastq");
        let r2 = dir.path().join("two/reads.fastq");
        for input in [&r1, &r2] {
            std::fs::create_dir(input.parent().unwrap()).unwrap();
            write_fastq(input, &[("pair", "AC", "!!")]);
        }
        let err = ingest_fastq_paired(&repo, r1, r2, &FastqIngestOptions::default()).unwrap_err();
        assert!(err.to_string().contains("distinct file names"));
        assert!(!repo.exists());
    }

    #[test]
    fn preserves_line_endings_annotations_and_quality_symbols() {
        let first = b"@id comment\r\nACGT\r\n+id comment\r\n@+!~\r\n";
        let last = b"@other\nN\n+\n#";
        let bytes = [first.as_slice(), last.as_slice()].concat();
        let mut input = bytes.as_slice();
        assert_eq!(read_fastq_record(&mut input).unwrap().unwrap(), first);
        assert_eq!(read_fastq_record(&mut input).unwrap().unwrap(), last);
        assert!(read_fastq_record(&mut input).unwrap().is_none());
    }

    #[test]
    fn rejects_malformed_or_wrapped_fastq() {
        for record in [
            "id\nAC\n+\n!!\n",
            "@\nAC\n+\n!!\n",
            "@ comment\nAC\n+\n!!\n",
            "@id\n\n+\n\n",
            "@id\nA C\n+\n!!!\n",
            "@id\nAC\nGT\n+\n!!!!\n",
            "@id\nAC\n-\n!!\n",
            "@id\nAC\n+\n!\n",
            "@id\nAC\n+\n!!!\n",
            "@id\nAC\n+\n! \n",
            "@id\nAC\n+\n",
        ] {
            assert!(
                read_fastq_record(&mut record.as_bytes()).is_err(),
                "{record:?}"
            );
        }
    }

    #[test]
    fn malformed_mate_reports_record_number_without_publishing_either_object() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let r1 = dir.path().join("one.fastq");
        let r2 = dir.path().join("two.fastq");
        write_fastq(&r1, &[("a", "AC", "!!"), ("b", "GT", "!!")]);
        write_fastq(&r2, &[("a", "TG", "!!"), ("b", "CA", "!")]);
        let err = ingest_fastq_paired(&repo, r1, r2, &FastqIngestOptions::default()).unwrap_err();
        assert!(format!("{err:#}").contains("R2 FASTQ record 2: quality length"));
        assert!(!repo.join("objects").exists());
    }

    #[test]
    fn single_end_ingest_roundtrips_bytes_and_records() {
        let dir = tempfile::tempdir().unwrap();
        let repo_root = dir.path().join("repo");

        let input = dir.path().join("reads.fastq");
        write_fastq(
            &input,
            &[
                ("r1", "ACGT", "!!!!"),
                ("r2", "GGGG", "####"),
                ("r3", "TTTT", "$$$$"),
            ],
        );

        let opts = FastqIngestOptions {
            part_size_bytes: 20, // force multiple parts
            sample: Some("S1".to_string()),
            lane: Some("L001".to_string()),
            read_group: Some("RG1".to_string()),
            ..FastqIngestOptions::default()
        };

        let r = ingest_fastq_single(&repo_root, &input, &opts).unwrap();

        let original = std::fs::read(&input).unwrap();
        let manifest_bytes = std::fs::read(&r.manifest_path).unwrap();

        // Core validates and can reconstruct (compression=none).
        let manifest = omnisstream::Manifest::from_pb_bytes(&manifest_bytes).unwrap();
        manifest.validate_basic().unwrap();

        let store = PartStore::new(repo_root.join("parts")).unwrap();
        let reader = omnisstream::Reader::new(manifest, &repo_root).with_part_store(store);
        let mut out = Vec::new();
        reader.cat(&mut out).unwrap();
        assert_eq!(out, original);

        // Adapter tags are present and record ranges make sense.
        let pb = pbv1::ObjectManifest::decode(&manifest_bytes[..]).unwrap();
        assert_eq!(pb.tags.get("sample").unwrap(), "S1");
        assert_eq!(pb.tags.get("lane").unwrap(), "L001");
        assert_eq!(pb.tags.get("read_group").unwrap(), "RG1");
        assert_eq!(pb.tags.get("fastq.record_count").unwrap(), "3");

        let mut total_records = 0_u64;
        for part in &pb.parts {
            let start: u64 = part
                .tags
                .get("fastq.record_start")
                .unwrap()
                .parse()
                .unwrap();
            let end: u64 = part.tags.get("fastq.record_end").unwrap().parse().unwrap();
            let count: u64 = part
                .tags
                .get("fastq.record_count")
                .unwrap()
                .parse()
                .unwrap();
            assert!(end > start);
            assert_eq!(count, end - start);
            total_records += count;
        }
        assert_eq!(total_records, 3);
    }

    #[test]
    fn paired_end_ingest_roundtrips_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let repo_root = dir.path().join("repo");

        let r1 = dir.path().join("reads_R1.fastq");
        let r2 = dir.path().join("reads_R2.fastq");

        write_fastq(&r1, &[("p1", "AAAA", "!!!!"), ("p2", "CCCC", "####")]);
        write_fastq(&r2, &[("p1", "TTTT", "!!!!"), ("p2", "GGGG", "####")]);

        let opts = FastqIngestOptions {
            part_size_bytes: 18,
            ..FastqIngestOptions::default()
        };

        let (o1, o2) = ingest_fastq_paired(&repo_root, &r1, &r2, &opts).unwrap();

        for (input, out) in [(&r1, &o1), (&r2, &o2)] {
            let original = std::fs::read(input).unwrap();
            let manifest_bytes = std::fs::read(&out.manifest_path).unwrap();
            let manifest = omnisstream::Manifest::from_pb_bytes(&manifest_bytes).unwrap();
            manifest.validate_basic().unwrap();

            let store = PartStore::new(repo_root.join("parts")).unwrap();
            let reader = omnisstream::Reader::new(manifest, &repo_root).with_part_store(store);
            let mut got = Vec::new();
            reader.cat(&mut got).unwrap();
            assert_eq!(got, original);
        }
    }

    #[test]
    fn zstd_seekable_parts_are_independently_decompressible() {
        let dir = tempfile::tempdir().unwrap();
        let repo_root = dir.path().join("repo");

        let input = dir.path().join("reads.fastq");
        write_fastq(
            &input,
            &[
                ("r1", "ACGT", "!!!!"),
                ("r2", "GGGG", "####"),
                ("r3", "TTTT", "$$$$"),
                ("r4", "NNNN", "%%%%"),
            ],
        );
        let original = std::fs::read(&input).unwrap();

        let opts = FastqIngestOptions {
            part_size_bytes: 40,
            compression: PartCompression::ZstdSeekable {
                frame_size: 16,
                level: 3,
            },
            ..FastqIngestOptions::default()
        };

        let r = ingest_fastq_single(&repo_root, &input, &opts).unwrap();
        let manifest_bytes = std::fs::read(&r.manifest_path).unwrap();
        let pb = pbv1::ObjectManifest::decode(&manifest_bytes[..]).unwrap();

        let store = PartStore::new(repo_root.join("parts")).unwrap();

        let mut reconstructed = Vec::new();
        for part in &pb.parts {
            let hash = part
                .hashes
                .iter()
                .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
                .unwrap();
            let mut d = [0_u8; 32];
            d.copy_from_slice(&hash.digest);
            let digest = Blake3Digest::from_bytes(d);

            let mut f = store.open(digest).unwrap();
            let mut stored = Vec::new();
            f.read_to_end(&mut stored).unwrap();

            let ext = part
                .extensions
                .get(omnisstream_framing::EXT_SEEK_TABLE_V1)
                .unwrap();
            let table = omnisstream_framing::seek_table_from_bytes(ext).unwrap();

            let logical = omnisstream_framing::decompress_zstd_seekable(&stored, &table).unwrap();
            reconstructed.extend_from_slice(&logical);
        }
        assert_eq!(reconstructed, original);
    }
}
