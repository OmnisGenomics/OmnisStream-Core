// SPDX-License-Identifier: Apache-2.0
//! Hash several ranges from one trusted local manifest and repository.
//! cargo run -p omnisstream --example verified_ranges -- REPO MANIFEST 0 16 8 32
//!
//! The copy describes one verified version. Subsequent disk changes stay
//! invisible until reload. Use Reader::range for fresh checks on every read.

use std::{env, fs, path::PathBuf};

use anyhow::{ensure, Context, Result};
use omnisstream::{Manifest, PartStore, Reader};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub struct VerifiedSnapshot(Vec<u8>);

impl VerifiedSnapshot {
    /// Limit the retained payload. The reader also uses temporary buffers.
    pub fn load(reader: &Reader) -> Result<Self> {
        let len = Self::checked_size(reader.manifest().object_length())?;
        let mut bytes = vec![0; len];
        // A slice writer cannot grow. Discard even a verified prefix on error.
        let mut remaining = bytes.as_mut_slice();
        reader.cat(&mut remaining)?;
        ensure!(remaining.is_empty(), "short snapshot");
        Ok(Self(bytes))
    }

    fn checked_size(len: u64) -> Result<usize> {
        ensure!(len <= MAX_BYTES, "snapshot exceeds 64 MiB");
        Ok(usize::try_from(len)?)
    }

    pub fn range(&self, offset: usize, len: usize) -> Option<&[u8]> {
        self.0.get(offset..offset.checked_add(len)?)
    }
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let repo = PathBuf::from(args.next().context("missing repository")?);
    let path = args.next().context("missing manifest")?;
    ensure!(
        args.len() >= 2 && args.len().is_multiple_of(2),
        "expected OFFSET LENGTH pairs"
    );
    let manifest = Manifest::from_pb_bytes(&fs::read(path)?)?;
    let reader = Reader::new(manifest, &repo).with_part_store(PartStore::new(repo.join("parts"))?);
    let snapshot = VerifiedSnapshot::load(&reader)?;
    while let Some(offset) = args.next() {
        let offset = offset.to_str().context("invalid offset")?.parse()?;
        let len = args.next().context("missing length")?;
        let len = len.to_str().context("invalid length")?.parse()?;
        let data = snapshot
            .range(offset, len)
            .context("range outside object")?;
        println!("{offset} {len} {}", blake3::hash(data));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_bounds() {
        assert_eq!(
            VerifiedSnapshot::checked_size(MAX_BYTES).unwrap() as u64,
            MAX_BYTES
        );
        assert!(VerifiedSnapshot::checked_size(MAX_BYTES + 1).is_err());
        assert!(VerifiedSnapshot::checked_size(u64::MAX).is_err());
        let copy = VerifiedSnapshot(vec![1, 2]);
        assert_eq!(copy.range(2, 0), Some(&[][..]));
        assert!(copy.range(2, 1).is_none());
        assert!(copy.range(3, 0).is_none());
        assert!(copy.range(usize::MAX, 2).is_none());
    }

    #[test]
    fn owned_copy_survives_damage_but_reload_fails() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let original = b"immutable ranges!";
        fs::write(root.join("input"), original)?;
        let manifest = omnisstream::ingest_file(root, root.join("input"), 8)?.manifest;
        let hashes = manifest.part_store_digests_hex()?;
        let last = hashes.last().unwrap();
        let parts = root.join("parts");
        let reader = Reader::new(manifest, root).with_part_store(PartStore::new(&parts)?);
        let copy = VerifiedSnapshot::load(&reader)?;
        assert_eq!(copy.range(6, 5), Some(&original[6..11]));
        fs::write(parts.join(&last[..2]).join(&last[2..4]).join(last), b"?")?;
        assert_eq!(copy.range(0, original.len()), Some(&original[..]));
        let Err(err) = VerifiedSnapshot::load(&reader) else {
            anyhow::bail!("accepted damaged last part")
        };
        assert!(matches!(
            err.downcast_ref(),
            Some(omnisstream::api::ReaderError::HashMismatch { .. })
        ));
        Ok(())
    }
}
