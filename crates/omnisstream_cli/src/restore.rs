//! Linux, trusted local output directories. Never infer ownership from age or a PID.
//! An exclusive directory lock lives through the final rename. Only the exact
//! recorded inode in a private job directory is eligible for reclamation.
use rustix::fs::{fgetxattr, fsetxattr, XattrFlags};
use rustix::io::Errno;
use std::fs::{self, File, Metadata, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const PREFIX: &str = ".omnisstream-restore-v2-";
const ANCHOR: &str = "anchor";
const DATA: &str = "output";
const OWNER: &str = "owner";

// This attribute follows the locked inode through owner unlink and vanishes
// atomically at directory deletion. Never infer ownership from a vacant name.
const MARKER: &str = "user.omnisstream.restore.v2";

fn marker(path: &Path, meta: &Metadata) -> io::Result<String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
    Ok(format!(
        "{} {} {} {name}",
        meta.dev(),
        meta.ino(),
        meta.uid()
    ))
}

fn mark(dir: &File, value: &str) -> io::Result<()> {
    fsetxattr(dir, MARKER, value.as_bytes(), XattrFlags::CREATE).map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("setting Linux restore ownership attribute: {e}"),
        )
    })
}

fn identity(dir: &Metadata, data: &Metadata) -> String {
    format!(
        "omnisstream-restore-v2 {} {} {} {}\n",
        dir.dev(),
        dir.ino(),
        data.dev(),
        data.ino()
    )
}

pub struct Job {
    path: PathBuf,
    _lock: File,
    data: File,
}

impl Job {
    pub fn new(parent: &Path) -> io::Result<Self> {
        recover(parent)?;
        let scratch = tempfile::Builder::new()
            .prefix(PREFIX)
            .rand_bytes(16)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let dir = File::open(scratch.path())?;
        dir.lock()?;
        mark(&dir, &marker(scratch.path(), &dir.metadata()?)?)?;
        let data = File::create_new(scratch.path().join(DATA))?;
        data.set_permissions(fs::Permissions::from_mode(0o600))?;
        // Keep the inode pinned across publication and cleanup. A replacement
        // output cannot reuse its inode while this independent link exists.
        fs::hard_link(scratch.path().join(DATA), scratch.path().join(ANCHOR))?;
        fs::write(
            scratch.path().join(OWNER),
            identity(&dir.metadata()?, &data.metadata()?),
        )?;
        // No payload can be written until the ownership record is durable.
        File::open(scratch.path().join(OWNER))?.sync_all()?;
        dir.sync_all()?;
        Ok(Self {
            path: scratch.keep(),
            _lock: dir,
            data,
        })
    }
    pub fn as_file(&self) -> &File {
        &self.data
    }
    pub fn persist(self, dest: &Path) -> io::Result<()> {
        fs::rename(self.path.join(DATA), dest)?;
        // A failure here is after publication, so do not report a failed restore.
        // A subsequent sweep also handles a crash immediately after the rename.
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Err(e) = reclaim(&self.path, &self._lock) {
            eprintln!("restore cleanup deferred for {}: {e}", self.path.display());
        }
    }
}

fn recover(parent: &Path) -> io::Result<()> {
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        let path = entry.path();
        let attempt = || -> io::Result<()> {
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_dir() || meta.mode() & 0o077 != 0 {
                return Ok(());
            }
            let dir = File::open(&path)?;
            match dir.try_lock() {
                Err(TryLockError::WouldBlock) => return Ok(()),
                Err(TryLockError::Error(e)) => return Err(e),
                Ok(()) => {}
            }
            reclaim(&path, &dir)
        };
        if let Err(e) = attempt() {
            if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn reclaim(path: &Path, dir: &File) -> io::Result<()> {
    let meta = dir.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !current.is_dir() || (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
        return Ok(());
    }
    let owner = path.join(OWNER);
    let expected = marker(path, &meta)?;
    let mut buf = [0u8; 128];
    let marked = match fgetxattr(dir, MARKER, &mut buf[..]) {
        Ok(n) if buf[..n] == *expected.as_bytes() => true,
        Err(Errno::NODATA) => false,
        Ok(_) | Err(Errno::RANGE | Errno::NOTSUP) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let record = match fs::symlink_metadata(&owner) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // Only rmdir can complete this state. Never touch contents here.
            if marked && fs::read_dir(path)?.next().is_none() {
                fs::remove_dir(path)?;
            }
            return Ok(());
        }
        res => res?,
    };
    if !record.is_file() || record.uid() != meta.uid() || record.nlink() != 1 || record.len() > 128
    {
        return Ok(());
    }
    let bytes = fs::read(&owner)?;
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(());
    };
    let prefix = format!(
        "omnisstream-restore-v2 {} {} {} ",
        meta.dev(),
        meta.ino(),
        meta.dev()
    );
    if text
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix('\n'))
        .and_then(|s| s.parse::<u64>().ok())
        .is_none()
    {
        return Ok(());
    }
    for item in fs::read_dir(path)? {
        let name = item?.file_name();
        if name != OWNER && name != DATA && name != ANCHOR {
            return Ok(());
        }
    }
    let output = path.join(DATA);
    let anchor = path.join(ANCHOR);
    let original = match fs::symlink_metadata(&anchor) {
        Ok(m) if m.is_file() && m.uid() == meta.uid() && text == identity(&meta, &m) => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Ok(_) => return Ok(()),
        Err(e) => return Err(e),
    };
    match fs::symlink_metadata(&output) {
        Ok(m) => {
            if original.is_none() || !m.is_file() || m.nlink() != 2 || text != identity(&meta, &m) {
                return Ok(());
            }
            fs::remove_file(output)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if original.is_some() {
        fs::remove_file(anchor)?;
    }
    // Upgrade a validated pre-marker job. Sync even on retries of an
    // interrupted upgrade before deleting the last in-directory record.
    if !marked {
        mark(dir, &expected)?;
    }
    dir.sync_all()?;
    fs::remove_file(owner)?;
    fs::remove_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn abandon(j: Job) -> PathBuf {
        let path = j.path.clone();
        File::unlock(&j._lock).unwrap();
        recover(path.parent().unwrap()).unwrap();
        path
    }
    #[test]
    fn live_and_unrelated_jobs_survive() {
        let root = tempfile::tempdir().unwrap();
        let p = root.path();
        let active = Job::new(p).unwrap();
        let orphan = Job::new(p).unwrap();
        let unrelated = p.join(format!("{PREFIX}aaaaaaaaaaaaaaaa"));
        std::os::unix::fs::symlink(&active.path, &unrelated).unwrap();
        let legacy = p.join(".omnisstream-restore-legacy");
        fs::write(&legacy, b"unowned").unwrap();
        assert!(!abandon(orphan).exists());
        assert!(active.path.join(DATA).exists());
        assert!(unrelated.is_symlink());
        assert_eq!(fs::read(legacy).unwrap(), b"unowned");
    }
    #[test]
    fn never_unlink_substituted_or_unrecorded_files() {
        let root = tempfile::tempdir().unwrap();
        let j = Job::new(root.path()).unwrap();
        let output = j.path.join(DATA);
        fs::remove_file(&output).unwrap();
        fs::write(&output, b"someone else").unwrap();
        assert!(abandon(j).exists());
        assert_eq!(fs::read(&output).unwrap(), b"someone else");
        let j = Job::new(root.path()).unwrap();
        fs::write(j.path.join(OWNER), b"incomplete").unwrap();
        assert!(abandon(j).join(DATA).exists());
    }

    fn empty_job(j: &Job) {
        for name in [DATA, ANCHOR, OWNER] {
            fs::remove_file(j.path.join(name)).unwrap();
        }
    }

    #[test]
    fn recover_only_the_locked_marked_empty_directory() {
        let root = tempfile::tempdir().unwrap();
        let p = root.path();
        let plain = p.join(format!("{PREFIX}0000000000000000"));
        fs::DirBuilder::new().create(&plain).unwrap();
        fs::set_permissions(&plain, fs::Permissions::from_mode(0o700)).unwrap();
        let j = Job::new(p).unwrap();
        empty_job(&j);
        recover(p).unwrap();
        assert!(j.path.exists()); // still locked
        assert!(!abandon(j).exists());
        assert!(plain.is_dir());
    }

    #[test]
    fn stale_marker_or_extra_contents_cannot_authorize_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let p = root.path();
        let j = Job::new(p).unwrap();
        empty_job(&j);
        let extra = j.path.join("keep");
        fs::write(&extra, b"unrelated").unwrap();
        assert!(abandon(j).exists());
        assert_eq!(fs::read(extra).unwrap(), b"unrelated");

        let j = Job::new(p).unwrap();
        empty_job(&j);
        let old = marker(&j.path, &j._lock.metadata().unwrap()).unwrap();
        fs::remove_dir(&j.path).unwrap();
        fs::create_dir(&j.path).unwrap();
        fs::set_permissions(&j.path, fs::Permissions::from_mode(0o700)).unwrap();
        mark(&File::open(&j.path).unwrap(), &old).unwrap();
        assert!(abandon(j).exists());
    }

    #[test]
    fn intact_legacy_record_allows_upgrade() {
        let root = tempfile::tempdir().unwrap();
        let j = Job::new(root.path()).unwrap();
        rustix::fs::fremovexattr(&j._lock, MARKER).unwrap();
        assert!(!abandon(j).exists());
    }
}
