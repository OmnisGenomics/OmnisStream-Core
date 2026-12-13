use std::path::{Path, PathBuf};
use std::{collections::HashSet, ffi::OsStr};

use serde::Serialize;

use crate::error::ApiError;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct StorageGeometryResponse {
    pub parts_root: MountGeometry,
    pub manifests_root: MountGeometry,
    pub recommendations: StorageRecommendations,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct MountGeometry {
    pub path: String,
    pub filesystem_block_bytes: Option<u64>,
    pub alignment_bytes: u64,
    pub mount: Option<MountInfo>,
    pub device: Option<DeviceGeometry>,
    pub base_devices: Vec<DeviceGeometry>,
    pub mdraid: Option<MdRaidGeometry>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct MountInfo {
    pub mount_point: String,
    pub fs_type: String,
    pub mount_source: String,
    pub major: u32,
    pub minor: u32,
    pub mount_options: String,
    pub super_options: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DeviceGeometry {
    pub device_name: String,
    pub logical_block_size: Option<u64>,
    pub physical_block_size: Option<u64>,
    pub minimum_io_size: Option<u64>,
    pub optimal_io_size: Option<u64>,
    pub rotational: Option<bool>,
    pub scheduler: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct MdRaidGeometry {
    pub device_name: String,
    pub level: Option<String>,
    pub raid_disks: Option<u64>,
    pub chunk_size: Option<u64>,
    pub data_disks: Option<u64>,
    pub stripe_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct StorageRecommendations {
    pub part_alignment_bytes: u64,
    pub io_alignment_bytes: u64,
    pub recommended_part_size_bytes: u64,
    pub recommended_uring_buffer_size: u64,
    pub recommended_uring_queue_depth: u32,
    pub recommended_max_inflight_reads_per_request: usize,
}

pub(crate) fn detect_storage_geometry(
    parts_root: &Path,
    manifests_root: &Path,
    sysfs_root: &Path,
    mountinfo_path: &Path,
) -> Result<StorageGeometryResponse, ApiError> {
    let mountinfo = read_mountinfo(mountinfo_path).unwrap_or_default();
    let parts = detect_mount_geometry(parts_root, sysfs_root, &mountinfo);
    let manifests = detect_mount_geometry(manifests_root, sysfs_root, &mountinfo);
    let rec = recommend_for_parts_root(&parts);
    Ok(StorageGeometryResponse {
        parts_root: parts,
        manifests_root: manifests,
        recommendations: rec,
    })
}

fn detect_mount_geometry(path: &Path, sysfs_root: &Path, mountinfo: &[MountInfo]) -> MountGeometry {
    let filesystem_block_bytes = filesystem_block_bytes(path);
    let mount = find_mount_for_path(mountinfo, path).cloned();

    let (device, base_devices, mdraid) = match &mount {
        Some(m) => match device_geometry(sysfs_root, m.major, m.minor) {
            Ok((dev, base, md)) => (dev, base, md),
            Err(_) => (None, Vec::new(), None),
        },
        None => (None, Vec::new(), None),
    };

    let alignment_bytes =
        mount_alignment_bytes(filesystem_block_bytes, &device, &base_devices, &mdraid);

    MountGeometry {
        path: path.display().to_string(),
        filesystem_block_bytes,
        alignment_bytes,
        mount,
        device,
        base_devices,
        mdraid,
    }
}

fn mount_alignment_bytes(
    filesystem_block_bytes: Option<u64>,
    device: &Option<DeviceGeometry>,
    base_devices: &[DeviceGeometry],
    mdraid: &Option<MdRaidGeometry>,
) -> u64 {
    let fs = filesystem_block_bytes.unwrap_or(0);

    let mut logical = device
        .as_ref()
        .and_then(|d| d.logical_block_size)
        .unwrap_or(0);
    for d in base_devices {
        logical = logical.max(d.logical_block_size.unwrap_or(0));
    }

    let md_chunk = mdraid.as_ref().and_then(|m| m.chunk_size).unwrap_or(0);

    let alignment = fs.max(logical).max(md_chunk);
    if alignment == 0 {
        // Always return a usable alignment when detection fails.
        4096
    } else {
        alignment.max(1)
    }
}

fn filesystem_block_bytes(path: &Path) -> Option<u64> {
    // Prefer statvfs when available (implemented in the uring crate to keep unsafe isolated).
    if let Ok(v) = omnisstream_service_uring::statvfs_block_size(path) {
        if v > 0 {
            return Some(v);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path)
            .ok()
            .map(|m| m.blksize())
            .filter(|v| *v > 0)
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn read_mountinfo(path: &Path) -> Option<Vec<MountInfo>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(e) = parse_mountinfo_line(line) {
            entries.push(e);
        }
    }
    Some(entries)
}

fn parse_mountinfo_line(line: &str) -> Option<MountInfo> {
    let (pre, post) = line.split_once(" - ")?;
    let pre_fields: Vec<&str> = pre.split_whitespace().collect();
    let post_fields: Vec<&str> = post.split_whitespace().collect();

    // https://www.kernel.org/doc/Documentation/filesystems/proc.txt (mountinfo)
    // Fields: id parent major:minor root mount_point options ... - fs_type mount_source super_opts
    if pre_fields.len() < 6 || post_fields.len() < 3 {
        return None;
    }

    let (major, minor) = parse_major_minor(pre_fields[2])?;
    let mount_point = unescape_mount_path(pre_fields[4]);
    let mount_options = pre_fields[5].to_string();
    let fs_type = post_fields[0].to_string();
    let mount_source = post_fields[1].to_string();
    let super_options = post_fields[2..].join(" ");

    Some(MountInfo {
        mount_point,
        fs_type,
        mount_source,
        major,
        minor,
        mount_options,
        super_options,
    })
}

fn parse_major_minor(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn unescape_mount_path(s: &str) -> String {
    // mountinfo uses octal escapes like \040 for space.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d1 = bytes[i + 1];
            let d2 = bytes[i + 2];
            let d3 = bytes[i + 3];
            if (d1 as char).is_ascii_digit()
                && (d2 as char).is_ascii_digit()
                && (d3 as char).is_ascii_digit()
            {
                if let Ok(v) = u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 4]), 8)
                {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn find_mount_for_path<'a>(mounts: &'a [MountInfo], path: &Path) -> Option<&'a MountInfo> {
    let path = canonicalize_best_effort(path);
    let path_str = path.to_string_lossy();

    let mut best: Option<&MountInfo> = None;
    let mut best_len = 0_usize;

    for m in mounts {
        let mp = m.mount_point.as_str();
        if mp.is_empty() {
            continue;
        }

        let matches = if mp == "/" {
            path_str.starts_with('/')
        } else {
            path_str == mp || path_str.starts_with(&format!("{mp}/"))
        };

        if matches && mp.len() > best_len {
            best = Some(m);
            best_len = mp.len();
        }
    }

    best
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(p) = std::fs::canonicalize(path) {
        return p;
    }
    if let Some(parent) = path.parent() {
        if let Ok(p) = std::fs::canonicalize(parent) {
            return p;
        }
    }
    path.to_path_buf()
}

type ResolvedDeviceGeometry = (
    Option<DeviceGeometry>,
    Vec<DeviceGeometry>,
    Option<MdRaidGeometry>,
);

fn device_geometry(
    sysfs_root: &Path,
    major: u32,
    minor: u32,
) -> Result<ResolvedDeviceGeometry, ApiError> {
    let dev_link = sysfs_root
        .join("dev")
        .join("block")
        .join(format!("{major}:{minor}"));
    let target = std::fs::read_link(&dev_link)
        .map_err(|e| ApiError::Io(format!("failed to readlink {}: {e}", dev_link.display())))?;

    let target_abs = if target.is_absolute() {
        target
    } else {
        dev_link
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    let target_abs = std::fs::canonicalize(&target_abs)
        .map_err(|e| ApiError::Io(format!("failed to resolve {}: {e}", dev_link.display())))?;

    let disk_name = sysfs_disk_name_from_dev_path(&target_abs).ok_or_else(|| {
        ApiError::Io(format!(
            "failed to resolve disk name from sysfs path {}",
            target_abs.display()
        ))
    })?;

    let device = device_geometry_for_name(sysfs_root, &disk_name);

    let (all_devices, base_device_names) = walk_sysfs_device_tree(sysfs_root, &disk_name);
    let base_devices = base_device_names
        .iter()
        .map(|n| device_geometry_for_name(sysfs_root, n))
        .collect::<Vec<_>>();

    let mut mdraid = mdraid_geometry(sysfs_root, &disk_name);
    if mdraid.is_none() {
        for dev in &all_devices {
            mdraid = mdraid.or_else(|| mdraid_geometry(sysfs_root, dev));
            if mdraid.is_some() {
                break;
            }
        }
    }

    Ok((Some(device), base_devices, mdraid))
}

fn sysfs_disk_name_from_dev_path(path: &Path) -> Option<String> {
    // Typical: /sys/devices/.../block/sda/sda1
    // Typical: /sys/devices/.../block/nvme0n1/nvme0n1p1
    let mut comps = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string());
    while let Some(c) = comps.next() {
        if c == "block" {
            return comps.next();
        }
    }
    None
}

fn read_sysfs_u64(sysfs_root: &Path, device_name: &str, rel: &str) -> Option<u64> {
    let p = sysfs_root.join("block").join(device_name).join(rel);
    let s = std::fs::read_to_string(p).ok()?;
    s.trim().parse::<u64>().ok()
}

fn read_sysfs_string(sysfs_root: &Path, device_name: &str, rel: &str) -> Option<String> {
    let p = sysfs_root.join("block").join(device_name).join(rel);
    let s = std::fs::read_to_string(p).ok()?;
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.to_string())
}

fn parse_scheduler(value: &str) -> Option<String> {
    // Example: "mq-deadline [none] kyber"
    // Pick the token in [] when present, otherwise fall back to the first token.
    let tokens: Vec<&str> = value.split_whitespace().collect();
    for t in &tokens {
        if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    tokens
        .first()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn device_geometry_for_name(sysfs_root: &Path, device_name: &str) -> DeviceGeometry {
    DeviceGeometry {
        device_name: device_name.to_string(),
        logical_block_size: read_sysfs_u64(sysfs_root, device_name, "queue/logical_block_size"),
        physical_block_size: read_sysfs_u64(sysfs_root, device_name, "queue/physical_block_size"),
        minimum_io_size: read_sysfs_u64(sysfs_root, device_name, "queue/minimum_io_size"),
        optimal_io_size: read_sysfs_u64(sysfs_root, device_name, "queue/optimal_io_size"),
        rotational: read_sysfs_u64(sysfs_root, device_name, "queue/rotational").map(|v| v != 0),
        scheduler: read_sysfs_string(sysfs_root, device_name, "queue/scheduler")
            .and_then(|s| parse_scheduler(&s)),
    }
}

fn walk_sysfs_device_tree(sysfs_root: &Path, root_device: &str) -> (Vec<String>, Vec<String>) {
    let mut visited = HashSet::<String>::new();
    let mut all = Vec::<String>::new();
    let mut leaves = Vec::<String>::new();

    fn visit(
        sysfs_root: &Path,
        device: &str,
        depth: usize,
        visited: &mut HashSet<String>,
        all: &mut Vec<String>,
        leaves: &mut Vec<String>,
    ) {
        const MAX_DEPTH: usize = 32;
        if depth > MAX_DEPTH {
            leaves.push(device.to_string());
            return;
        }
        if !visited.insert(device.to_string()) {
            return;
        }
        all.push(device.to_string());

        let slaves = sysfs_slaves_disk_names(sysfs_root, device);
        if slaves.is_empty() {
            leaves.push(device.to_string());
            return;
        }
        for s in slaves {
            visit(
                sysfs_root,
                &s,
                depth.saturating_add(1),
                visited,
                all,
                leaves,
            );
        }
    }

    visit(
        sysfs_root,
        root_device,
        0,
        &mut visited,
        &mut all,
        &mut leaves,
    );

    let mut all_dedup = Vec::<String>::new();
    let mut seen = HashSet::<String>::new();
    for d in all {
        if seen.insert(d.clone()) {
            all_dedup.push(d);
        }
    }

    let mut leaves_dedup = Vec::<String>::new();
    let mut seen_leaves = HashSet::<String>::new();
    for d in leaves {
        if seen_leaves.insert(d.clone()) {
            leaves_dedup.push(d);
        }
    }

    (all_dedup, leaves_dedup)
}

fn sysfs_slaves_disk_names(sysfs_root: &Path, device_name: &str) -> Vec<String> {
    let slaves_dir = sysfs_root.join("block").join(device_name).join("slaves");
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&slaves_dir) else {
        return out;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let target = std::fs::canonicalize(&path).unwrap_or(path.clone());
        if let Some(disk) = sysfs_disk_name_from_dev_path(&target) {
            out.push(disk);
            continue;
        }

        if let Some(name) = path.file_name().and_then(OsStr::to_str) {
            out.push(name.to_string());
        }
    }
    out
}

fn mdraid_geometry(sysfs_root: &Path, device_name: &str) -> Option<MdRaidGeometry> {
    let md_dir = sysfs_root.join("block").join(device_name).join("md");
    if !md_dir.is_dir() {
        return None;
    }

    let level = std::fs::read_to_string(md_dir.join("level"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let raid_disks = std::fs::read_to_string(md_dir.join("raid_disks"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let chunk_size = std::fs::read_to_string(md_dir.join("chunk_size"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());

    let data_disks = match (level.as_deref(), raid_disks) {
        (Some("raid0"), Some(n)) => Some(n),
        (Some("raid1"), Some(_)) => Some(1),
        (Some("raid4"), Some(n)) => n.checked_sub(1),
        (Some("raid5"), Some(n)) => n.checked_sub(1),
        (Some("raid6"), Some(n)) => n.checked_sub(2),
        (Some("raid10"), Some(n)) => Some(n / 2).filter(|v| *v > 0),
        _ => None,
    };

    let stripe_bytes = match (chunk_size, data_disks) {
        (Some(chunk), Some(data)) => chunk.checked_mul(data),
        _ => None,
    };

    Some(MdRaidGeometry {
        device_name: device_name.to_string(),
        level,
        raid_disks,
        chunk_size,
        data_disks,
        stripe_bytes,
    })
}

fn recommend_for_parts_root(parts: &MountGeometry) -> StorageRecommendations {
    let fs_block = parts.filesystem_block_bytes.unwrap_or(0);
    let mut logical = parts
        .device
        .as_ref()
        .and_then(|d| d.logical_block_size)
        .unwrap_or(0);
    for d in &parts.base_devices {
        logical = logical.max(d.logical_block_size.unwrap_or(0));
    }
    let optimal = parts
        .device
        .as_ref()
        .and_then(|d| d.optimal_io_size)
        .unwrap_or(0);
    let md_chunk = parts
        .mdraid
        .as_ref()
        .and_then(|m| m.chunk_size)
        .unwrap_or(0);
    let stripe = parts
        .mdraid
        .as_ref()
        .and_then(|m| m.stripe_bytes)
        .unwrap_or(0);
    let rotational = parts.device.as_ref().and_then(|d| d.rotational);

    let io_alignment_bytes = 4096_u64.max(fs_block).max(logical).max(md_chunk).max(1);
    let part_alignment_bytes = if stripe > 0 {
        stripe
    } else if optimal > 0 {
        optimal
    } else if logical > 0 {
        logical
    } else {
        4096
    };

    let floor = 64_u64 * 1024 * 1024;
    let recommended_part_size_bytes =
        round_up(floor.max(part_alignment_bytes), part_alignment_bytes).max(part_alignment_bytes);
    let recommended_uring_buffer_size =
        round_up(256_u64 * 1024, io_alignment_bytes).max(io_alignment_bytes);

    let recommended_uring_queue_depth = match rotational {
        Some(true) => 64,
        Some(false) => 256,
        None => 256,
    };

    let recommended_max_inflight_reads_per_request = match rotational {
        Some(true) => 1,
        Some(false) => 4,
        None => 2,
    };

    StorageRecommendations {
        part_alignment_bytes: part_alignment_bytes.max(1),
        io_alignment_bytes,
        recommended_part_size_bytes,
        recommended_uring_buffer_size,
        recommended_uring_queue_depth,
        recommended_max_inflight_reads_per_request,
    }
}

fn round_up(value: u64, multiple: u64) -> u64 {
    if multiple == 0 {
        return value;
    }
    value.div_ceil(multiple).saturating_mul(multiple)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mountinfo_octals() {
        let got = unescape_mount_path("/path/with\\040space");
        assert_eq!(got, "/path/with space");
    }

    #[test]
    fn parses_mdraid_geometry_from_fake_sysfs() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let sys = tmp.path().join("sys");

        std::fs::create_dir_all(sys.join("block/md0/md"))?;
        std::fs::write(sys.join("block/md0/md/level"), "raid5\n")?;
        std::fs::write(sys.join("block/md0/md/raid_disks"), "6\n")?;
        std::fs::write(sys.join("block/md0/md/chunk_size"), "65536\n")?;

        let md = mdraid_geometry(&sys, "md0").expect("mdraid should be detected");
        assert_eq!(md.device_name.as_str(), "md0");
        assert_eq!(md.level.as_deref(), Some("raid5"));
        assert_eq!(md.raid_disks, Some(6));
        assert_eq!(md.chunk_size, Some(65536));
        assert_eq!(md.data_disks, Some(5));
        assert_eq!(md.stripe_bytes, Some(65536 * 5));
        Ok(())
    }

    #[test]
    fn parses_dm_slaves_and_discovers_mdraid() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let sys = tmp.path().join("sys");

        std::fs::create_dir_all(sys.join("dev/block"))?;
        std::fs::create_dir_all(sys.join("block/dm-0/slaves"))?;
        std::fs::create_dir_all(sys.join("block/dm-0/queue"))?;
        std::fs::create_dir_all(sys.join("block/dm-0/dm-0"))?;

        std::fs::create_dir_all(sys.join("block/md0/queue"))?;
        std::fs::create_dir_all(sys.join("block/md0/md"))?;
        std::fs::create_dir_all(sys.join("block/md0/md0p1"))?;
        std::fs::create_dir_all(sys.join("block/md0/slaves"))?;

        std::fs::create_dir_all(sys.join("block/sda/queue"))?;
        std::fs::create_dir_all(sys.join("block/sda/sda1"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("../../block/dm-0/dm-0", sys.join("dev/block/253:0"))?;
            symlink("../../md0/md0p1", sys.join("block/dm-0/slaves/md0p1"))?;
            symlink("../../sda/sda1", sys.join("block/md0/slaves/sda1"))?;
        }

        std::fs::write(sys.join("block/dm-0/queue/logical_block_size"), "512\n")?;
        std::fs::write(sys.join("block/md0/queue/logical_block_size"), "512\n")?;
        std::fs::write(sys.join("block/sda/queue/logical_block_size"), "4096\n")?;
        std::fs::write(sys.join("block/md0/md/level"), "raid5\n")?;
        std::fs::write(sys.join("block/md0/md/raid_disks"), "6\n")?;
        std::fs::write(sys.join("block/md0/md/chunk_size"), "65536\n")?;

        let (_device, base_devices, mdraid) = device_geometry(&sys, 253, 0)?;
        assert_eq!(base_devices.len(), 1);
        assert_eq!(base_devices[0].device_name.as_str(), "sda");
        assert_eq!(mdraid.and_then(|m| m.chunk_size), Some(65536));
        Ok(())
    }

    #[test]
    fn parses_nvme_geometry_from_fake_sysfs() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let sys = tmp.path().join("sys");

        std::fs::create_dir_all(sys.join("dev/block"))?;
        std::fs::create_dir_all(sys.join("block/nvme0n1/queue"))?;
        std::fs::create_dir_all(sys.join("block/nvme0n1/nvme0n1p1"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("../../block/nvme0n1/nvme0n1p1", sys.join("dev/block/259:1"))?;
        }

        std::fs::write(sys.join("block/nvme0n1/queue/logical_block_size"), "512\n")?;
        std::fs::write(
            sys.join("block/nvme0n1/queue/physical_block_size"),
            "4096\n",
        )?;
        std::fs::write(sys.join("block/nvme0n1/queue/minimum_io_size"), "4096\n")?;
        std::fs::write(sys.join("block/nvme0n1/queue/optimal_io_size"), "1048576\n")?;
        std::fs::write(sys.join("block/nvme0n1/queue/rotational"), "0\n")?;
        std::fs::write(
            sys.join("block/nvme0n1/queue/scheduler"),
            "mq-deadline [none] kyber\n",
        )?;

        let (device, base_devices, mdraid) = device_geometry(&sys, 259, 1)?;
        let device = device.expect("device should be detected");
        assert_eq!(device.device_name, "nvme0n1");
        assert_eq!(device.logical_block_size, Some(512));
        assert_eq!(device.physical_block_size, Some(4096));
        assert_eq!(device.minimum_io_size, Some(4096));
        assert_eq!(device.optimal_io_size, Some(1048576));
        assert_eq!(device.rotational, Some(false));
        assert_eq!(device.scheduler.as_deref(), Some("none"));
        assert_eq!(base_devices.len(), 1);
        assert_eq!(base_devices[0].device_name, "nvme0n1");
        assert!(mdraid.is_none());
        Ok(())
    }
}
