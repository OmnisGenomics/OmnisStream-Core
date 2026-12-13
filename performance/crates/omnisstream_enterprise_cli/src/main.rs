#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use omnisstream::{Manifest, PartStore, Reader};
use omnisstream_uring::{UringConfig, UringIngestBackend};

#[derive(Debug, serde::Serialize)]
struct RecommendJson {
    schema_version: u32,
    path: String,
    file_size_bytes: Option<u64>,
    fs_type: String,
    mount_point: String,
    mount_options: String,
    block_device: String,
    block_device_model: String,
    rotational: Option<bool>,
    memlock_limit_bytes: Option<u64>,
    recommendations: RecommendValuesJson,
    notes: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct RecommendValuesJson {
    part_size_bytes: u64,
    uring_queue_depth: u32,
    uring_buffer_count: u32,
    uring_buffer_size: usize,
    uring_max_in_flight_parts: u32,
}

#[derive(Debug, Parser)]
#[command(name = "omnisstream-enterprise")]
struct Cli {
    /// Repository root (used for digest-addressed parts via `repo/parts/`).
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print a stable, human-readable manifest summary.
    Inspect { manifest: PathBuf },

    /// Print recommended defaults based on file size and device type.
    Recommend { path: PathBuf },

    /// Ingest a file using io_uring backend.
    Ingest {
        /// Input file path.
        path: PathBuf,

        /// Part size (bytes).
        #[arg(long, default_value_t = 4 * 1024 * 1024)]
        part_size: u64,

        #[arg(long, default_value_t = 64, env = "OMNISSTREAM_URING_QUEUE_DEPTH")]
        uring_queue_depth: u32,

        #[arg(long, default_value_t = 8, env = "OMNISSTREAM_URING_BUFFER_COUNT")]
        uring_buffer_count: u32,

        #[arg(long, default_value_t = 8 * 1024, env = "OMNISSTREAM_URING_BUFFER_SIZE")]
        uring_buffer_size: usize,

        /// Maximum number of in-flight part reads (caps concurrency).
        #[arg(
            long,
            default_value_t = 4,
            env = "OMNISSTREAM_URING_MAX_IN_FLIGHT_PARTS"
        )]
        uring_max_in_flight_parts: u32,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let repo_root = cli.repo.clone().unwrap_or_else(|| PathBuf::from("."));

    match cli.command {
        Command::Inspect { manifest } => {
            let bytes = std::fs::read(manifest)?;
            let manifest = Manifest::from_pb_bytes(&bytes)?;
            print!("{}", manifest.inspect());
        }
        Command::Recommend { path } => {
            let json = recommend(&path);
            println!("{}", serde_json::to_string_pretty(&json)?);
        }
        Command::Ingest {
            path,
            part_size,
            uring_queue_depth,
            uring_buffer_count,
            uring_buffer_size,
            uring_max_in_flight_parts,
        } => {
            let cfg = UringConfig {
                queue_depth: uring_queue_depth,
                buffer_count: uring_buffer_count,
                buffer_size: uring_buffer_size,
                max_in_flight_parts: uring_max_in_flight_parts,
            };
            let backend = UringIngestBackend::open(&path, cfg)?;
            let result =
                omnisstream::api::ingest_file_with_backend(&repo_root, &path, part_size, backend)?;

            // Quick verify with core reader.
            let mut reader = Reader::new(result.manifest.clone(), &repo_root);
            if reader.manifest().needs_part_store() {
                let store = PartStore::new(repo_root.join("parts"))?;
                reader = reader.with_part_store(store);
            }
            reader.verify()?;

            println!("{}", result.manifest_path.display());
        }
    }

    Ok(())
}

fn recommend(path: &std::path::Path) -> RecommendJson {
    #[cfg(target_os = "linux")]
    {
        recommend_linux(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        RecommendJson {
            schema_version: 1,
            path: path.display().to_string(),
            file_size_bytes: None,
            fs_type: "unknown".to_string(),
            mount_point: "unknown".to_string(),
            mount_options: "unknown".to_string(),
            block_device: "unknown".to_string(),
            block_device_model: "unknown".to_string(),
            rotational: None,
            memlock_limit_bytes: None,
            recommendations: RecommendValuesJson {
                part_size_bytes: 4 * 1024 * 1024,
                uring_queue_depth: 64,
                uring_buffer_count: 8,
                uring_buffer_size: 8 * 1024,
                uring_max_in_flight_parts: 4,
            },
            notes: vec!["unsupported platform; using conservative defaults".to_string()],
        }
    }
}

#[cfg(target_os = "linux")]
fn recommend_linux(path: &std::path::Path) -> RecommendJson {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let file_size_bytes = std::fs::metadata(&abs)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());

    let mount = mount_info_for_path(&abs);
    let (block_device, block_device_model, rotational) = mount
        .dev_major_minor
        .as_deref()
        .map(block_device_info_linux)
        .unwrap_or_else(|| ("unknown".to_string(), "unknown".to_string(), None));

    let part_size_bytes = recommend_part_size(file_size_bytes, rotational);
    let uring_queue_depth = match rotational {
        Some(true) => 32,
        Some(false) => 256,
        None => 64,
    };

    let memlock_limit_bytes = memlock_limit_bytes_procfs();
    let (uring_buffer_count, uring_buffer_size, notes) = recommend_registered_buffers(
        part_size_bytes,
        uring_queue_depth,
        memlock_limit_bytes,
        rotational,
    );

    let cpu = std::thread::available_parallelism()
        .ok()
        .map(|n| n.get() as u32);
    let uring_max_in_flight_parts = cpu.unwrap_or(4).min(uring_buffer_count).clamp(1, 32);

    RecommendJson {
        schema_version: 1,
        path: abs.display().to_string(),
        file_size_bytes,
        fs_type: mount.fs_type,
        mount_point: mount.mount_point,
        mount_options: mount.mount_options,
        block_device,
        block_device_model,
        rotational,
        memlock_limit_bytes,
        recommendations: RecommendValuesJson {
            part_size_bytes,
            uring_queue_depth,
            uring_buffer_count,
            uring_buffer_size,
            uring_max_in_flight_parts,
        },
        notes,
    }
}

#[cfg(target_os = "linux")]
fn recommend_part_size(file_size_bytes: Option<u64>, rotational: Option<bool>) -> u64 {
    if rotational == Some(true) {
        return 4 * 1024 * 1024;
    }
    let n = file_size_bytes.unwrap_or(0);
    if n >= 64_u64 * 1024 * 1024 * 1024 {
        32 * 1024 * 1024
    } else if n >= 8_u64 * 1024 * 1024 * 1024 {
        16 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    }
}

#[cfg(target_os = "linux")]
fn recommend_registered_buffers(
    part_size_bytes: u64,
    queue_depth: u32,
    memlock_limit_bytes: Option<u64>,
    rotational: Option<bool>,
) -> (u32, usize, Vec<String>) {
    let mut notes = Vec::new();
    let mut budget = 256_u64 * 1024 * 1024; // 256 MiB default budget.

    match memlock_limit_bytes {
        Some(v) if v == u64::MAX => {
            notes.push("RLIMIT_MEMLOCK=unlimited".to_string());
        }
        Some(v) => {
            budget = ((v as f64) * 0.8) as u64;
            notes.push(format!(
                "memlock_budget_bytes={budget} (80% of RLIMIT_MEMLOCK={v})"
            ));
        }
        None => {
            notes.push("RLIMIT_MEMLOCK=unknown (failed to parse /proc/self/limits)".to_string());
        }
    }

    // Target bigger buffers for fewer syscalls, but keep below part_size.
    let mut buffer_size = match rotational {
        Some(true) => 1024 * 1024usize,
        _ => 4 * 1024 * 1024usize,
    };
    buffer_size = buffer_size.min(part_size_bytes.min(u64::from(usize::MAX as u32)) as usize);
    buffer_size = buffer_size.max(4 * 1024);

    // Fit within memlock budget.
    let mut buffer_count = (budget / buffer_size as u64) as u32;
    if buffer_count == 0 {
        buffer_size = 4 * 1024;
        buffer_count = (budget / buffer_size as u64) as u32;
    }

    buffer_count = buffer_count.clamp(1, 4096).min(queue_depth.max(1));
    if buffer_count < 4 {
        notes.push(
            "buffer pool is very small; consider increasing RLIMIT_MEMLOCK (ulimit -l)".to_string(),
        );
    }

    (buffer_count, buffer_size, notes)
}

#[cfg(target_os = "linux")]
fn memlock_limit_bytes_procfs() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/limits").ok()?;
    for line in s.lines() {
        if !line.starts_with("Max locked memory") {
            continue;
        }
        // Columns are: Limit, Soft, Hard, Units. Soft may be "unlimited".
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            return None;
        }
        let soft = cols.get(3)?;
        if *soft == "unlimited" {
            return Some(u64::MAX);
        }
        let v = soft.parse::<u64>().ok()?;
        return Some(v);
    }
    None
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct MountInfo {
    dev_major_minor: Option<String>,
    mount_point: String,
    mount_options: String,
    fs_type: String,
    _mount_source: String,
}

#[cfg(target_os = "linux")]
fn mount_info_for_path(path: &std::path::Path) -> MountInfo {
    let path_str = path.to_string_lossy();
    let raw = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();

    let mut best: Option<(usize, MountInfo)> = None;
    for line in raw.lines() {
        let Some(mi) = parse_mountinfo_line(line) else {
            continue;
        };

        let mp = &mi.mount_point;
        let matches = mp == "/"
            || path_str.as_ref() == mp.as_str()
            || (path_str.starts_with(mp) && path_str.as_bytes().get(mp.len()) == Some(&b'/'));

        if matches {
            let score = mp.len();
            if best.as_ref().map(|(s, _)| *s).unwrap_or(0) <= score {
                best = Some((score, mi));
            }
        }
    }

    best.map(|(_, mi)| mi).unwrap_or(MountInfo {
        dev_major_minor: None,
        mount_point: "unknown".to_string(),
        mount_options: "unknown".to_string(),
        fs_type: "unknown".to_string(),
        _mount_source: "unknown".to_string(),
    })
}

#[cfg(target_os = "linux")]
fn parse_mountinfo_line(line: &str) -> Option<MountInfo> {
    let mut parts = line.split_whitespace();
    let _id = parts.next()?;
    let _parent = parts.next()?;
    let dev = parts.next()?.to_string(); // major:minor
    let _root = decode_mountinfo_field(parts.next()?);
    let mount_point = decode_mountinfo_field(parts.next()?);
    let mount_options = parts.next()?.to_string();

    loop {
        let p = parts.next()?;
        if p == "-" {
            break;
        }
    }

    let fs_type = parts.next()?.to_string();
    let mount_source = parts
        .next()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let super_options = parts.next().map(|s| s.to_string()).unwrap_or_default();

    let mut opts = mount_options;
    if !super_options.is_empty() {
        opts.push(',');
        opts.push_str(&super_options);
    }

    Some(MountInfo {
        dev_major_minor: Some(dev),
        mount_point,
        mount_options: opts,
        fs_type,
        _mount_source: mount_source,
    })
}

#[cfg(target_os = "linux")]
fn decode_mountinfo_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut bytes = s.as_bytes().iter().copied();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b as char);
            continue;
        }
        let Some(b1) = bytes.next() else {
            out.push('\\');
            break;
        };
        let Some(b2) = bytes.next() else {
            out.push('\\');
            out.push(b1 as char);
            break;
        };
        let Some(b3) = bytes.next() else {
            out.push('\\');
            out.push(b1 as char);
            out.push(b2 as char);
            break;
        };
        let oct = [b1, b2, b3];
        if oct.iter().all(|c| c.is_ascii_digit()) {
            let v = ((oct[0] - b'0') as u32) * 64
                + ((oct[1] - b'0') as u32) * 8
                + ((oct[2] - b'0') as u32);
            if let Some(ch) = char::from_u32(v) {
                out.push(ch);
            }
        } else {
            out.push('\\');
            out.push(b1 as char);
            out.push(b2 as char);
            out.push(b3 as char);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn block_device_info_linux(major_minor: &str) -> (String, String, Option<bool>) {
    let sys = std::path::Path::new("/sys/dev/block").join(major_minor);
    let link = std::fs::read_link(&sys).ok();
    let Some(link) = link else {
        return ("unknown".to_string(), "unknown".to_string(), None);
    };

    let link_str = link.to_string_lossy();
    let mut parts = link_str.split('/');
    let mut block_dev: Option<String> = None;
    while let Some(p) = parts.next() {
        if p == "block" {
            block_dev = parts.next().map(|s| s.to_string());
            break;
        }
    }
    let block_dev = block_dev.unwrap_or_else(|| "unknown".to_string());

    let model = std::fs::read_to_string(format!("/sys/block/{block_dev}/device/model"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let rotational = std::fs::read_to_string(format!("/sys/block/{block_dev}/queue/rotational"))
        .ok()
        .and_then(|s| match s.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        });

    (block_dev, model, rotational)
}
