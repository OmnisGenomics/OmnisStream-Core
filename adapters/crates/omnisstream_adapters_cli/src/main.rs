#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use omnisstream_fastq::{FastqIngestOptions, PartCompression};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Compression {
    /// Compatible with Core v0.1.0 and Service.
    None,
    /// Experimental adapter framing. Core v0.1.0 and Service cannot reconstruct these objects.
    ZstdSeekable,
}

#[derive(Debug, Parser)]
#[command(name = "omnisstream-adapters")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Ingest unwrapped, four-line FASTQ with record-aligned parts.
    FastqIngest {
        /// Repository root (writes to `repo/parts/` + `repo/objects/`).
        #[arg(long)]
        repo: PathBuf,

        /// Single-end FASTQ input (mutually exclusive with --r1/--r2).
        #[arg(long)]
        input: Option<PathBuf>,

        /// Paired-end R1 FASTQ input.
        #[arg(long)]
        r1: Option<PathBuf>,

        /// Paired-end R2 FASTQ input. Its file name must differ from R1.
        #[arg(long)]
        r2: Option<PathBuf>,

        /// Target max part size (MiB).
        #[arg(long, default_value_t = 4)]
        part_size_mib: u64,

        /// Optional tag: sample name.
        #[arg(long)]
        sample: Option<String>,

        /// Optional tag: lane identifier.
        #[arg(long)]
        lane: Option<String>,

        /// Optional tag: read group.
        #[arg(long)]
        read_group: Option<String>,

        /// Use none for Core v0.1.0 and Service. Seekable Zstd is experimental.
        #[arg(long, value_enum, default_value_t = Compression::None)]
        compression: Compression,

        /// Zstd-seekable frame size (KiB).
        #[arg(long, default_value_t = 64)]
        frame_size_kib: u64,

        /// Zstd compression level.
        #[arg(long, default_value_t = 3)]
        zstd_level: i32,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::FastqIngest {
            repo,
            input,
            r1,
            r2,
            part_size_mib,
            sample,
            lane,
            read_group,
            compression,
            frame_size_kib,
            zstd_level,
        } => {
            let opts = FastqIngestOptions {
                part_size_bytes: (part_size_mib.saturating_mul(1024 * 1024) as usize).max(1),
                sample,
                lane,
                read_group,
                compression: match compression {
                    Compression::None => PartCompression::None,
                    Compression::ZstdSeekable => {
                        eprintln!(
                            "Warning: experimental zstd-seekable framing. Core v0.1.0 and Service \
                             cannot reconstruct these objects. Use --compression none for compatibility."
                        );
                        PartCompression::ZstdSeekable {
                            frame_size: (frame_size_kib.saturating_mul(1024) as usize).max(1024),
                            level: zstd_level,
                        }
                    }
                },
            };

            match (input, r1, r2) {
                (Some(input), None, None) => {
                    let r = omnisstream_fastq::ingest_fastq_single(repo, input, &opts)?;
                    println!("{}", r.manifest_path.display());
                }
                (None, Some(r1), Some(r2)) => {
                    let (a, b) = omnisstream_fastq::ingest_fastq_paired(repo, r1, r2, &opts)?;
                    println!("{}", a.manifest_path.display());
                    println!("{}", b.manifest_path.display());
                }
                _ => anyhow::bail!("must pass either --input OR both --r1 and --r2"),
            }
        }
    }

    Ok(())
}
