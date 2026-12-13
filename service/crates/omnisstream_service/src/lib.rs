#![forbid(unsafe_code)]

pub mod pb;

mod auth;
mod catalog;
mod config;
mod disk_io;
mod error;
mod fs_util;
mod lifecycle;
mod metrics;
mod parts_bytes;
mod peer_tls;
mod range;
mod replication_worker;
mod scrub;
mod server;
mod storage;
mod uploads;
mod verify_cache;

pub use config::ServiceConfig;
pub use config::{DiskBackend, ReplicationAllowedPeer, ReplicationPeer, RetentionMode};
pub use server::{router, serve_with_shutdown, serve_with_shutdown_tls, TlsConfig};
