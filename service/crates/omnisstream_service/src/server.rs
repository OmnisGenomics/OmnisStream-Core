use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{collections::HashMap, convert::TryInto as _};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::StreamExt as _;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tower::limit::ConcurrencyLimitLayer;
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;

use crate::auth::AuthManager;
use crate::catalog::{
    get_latest_version_fs, list_objects_fs, list_versions_fs, query_by_tag_fs, Catalog,
    CatalogObjectRow, CatalogStatusResponse, CatalogTagHit, CatalogVersionRow, PartHealthRow,
    ReplicationAckRow, ReplicationJobRow, ReplicationPeerStatusRow,
};
use crate::disk_io::DiskIo;
use crate::error::ApiError;
use crate::lifecycle::{scan_parts_bytes_sync, ExpireUploadsResponse, GcStatusResponse, Lifecycle};
use crate::metrics::{
    AuthRejectReason, CatalogQueryResult, CatalogQueryRoute, HealFailReason, Metrics, Route,
    StorageGeometryGaugeValues, StorageRootLabel,
};
use crate::parts_bytes::PartsBytesReservation;
use crate::pb::omnisstream::v1 as pbv1;
use crate::peer_tls::{build_pinned_reqwest_client, PeerTlsPins, PEER_IDENTITY_MISMATCH_ERROR};
use crate::range::parse_range_header;
use crate::replication_worker::start_replication_worker;
use crate::scrub::Scrubber;
use crate::storage::detect_storage_geometry;
use crate::uploads::{
    abort_upload, complete_upload, create_upload, get_upload, put_upload_part, UploadDeps,
    UploadLimiter, UploadLocks,
};
use crate::verify_cache::{ensure_part_verified, FileFingerprint, VerifiedPartCache};
use crate::ServiceConfig;

#[derive(Clone)]
struct AppState {
    cfg: ServiceConfig,
    disk_io: DiskIo,
    metrics: Arc<Metrics>,
    auth: Arc<AuthManager>,
    verified_cache: Arc<VerifiedPartCache>,
    storage_geometry: Arc<crate::storage::StorageGeometryResponse>,
    heal_clients: Arc<HashMap<String, reqwest::Client>>,
    heal_limiter: Arc<Semaphore>,
    upload_locks: Arc<UploadLocks>,
    upload_limiter: Arc<UploadLimiter>,
    lifecycle: Arc<Lifecycle>,
    catalog: Option<Arc<Catalog>>,
    scrubber: Option<Arc<Scrubber>>,
    replication_allowed_peers: ReplicationAllowedPeers,
    _shutdown_tx: watch::Sender<bool>,
}

#[derive(Clone, Debug)]
struct PeerConnectionInfo {
    remote_addr: SocketAddr,
    tls_peer_cert_sha256: Option<[u8; 32]>,
    tls_peer_spki_sha256: Option<[u8; 32]>,
}

impl PeerConnectionInfo {
    fn without_tls(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            tls_peer_cert_sha256: None,
            tls_peer_spki_sha256: None,
        }
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_>>
    for PeerConnectionInfo
{
    fn connect_info(target: axum::serve::IncomingStream<'_>) -> Self {
        PeerConnectionInfo::without_tls(target.remote_addr())
    }
}

impl axum::extract::connect_info::Connected<PeerConnectionInfo> for PeerConnectionInfo {
    fn connect_info(target: PeerConnectionInfo) -> Self {
        target
    }
}

#[derive(Clone, Debug, Default)]
struct ReplicationAllowedPeers {
    cert_sha256_to_peer_id: HashMap<[u8; 32], String>,
    spki_sha256_to_peer_id: HashMap<[u8; 32], String>,
}

impl ReplicationAllowedPeers {
    fn from_config(cfg: &ServiceConfig) -> Result<Self, ApiError> {
        fn decode_sha256_hex(label: &str, value: &str) -> Result<[u8; 32], ApiError> {
            let bytes = hex::decode(value)
                .map_err(|_| ApiError::InvalidArgument(format!("{label} must be 64 hex chars")))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| ApiError::InvalidArgument(format!("{label} must be 64 hex chars")))?;
            Ok(arr)
        }

        let mut out = Self::default();
        for peer in &cfg.replication_allowed_peers {
            let peer_id = peer.peer_id.trim().to_string();

            if let Some(v) = peer
                .cert_sha256_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let key = decode_sha256_hex("cert_sha256_hex", v)?;
                if let Some(existing) = out.cert_sha256_to_peer_id.insert(key, peer_id.clone()) {
                    if existing != peer_id {
                        return Err(ApiError::InvalidArgument(
                            "duplicate cert_sha256_hex in replication_allowed_peers".to_string(),
                        ));
                    }
                }
            }

            if let Some(v) = peer
                .spki_sha256_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let key = decode_sha256_hex("spki_sha256_hex", v)?;
                if let Some(existing) = out.spki_sha256_to_peer_id.insert(key, peer_id.clone()) {
                    if existing != peer_id {
                        return Err(ApiError::InvalidArgument(
                            "duplicate spki_sha256_hex in replication_allowed_peers".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    fn enabled(&self) -> bool {
        !self.cert_sha256_to_peer_id.is_empty() || !self.spki_sha256_to_peer_id.is_empty()
    }

    fn match_peer(&self, peer: &PeerConnectionInfo) -> Option<&str> {
        if let Some(cert) = peer.tls_peer_cert_sha256 {
            if let Some(id) = self.cert_sha256_to_peer_id.get(&cert) {
                return Some(id.as_str());
            }
        }
        if let Some(spki) = peer.tls_peer_spki_sha256 {
            if let Some(id) = self.spki_sha256_to_peer_id.get(&spki) {
                return Some(id.as_str());
            }
        }
        None
    }
}

fn upload_deps(state: &AppState) -> UploadDeps<'_> {
    UploadDeps {
        cfg: &state.cfg,
        disk_io: &state.disk_io,
        limiter: state.upload_limiter.as_ref(),
        locks: state.upload_locks.as_ref(),
        metrics: state.metrics.as_ref(),
        auth: state.auth.as_ref(),
        lifecycle: state.lifecycle.as_ref(),
        catalog: state.catalog.as_deref(),
        storage_recommendations: &state.storage_geometry.recommendations,
    }
}

pub fn router(cfg: ServiceConfig) -> Result<Router, ApiError> {
    let (app, _shutdown_tx) = router_with_shutdown(cfg)?;
    Ok(app)
}

fn router_with_shutdown(cfg: ServiceConfig) -> Result<(Router, watch::Sender<bool>), ApiError> {
    cfg.validate()?;

    let initial_parts_bytes = scan_parts_bytes_sync(&cfg.parts_root).unwrap_or(0);

    let upload_limiter =
        UploadLimiter::new(cfg.max_concurrent_writes, cfg.max_write_concurrent_per_ip);

    let metrics_store = Arc::new(Metrics::default());
    metrics_store.set_parts_limits(cfg.parts_soft_limit_bytes, cfg.parts_hard_limit_bytes);
    metrics_store.set_parts_bytes_current(initial_parts_bytes);
    metrics_store.set_parts_soft_exceeded(
        cfg.parts_soft_limit_bytes
            .is_some_and(|soft| initial_parts_bytes >= soft),
    );

    let storage_geometry = detect_storage_geometry(
        &cfg.parts_root,
        &cfg.manifests_root,
        &cfg.sysfs_root,
        &cfg.mountinfo_path,
    )?;
    {
        let parts_device = &storage_geometry.parts_root.device;
        let parts_base = &storage_geometry.parts_root.base_devices;
        let parts_logical = parts_device
            .as_ref()
            .and_then(|d| d.logical_block_size)
            .into_iter()
            .chain(parts_base.iter().filter_map(|d| d.logical_block_size))
            .max();
        let parts_physical = parts_device
            .as_ref()
            .and_then(|d| d.physical_block_size)
            .into_iter()
            .chain(parts_base.iter().filter_map(|d| d.physical_block_size))
            .max();
        let parts_optimal = parts_device
            .as_ref()
            .and_then(|d| d.optimal_io_size)
            .into_iter()
            .chain(parts_base.iter().filter_map(|d| d.optimal_io_size))
            .max();
        metrics_store.set_storage_geometry_gauges(
            StorageRootLabel::Parts,
            StorageGeometryGaugeValues {
                filesystem_block_bytes: storage_geometry.parts_root.filesystem_block_bytes,
                device_logical_block_bytes: parts_logical,
                device_physical_block_bytes: parts_physical,
                device_optimal_io_bytes: parts_optimal,
                mdraid_chunk_bytes: storage_geometry
                    .parts_root
                    .mdraid
                    .as_ref()
                    .and_then(|m| m.chunk_size),
                mdraid_stripe_bytes: storage_geometry
                    .parts_root
                    .mdraid
                    .as_ref()
                    .and_then(|m| m.stripe_bytes),
                alignment_bytes: storage_geometry.parts_root.alignment_bytes,
            },
        );
    }
    {
        let manifests_device = &storage_geometry.manifests_root.device;
        let manifests_base = &storage_geometry.manifests_root.base_devices;
        let manifests_logical = manifests_device
            .as_ref()
            .and_then(|d| d.logical_block_size)
            .into_iter()
            .chain(manifests_base.iter().filter_map(|d| d.logical_block_size))
            .max();
        let manifests_physical = manifests_device
            .as_ref()
            .and_then(|d| d.physical_block_size)
            .into_iter()
            .chain(manifests_base.iter().filter_map(|d| d.physical_block_size))
            .max();
        let manifests_optimal = manifests_device
            .as_ref()
            .and_then(|d| d.optimal_io_size)
            .into_iter()
            .chain(manifests_base.iter().filter_map(|d| d.optimal_io_size))
            .max();
        metrics_store.set_storage_geometry_gauges(
            StorageRootLabel::Manifests,
            StorageGeometryGaugeValues {
                filesystem_block_bytes: storage_geometry.manifests_root.filesystem_block_bytes,
                device_logical_block_bytes: manifests_logical,
                device_physical_block_bytes: manifests_physical,
                device_optimal_io_bytes: manifests_optimal,
                mdraid_chunk_bytes: storage_geometry
                    .manifests_root
                    .mdraid
                    .as_ref()
                    .and_then(|m| m.chunk_size),
                mdraid_stripe_bytes: storage_geometry
                    .manifests_root
                    .mdraid
                    .as_ref()
                    .and_then(|m| m.stripe_bytes),
                alignment_bytes: storage_geometry.manifests_root.alignment_bytes,
            },
        );
    }

    let disk_io = DiskIo::new(
        &cfg,
        &storage_geometry.recommendations,
        metrics_store.clone(),
    )?;

    let auth = AuthManager::from_config(&cfg);
    let auth_tokens_path = cfg.auth_tokens_path.clone();
    let auth_tokens_reload_interval_ms = cfg.auth_tokens_reload_interval_ms;
    let replication_allowed_peers = ReplicationAllowedPeers::from_config(&cfg)?;

    let open_catalog = cfg.catalog_enabled
        || cfg.scrub_enabled
        || !cfg.replication_peers.is_empty()
        || !matches!(cfg.retention_mode, crate::RetentionMode::Disabled);
    let catalog = if open_catalog {
        match Catalog::open(cfg.catalog_db_path.clone()) {
            Ok(c) => Some(Arc::new(c)),
            Err(e) => {
                tracing::error!("catalog disabled: {e}");
                metrics_store.inc_catalog_db_errors_total();
                None
            }
        }
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if let Some(path) = auth_tokens_path {
        auth.clone().start_reload_task(
            path,
            Duration::from_millis(auth_tokens_reload_interval_ms),
            shutdown_rx.clone(),
        );
    }

    let mut heal_clients: HashMap<String, reqwest::Client> = HashMap::new();
    if cfg.read_through_fetch_enabled || cfg.scrub_enabled {
        for peer in &cfg.replication_peers {
            let pins = PeerTlsPins::from_hex(
                &peer.server_cert_sha256_hex,
                &peer.server_spki_sha256_hex,
            )?
            .ok_or_else(|| {
                ApiError::InvalidArgument(format!(
                    "trusted peer {} requires server_cert_sha256_hex or server_spki_sha256_hex pins",
                    peer.peer_id
                ))
            })?;
            let client = build_pinned_reqwest_client(
                pins,
                format!("omnisstreamd/{}", env!("CARGO_PKG_VERSION")),
                Duration::from_secs(10),
            )?;
            heal_clients.insert(peer.peer_id.clone(), client);
        }
    }
    let heal_limiter = Arc::new(Semaphore::new(cfg.read_through_fetch_max_concurrent.max(1)));

    let scrubber = if cfg.scrub_enabled && catalog.is_some() {
        Some(Arc::new(Scrubber::new()))
    } else {
        None
    };

    let state = AppState {
        verified_cache: Arc::new(VerifiedPartCache::new(
            cfg.verify_cache_max_entries,
            std::time::Duration::from_secs(cfg.verify_cache_ttl_seconds),
        )),
        storage_geometry: Arc::new(storage_geometry),
        heal_clients: Arc::new(heal_clients),
        heal_limiter,
        cfg,
        disk_io,
        metrics: metrics_store,
        auth,
        upload_locks: Arc::new(UploadLocks::default()),
        upload_limiter: Arc::new(upload_limiter),
        lifecycle: Arc::new(Lifecycle::new(initial_parts_bytes)),
        catalog,
        scrubber,
        replication_allowed_peers,
        _shutdown_tx: shutdown_tx.clone(),
    };

    if !state.cfg.replication_peers.is_empty() {
        if let Some(catalog) = state.catalog.clone() {
            start_replication_worker(
                state.cfg.clone(),
                catalog,
                state.metrics.clone(),
                state.verified_cache.clone(),
                state.lifecycle.clone(),
                state.disk_io.clone(),
                shutdown_rx.clone(),
            );
        } else {
            tracing::warn!("replication disabled: sqlite catalog DB unavailable");
        }
    }

    if state.cfg.scrub_enabled && state.cfg.scrub_interval_seconds > 0 {
        if let (Some(scrubber), Some(catalog)) = (state.scrubber.clone(), state.catalog.clone()) {
            let cfg = state.cfg.clone();
            let metrics = state.metrics.clone();
            let clients = state.heal_clients.clone();
            let verified_cache = state.verified_cache.clone();
            let lifecycle = state.lifecycle.clone();
            let disk_io = state.disk_io.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            let interval = Duration::from_secs(cfg.scrub_interval_seconds);

            tokio::spawn(async move {
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {},
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                    }

                    match scrubber
                        .clone()
                        .start_scrub(
                            cfg.clone(),
                            metrics.clone(),
                            lifecycle.clone(),
                            catalog.clone(),
                            clients.clone(),
                            verified_cache.clone(),
                            disk_io.clone(),
                        )
                        .await
                    {
                        Ok(()) => {}
                        Err(ApiError::Conflict(_)) => {}
                        Err(e) => tracing::warn!("periodic scrub failed to start: {e}"),
                    }
                }
            });
        } else {
            tracing::warn!("scrub disabled: sqlite catalog DB unavailable");
        }
    }
    let state_for_middleware = state.clone();

    let layer = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(ConcurrencyLimitLayer::new(
            state.cfg.max_concurrent_requests,
        ));

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/v1/admin/gc/run", post(admin_gc_run))
        .route("/v1/admin/gc/status", get(admin_gc_status))
        .route("/v1/admin/uploads/expire", post(admin_uploads_expire))
        .route("/v1/admin/catalog/rebuild", post(admin_catalog_rebuild))
        .route("/v1/admin/catalog/status", get(admin_catalog_status))
        .route("/v1/admin/scrub/run", post(admin_scrub_run))
        .route("/v1/admin/scrub/status", get(admin_scrub_status))
        .route("/v1/admin/parts/:digest_hex/health", get(admin_part_health))
        .route(
            "/v1/admin/replication/status",
            get(admin_replication_status),
        )
        .route(
            "/v1/admin/objects/:object_id/versions/:version/replication",
            get(admin_replication_version_status),
        )
        .route("/v1/admin/storage/geometry", get(admin_storage_geometry))
        .route(
            "/v1/replication/parts/:digest_hex",
            axum::routing::put(replication_put_part),
        )
        .route(
            "/v1/replication/objects/:object_id/versions/:version/manifest",
            axum::routing::put(replication_put_manifest),
        )
        .route(
            "/v1/replication/objects/:object_id/latest",
            axum::routing::put(replication_put_latest),
        )
        .route("/v1/objects", get(list_objects))
        .route("/v1/objects/query", get(query_by_tag))
        .route("/v1/objects/:object_id/versions", get(list_versions))
        .route("/v1/objects/:object_id/latest", get(get_latest))
        .route(
            "/v1/objects/:object_id/versions/:version/manifest",
            get(get_manifest).head(head_manifest),
        )
        .route("/v1/parts/:digest_hex", get(get_part).head(head_part))
        .route(
            "/v1/objects/:object_id/versions/:version/cat",
            get(get_cat).head(head_cat),
        )
        .route("/v1/uploads", axum::routing::post(upload_create))
        .route(
            "/v1/uploads/:upload_id",
            get(upload_get).delete(upload_abort),
        )
        .route(
            "/v1/uploads/:upload_id/parts/:part_number",
            axum::routing::put(upload_put_part),
        )
        .route(
            "/v1/uploads/:upload_id/complete",
            axum::routing::post(upload_complete),
        )
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            state_for_middleware,
            metrics_middleware,
        ))
        .layer(layer);

    Ok((router, shutdown_tx))
}

pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    cfg: ServiceConfig,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (app, shutdown_tx) =
        router_with_shutdown(cfg).map_err(|e| io::Error::other(e.to_string()))?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerConnectionInfo>(),
    )
    .with_graceful_shutdown(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    })
    .await
}

#[derive(Clone, Debug)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub request_client_cert: bool,
}

pub async fn serve_with_shutdown_tls<F>(
    listener: TcpListener,
    cfg: ServiceConfig,
    tls: TlsConfig,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    use std::convert::Infallible;
    use std::sync::Arc;

    use futures_util::future::poll_fn;
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    use sha2::Digest as _;
    use tokio::task::JoinSet;
    use tokio_rustls::TlsAcceptor;
    use tower::ServiceExt as _;

    let (app, shutdown_tx) =
        router_with_shutdown(cfg).map_err(|e| io::Error::other(e.to_string()))?;

    let server_config = build_rustls_server_config(&tls)
        .map_err(|e| io::Error::other(format!("failed to build rustls config: {e}")))?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let make_service = app.into_make_service_with_connect_info::<PeerConnectionInfo>();

    let mut join_set = JoinSet::<()>::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = shutdown_tx.send(true);
                break;
            }
            Some(_res) = join_set.join_next() => {}
            accept = listener.accept() => {
                let (tcp_stream, remote_addr) = accept?;
                let acceptor = acceptor.clone();
                let make_service = make_service.clone();

                join_set.spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                        return;
                    };

                    let (peer_cert_sha256, peer_spki_sha256) = {
                        let peer_cert = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first());

                        let cert_sha = peer_cert.map(|cert| {
                            let mut hasher = sha2::Sha256::new();
                            hasher.update(cert.as_ref());
                            hasher.finalize().into()
                        });

                        let spki_sha = peer_cert.and_then(|cert| {
                            let parsed = rustls::server::ParsedCertificate::try_from(cert).ok()?;
                            let spki = parsed.subject_public_key_info();
                            let mut hasher = sha2::Sha256::new();
                            hasher.update(spki.as_ref());
                            Some(hasher.finalize().into())
                        });

                        (cert_sha, spki_sha)
                    };

                    let peer_info = PeerConnectionInfo {
                        remote_addr,
                        tls_peer_cert_sha256: peer_cert_sha256,
                        tls_peer_spki_sha256: peer_spki_sha256,
                    };

                    let mut make_service = make_service;
                    poll_fn(|cx| {
                        <_ as tower::Service<PeerConnectionInfo>>::poll_ready(&mut make_service, cx)
                    })
                    .await
                    .unwrap_or_else(|err: Infallible| match err {});

                    let tower_service =
                        <_ as tower::Service<PeerConnectionInfo>>::call(&mut make_service, peer_info)
                            .await
                            .unwrap_or_else(|err: Infallible| match err {})
                    .map_request(|req: hyper::Request<Incoming>| req.map(Body::new));

                    let hyper_service = TowerToHyperService::new(tower_service);
                    let io = TokioIo::new(tls_stream);
                    let _ = Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, hyper_service)
                        .await;
                });
            }
        }
    }

    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
    Ok(())
}

fn build_rustls_server_config(tls: &TlsConfig) -> Result<rustls::ServerConfig, String> {
    use std::io::BufReader;
    use std::sync::Arc;

    use rustls::pki_types::CertificateDer;
    use rustls::server::ServerConfig;

    let cert_chain = {
        let f = std::fs::File::open(&tls.cert_path)
            .map_err(|e| format!("failed to open tls cert {}: {e}", tls.cert_path.display()))?;
        let mut reader = BufReader::new(f);
        rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|e| format!("failed to read tls cert chain: {e}"))?
    };

    let key = {
        let f = std::fs::File::open(&tls.key_path)
            .map_err(|e| format!("failed to open tls key {}: {e}", tls.key_path.display()))?;
        let mut reader = BufReader::new(f);
        let key = rustls_pemfile::private_key(&mut reader)
            .map_err(|e| format!("failed to read tls key: {e}"))?;
        key.ok_or_else(|| "no private key found in tls key file".to_string())?
    };

    let verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> = if tls.request_client_cert {
        Arc::new(OptionalClientCertVerifier::new())
    } else {
        Arc::new(rustls::server::NoClientAuth)
    };

    let mut cfg: ServerConfig = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("failed to configure tls cert/key: {e}"))?;

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[derive(Debug)]
struct OptionalClientCertVerifier {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl OptionalClientCertVerifier {
    fn new() -> Self {
        let _ = rustls::ServerConfig::builder();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("rustls CryptoProvider unavailable (enable ring or aws-lc-rs)")
            .clone();
        Self {
            supported: rustls::crypto::WebPkiSupportedAlgorithms {
                all: provider.signature_verification_algorithms.all,
                mapping: provider.signature_verification_algorithms.mapping,
            },
        }
    }
}

impl rustls::server::danger::ClientCertVerifier for OptionalClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported.supported_schemes()
    }
}

async fn metrics_middleware(
    State(state): State<AppState>,
    req: axum::http::Request<Body>,
    next: middleware::Next,
) -> Response {
    let method = req.method().clone();
    let route = Route::from_request(&method, req.uri().path());
    let resp = next.run(req).await;

    state.metrics.inc_request(route, resp.status());

    if method == Method::GET && route.is_read() && matches!(resp.status().as_u16(), 200 | 206) {
        if let Some(v) = resp.headers().get(header::CONTENT_LENGTH) {
            if let Ok(s) = v.to_str() {
                if let Ok(n) = s.parse::<u64>() {
                    state.metrics.add_bytes_served(route, n);
                }
            }
        }
    }
    resp
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    let body = state.metrics.render_prometheus();
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body)
}

async fn admin_gc_run(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<GcStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminGcRun, &headers, state.metrics.as_ref())?;
    state
        .lifecycle
        .clone()
        .start_gc(
            state.cfg.clone(),
            state.metrics.clone(),
            state.catalog.clone(),
        )
        .await?;
    Ok(axum::Json(state.lifecycle.status().await))
}

async fn admin_gc_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<GcStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminGcStatus, &headers, state.metrics.as_ref())?;
    Ok(axum::Json(state.lifecycle.status().await))
}

async fn admin_uploads_expire(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<ExpireUploadsResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminUploadsExpire, &headers, state.metrics.as_ref())?;
    let resp = state
        .lifecycle
        .expire_uploads(&state.cfg, state.metrics.as_ref())
        .await?;
    Ok(axum::Json(resp))
}

async fn admin_catalog_rebuild(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<CatalogStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminCatalogRebuild, &headers, state.metrics.as_ref())?;
    if !state.cfg.catalog_enabled {
        return Err(ApiError::InvalidArgument("catalog is disabled".to_string()));
    }
    let Some(catalog) = state.catalog.clone() else {
        return Err(ApiError::InvalidArgument("catalog is disabled".to_string()));
    };
    catalog
        .clone()
        .start_rebuild(state.cfg.clone(), state.metrics.clone())
        .await?;
    Ok(axum::Json(catalog.status(true).await))
}

async fn admin_catalog_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<CatalogStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminCatalogStatus, &headers, state.metrics.as_ref())?;
    if state.cfg.catalog_enabled {
        return match state.catalog.as_ref() {
            Some(catalog) => Ok(axum::Json(catalog.status(true).await)),
            None => Ok(axum::Json(CatalogStatusResponse {
                enabled: false,
                db_path: state.cfg.catalog_db_path.display().to_string(),
                schema_version: crate::catalog::CATALOG_SCHEMA_VERSION,
                running: false,
                last_start_unix_ms: None,
                last_end_unix_ms: None,
                last_error: None,
                last_objects: 0,
                last_versions: 0,
                last_tags: 0,
            })),
        };
    }

    Ok(axum::Json(CatalogStatusResponse {
        enabled: false,
        db_path: state.cfg.catalog_db_path.display().to_string(),
        schema_version: crate::catalog::CATALOG_SCHEMA_VERSION,
        running: false,
        last_start_unix_ms: None,
        last_end_unix_ms: None,
        last_error: None,
        last_objects: 0,
        last_versions: 0,
        last_tags: 0,
    }))
}

async fn admin_scrub_run(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<crate::scrub::ScrubStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminScrubRun, &headers, state.metrics.as_ref())?;

    let Some(scrubber) = state.scrubber.clone() else {
        return Err(ApiError::InvalidArgument(
            "scrubber is disabled".to_string(),
        ));
    };
    let Some(catalog) = state.catalog.clone() else {
        return Err(ApiError::InvalidArgument(
            "scrubber requires sqlite catalog DB".to_string(),
        ));
    };

    scrubber
        .clone()
        .start_scrub(
            state.cfg.clone(),
            state.metrics.clone(),
            state.lifecycle.clone(),
            catalog.clone(),
            state.heal_clients.clone(),
            state.verified_cache.clone(),
            state.disk_io.clone(),
        )
        .await?;

    Ok(axum::Json(scrubber.status(&state.cfg, &catalog).await?))
}

async fn admin_scrub_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<crate::scrub::ScrubStatusResponse>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminScrubStatus, &headers, state.metrics.as_ref())?;

    let Some(scrubber) = state.scrubber.clone() else {
        return Ok(axum::Json(crate::scrub::ScrubStatusResponse {
            enabled: false,
            running: false,
            last_start_unix_ms: None,
            last_end_unix_ms: None,
            last_error: None,
            cursor: String::new(),
            bytes_verified_total: 0,
            last_run_unix_ms: None,
        }));
    };
    let Some(catalog) = state.catalog.as_ref() else {
        return Err(ApiError::InvalidArgument(
            "scrubber requires sqlite catalog DB".to_string(),
        ));
    };

    Ok(axum::Json(scrubber.status(&state.cfg, catalog).await?))
}

async fn admin_part_health(
    AxumPath(digest_hex): AxumPath<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<PartHealthRow>, ApiError> {
    state
        .auth
        .require_admin(Route::AdminPartHealth, &headers, state.metrics.as_ref())?;
    validate_hex_64("digest", &digest_hex)?;

    let Some(catalog) = state.catalog.as_ref() else {
        return Err(ApiError::InvalidArgument(
            "part health requires sqlite catalog DB".to_string(),
        ));
    };

    let Some(row) = catalog.part_health_get(digest_hex).await? else {
        return Err(ApiError::NotFound("part health not found".to_string()));
    };
    Ok(axum::Json(row))
}

#[derive(Debug, Serialize)]
struct AdminReplicationStatusResponse {
    enabled: bool,
    peers: Vec<ReplicationPeerStatusRow>,
}

async fn admin_replication_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<AdminReplicationStatusResponse>, ApiError> {
    state.auth.require_admin(
        Route::AdminReplicationStatus,
        &headers,
        state.metrics.as_ref(),
    )?;

    if state.cfg.replication_peers.is_empty() {
        return Ok(axum::Json(AdminReplicationStatusResponse {
            enabled: false,
            peers: Vec::new(),
        }));
    }

    let Some(catalog) = state.catalog.as_ref() else {
        return Err(ApiError::Internal(
            "replication database unavailable".to_string(),
        ));
    };

    let peers = catalog.replication_peer_status().await?;
    Ok(axum::Json(AdminReplicationStatusResponse {
        enabled: true,
        peers,
    }))
}

#[derive(Debug, Serialize)]
struct AdminReplicationVersionStatusResponse {
    object_id: String,
    version: String,
    required_peers: Vec<String>,
    fully_acked: bool,
    durability_state: Option<String>,
    jobs: Vec<ReplicationJobRow>,
    acks: Vec<ReplicationAckRow>,
}

async fn admin_replication_version_status(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<AdminReplicationVersionStatusResponse>, ApiError> {
    state.auth.require_admin(
        Route::AdminReplicationVersionStatus,
        &headers,
        state.metrics.as_ref(),
    )?;
    validate_path_segment("object_id", &object_id)?;
    validate_hex_64("version", &version)?;

    let Some(catalog) = state.catalog.as_ref() else {
        return Err(ApiError::Internal(
            "replication database unavailable".to_string(),
        ));
    };

    let jobs = catalog
        .replication_get_status_for_version(object_id.clone(), version.clone())
        .await?;
    let acks = catalog
        .replication_get_acks_for_version(object_id.clone(), version.clone())
        .await?;
    let durability_state = catalog
        .get_version_durability_state(object_id.clone(), version.clone())
        .await?;

    let required_peers = state.cfg.retention_required_peers.clone();
    let fully_acked = required_peers.iter().all(|peer_id| {
        acks.iter()
            .any(|ack| ack.peer_id.as_str() == peer_id.as_str())
    });

    Ok(axum::Json(AdminReplicationVersionStatusResponse {
        object_id,
        version,
        required_peers,
        fully_acked,
        durability_state,
        jobs,
        acks,
    }))
}

async fn admin_storage_geometry(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<crate::storage::StorageGeometryResponse>, ApiError> {
    state.auth.require_admin(
        Route::AdminStorageGeometry,
        &headers,
        state.metrics.as_ref(),
    )?;
    Ok(axum::Json(state.storage_geometry.as_ref().clone()))
}

const DEFAULT_LIST_LIMIT: usize = 100;
const MAX_LIST_LIMIT: usize = 1000;

fn parse_list_limit(limit: Option<usize>) -> Result<usize, ApiError> {
    let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(ApiError::InvalidArgument(format!(
            "limit must be between 1 and {MAX_LIST_LIMIT}"
        )));
    }
    Ok(limit)
}

#[derive(Debug, Deserialize)]
struct ListParams {
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListObjectsResponse {
    items: Vec<CatalogObjectRow>,
    next_cursor: Option<String>,
}

async fn list_objects(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Result<axum::Json<ListObjectsResponse>, ApiError> {
    state
        .auth
        .require_read(Route::ObjectsList, &headers, state.metrics.as_ref())?;
    let limit = parse_list_limit(params.limit)?;
    if let Some(cursor) = &params.cursor {
        validate_path_segment("cursor", cursor)?;
    }

    let items = if state.cfg.catalog_enabled {
        let Some(catalog) = state.catalog.as_ref() else {
            state.metrics.inc_catalog_db_errors_total();
            state
                .metrics
                .inc_catalog_query_total(CatalogQueryRoute::Objects, CatalogQueryResult::Error);
            return Err(ApiError::Internal("catalog unavailable".to_string()));
        };

        match catalog.list_objects(limit, params.cursor.clone()).await {
            Ok(items) => {
                state
                    .metrics
                    .inc_catalog_query_total(CatalogQueryRoute::Objects, CatalogQueryResult::Ok);
                items
            }
            Err(e) => {
                state.metrics.inc_catalog_db_errors_total();
                state
                    .metrics
                    .inc_catalog_query_total(CatalogQueryRoute::Objects, CatalogQueryResult::Error);
                return Err(e);
            }
        }
    } else {
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::Objects, CatalogQueryResult::Disabled);
        list_objects_fs(&state.cfg, limit, params.cursor.clone()).await?
    };

    let next_cursor = items.last().map(|o| o.object_id.clone());
    Ok(axum::Json(ListObjectsResponse { items, next_cursor }))
}

#[derive(Debug, Serialize)]
struct ListVersionsResponse {
    object_id: String,
    items: Vec<CatalogVersionRow>,
    next_cursor: Option<String>,
}

async fn list_versions(
    AxumPath(object_id): AxumPath<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Result<axum::Json<ListVersionsResponse>, ApiError> {
    state
        .auth
        .require_read(Route::ObjectsVersions, &headers, state.metrics.as_ref())?;
    validate_path_segment("object_id", &object_id)?;
    let limit = parse_list_limit(params.limit)?;
    if let Some(cursor) = &params.cursor {
        validate_hex_64("cursor", cursor)?;
    }

    let items = if state.cfg.catalog_enabled {
        let Some(catalog) = state.catalog.as_ref() else {
            state.metrics.inc_catalog_db_errors_total();
            state
                .metrics
                .inc_catalog_query_total(CatalogQueryRoute::Versions, CatalogQueryResult::Error);
            return Err(ApiError::Internal("catalog unavailable".to_string()));
        };
        match catalog
            .list_versions(object_id.clone(), limit, params.cursor.clone())
            .await
        {
            Ok(items) => {
                state
                    .metrics
                    .inc_catalog_query_total(CatalogQueryRoute::Versions, CatalogQueryResult::Ok);
                items
            }
            Err(e) => {
                state.metrics.inc_catalog_db_errors_total();
                state.metrics.inc_catalog_query_total(
                    CatalogQueryRoute::Versions,
                    CatalogQueryResult::Error,
                );
                return Err(e);
            }
        }
    } else {
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::Versions, CatalogQueryResult::Disabled);
        list_versions_fs(&state.cfg, &object_id, limit, params.cursor.clone()).await?
    };

    let next_cursor = items.last().map(|v| v.version.clone());
    Ok(axum::Json(ListVersionsResponse {
        object_id,
        items,
        next_cursor,
    }))
}

#[derive(Debug, Serialize)]
struct LatestResponse {
    object_id: String,
    latest_version: String,
}

async fn get_latest(
    AxumPath(object_id): AxumPath<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::Json<LatestResponse>, ApiError> {
    state
        .auth
        .require_read(Route::ObjectsLatest, &headers, state.metrics.as_ref())?;
    validate_path_segment("object_id", &object_id)?;

    if !state.cfg.catalog_enabled {
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::Latest, CatalogQueryResult::Disabled);
        let Some(latest_version) = get_latest_version_fs(&state.cfg, &object_id).await? else {
            return Err(ApiError::NotFound(format!("object not found: {object_id}")));
        };
        validate_hex_64("latest_version", &latest_version)?;
        return Ok(axum::Json(LatestResponse {
            object_id,
            latest_version,
        }));
    }

    let Some(catalog) = state.catalog.as_ref() else {
        state.metrics.inc_catalog_db_errors_total();
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::Latest, CatalogQueryResult::Error);
        return Err(ApiError::Internal("catalog unavailable".to_string()));
    };

    let latest = match catalog.get_latest_version(object_id.clone()).await {
        Ok(v) => v,
        Err(e) => {
            state.metrics.inc_catalog_db_errors_total();
            state
                .metrics
                .inc_catalog_query_total(CatalogQueryRoute::Latest, CatalogQueryResult::Error);
            return Err(e);
        }
    };

    let Some(latest_version) = latest else {
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::Latest, CatalogQueryResult::NotFound);
        return Err(ApiError::NotFound(format!("object not found: {object_id}")));
    };

    validate_hex_64("latest_version", &latest_version)?;
    state
        .metrics
        .inc_catalog_query_total(CatalogQueryRoute::Latest, CatalogQueryResult::Ok);
    Ok(axum::Json(LatestResponse {
        object_id,
        latest_version,
    }))
}

#[derive(Debug, Deserialize)]
struct TagQueryParams {
    tag_k: String,
    tag_v: String,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct TagQueryResponse {
    tag_k: String,
    tag_v: String,
    items: Vec<CatalogTagHit>,
    next_cursor: Option<String>,
}

fn parse_tag_cursor(cursor: &str) -> Result<(String, String), ApiError> {
    let cursor = cursor.trim();
    if cursor.len() < 65 {
        return Err(ApiError::InvalidArgument(
            "cursor must be at least 65 chars (object_id + 64-hex version)".to_string(),
        ));
    }
    let (obj, ver) = cursor.split_at(cursor.len() - 64);
    validate_path_segment("cursor_object_id", obj)?;
    validate_hex_64("cursor_version", ver)?;
    Ok((obj.to_string(), ver.to_string()))
}

async fn query_by_tag(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<TagQueryParams>,
) -> Result<axum::Json<TagQueryResponse>, ApiError> {
    state
        .auth
        .require_read(Route::ObjectsQuery, &headers, state.metrics.as_ref())?;
    let limit = parse_list_limit(params.limit)?;
    if params.tag_k.trim().is_empty() || params.tag_v.trim().is_empty() {
        return Err(ApiError::InvalidArgument(
            "tag_k and tag_v are required".to_string(),
        ));
    }

    let cursor_tuple = match &params.cursor {
        None => None,
        Some(c) => Some(parse_tag_cursor(c)?),
    };

    let items = if state.cfg.catalog_enabled {
        let Some(catalog) = state.catalog.as_ref() else {
            state.metrics.inc_catalog_db_errors_total();
            state
                .metrics
                .inc_catalog_query_total(CatalogQueryRoute::TagQuery, CatalogQueryResult::Error);
            return Err(ApiError::Internal("catalog unavailable".to_string()));
        };
        match catalog
            .query_by_tag(
                params.tag_k.clone(),
                params.tag_v.clone(),
                limit,
                cursor_tuple.clone(),
            )
            .await
        {
            Ok(items) => {
                state
                    .metrics
                    .inc_catalog_query_total(CatalogQueryRoute::TagQuery, CatalogQueryResult::Ok);
                items
            }
            Err(e) => {
                state.metrics.inc_catalog_db_errors_total();
                state.metrics.inc_catalog_query_total(
                    CatalogQueryRoute::TagQuery,
                    CatalogQueryResult::Error,
                );
                return Err(e);
            }
        }
    } else {
        state
            .metrics
            .inc_catalog_query_total(CatalogQueryRoute::TagQuery, CatalogQueryResult::Disabled);
        query_by_tag_fs(
            &state.cfg,
            &params.tag_k,
            &params.tag_v,
            limit,
            cursor_tuple.clone(),
        )
        .await?
    };

    let next_cursor = items
        .last()
        .map(|hit| format!("{}{}", hit.object_id, hit.version));
    Ok(axum::Json(TagQueryResponse {
        tag_k: params.tag_k,
        tag_v: params.tag_v,
        items,
        next_cursor,
    }))
}

async fn get_manifest(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    manifest_response(object_id, version, headers, state, true).await
}

async fn head_manifest(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    manifest_response(object_id, version, headers, state, false).await
}

async fn manifest_response(
    object_id: String,
    version: String,
    headers: HeaderMap,
    state: AppState,
    include_body: bool,
) -> Result<Response, ApiError> {
    state
        .auth
        .require_read(Route::Manifest, &headers, state.metrics.as_ref())?;
    validate_path_segment("object_id", &object_id)?;
    validate_hex_64("version", &version)?;

    let etag = format_etag(&version)?;
    if if_none_match(&headers, &etag)? {
        return Ok(response_not_modified(&etag));
    }

    let path = state
        .cfg
        .manifests_root
        .join("objects")
        .join(&object_id)
        .join("versions")
        .join(&version)
        .join("manifest.pb");

    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                ApiError::NotFound(format!("manifest not found: {}", path.display()))
            }
            _ => ApiError::Io(format!("failed to stat manifest {}: {e}", path.display())),
        })?;
    let len = meta.len();

    let mut resp = if include_body {
        let bytes = tokio::fs::read(&path).await.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                ApiError::NotFound(format!("manifest not found: {}", path.display()))
            }
            _ => ApiError::Io(format!("failed to read manifest {}: {e}", path.display())),
        })?;
        Response::new(Body::from(bytes))
    } else {
        Response::new(Body::empty())
    };

    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, etag);
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&len.to_string())
            .map_err(|_| ApiError::Internal("failed to encode Content-Length".to_string()))?,
    );

    Ok(resp)
}

async fn get_part(
    AxumPath(digest_hex): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    state
        .auth
        .require_read(Route::Part, &headers, state.metrics.as_ref())?;
    let digest = Blake3Digest::parse(&digest_hex)?;
    let path = part_path(&state.cfg.parts_root, &digest.hex);

    let is_internal_heal = headers.contains_key("x-omnisstream-internal-heal");

    let meta = match tokio::fs::metadata(&path).await {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if state.cfg.read_through_fetch_enabled && !is_internal_heal {
                let mut budget = state.cfg.read_through_fetch_max_bytes_per_request;
                heal_part_from_peers(&state, &digest.hex, digest.bytes, None, &mut budget).await?;
            }
            tokio::fs::metadata(&path)
                .await
                .map_err(|e| match e.kind() {
                    io::ErrorKind::NotFound => {
                        ApiError::NotFound(format!("part not found: {}", path.display()))
                    }
                    _ => ApiError::Io(format!("failed to stat part {}: {e}", path.display())),
                })?
        }
        Err(e) => {
            return Err(ApiError::Io(format!(
                "failed to stat part {}: {e}",
                path.display()
            )))
        }
    };
    let fingerprint = FileFingerprint::from_metadata(&meta);
    let total_len = meta.len();

    let range = match headers.get(header::RANGE) {
        None => None,
        Some(v) => {
            let s = v.to_str().map_err(|_| {
                ApiError::InvalidArgument("Range header must be valid ASCII".to_string())
            })?;
            Some(parse_range_header(s, total_len, state.cfg.max_range_bytes)?)
        }
    };

    let align = state
        .storage_geometry
        .recommendations
        .io_alignment_bytes
        .max(1);

    let (status, content_range, content_len, read_offset, read_len, slice) = match range {
        None => (StatusCode::OK, None, total_len, 0_u64, total_len, None),
        Some(r) => {
            if state.cfg.direct_io
                && !state.cfg.direct_io_range_compat
                && (r.start % align != 0 || r.len % align != 0)
            {
                return Err(ApiError::RangeNotSatisfiable(format!(
                    "direct_io requires aligned Range requests (alignment_bytes={align})"
                )));
            }

            let status = StatusCode::PARTIAL_CONTENT;
            let content_range = Some(format!(
                "bytes {}-{}/{}",
                r.start,
                r.end_inclusive(),
                total_len
            ));
            let content_len = r.len;

            if state.cfg.direct_io && state.cfg.direct_io_range_compat && r.start % align != 0 {
                let aligned_start = round_down_u64(r.start, align);
                let skip = r.start.saturating_sub(aligned_start);
                let read_offset = aligned_start;
                let read_len = skip.saturating_add(r.len);
                let take = r.len;
                (
                    status,
                    content_range,
                    content_len,
                    read_offset,
                    read_len,
                    Some((skip, take)),
                )
            } else {
                (status, content_range, content_len, r.start, r.len, None)
            }
        }
    };

    ensure_part_verified(
        &state.verified_cache,
        &state.disk_io,
        &state.metrics,
        digest.bytes,
        &digest.hex,
        &path,
        fingerprint,
        Route::Part,
    )
    .await?;

    let mut stream = state
        .disk_io
        .stream_file_range(path.clone(), read_offset, read_len, Route::Part)
        .await?;
    if let Some((skip, take)) = slice {
        stream = slice_bytes_stream(stream, skip, take);
    }
    let body = Body::from_stream(stream);

    let mut resp = Response::new(body);
    *resp.status_mut() = status;

    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, format_etag(&digest.hex)?);
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&content_len.to_string())
            .map_err(|_| ApiError::Internal("failed to encode Content-Length".to_string()))?,
    );
    if let Some(cr) = content_range {
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&cr)
                .map_err(|_| ApiError::Internal("failed to encode Content-Range".to_string()))?,
        );
    }

    Ok(resp)
}

async fn heal_part_from_peers(
    state: &AppState,
    digest_hex: &str,
    expected_digest: [u8; 32],
    expected_len: Option<u64>,
    remaining_budget: &mut u64,
) -> Result<(), ApiError> {
    let start = std::time::Instant::now();
    let mut last_reason: Option<HealFailReason> = None;

    if !state.cfg.read_through_fetch_enabled {
        let err = ApiError::NotFound(format!(
            "part not found: {}",
            part_path(&state.cfg.parts_root, digest_hex).display()
        ));
        let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.metrics.observe_healed_seconds(elapsed_micros);
        state
            .metrics
            .inc_healed_fail_total(HealFailReason::NotAllowed);
        return Err(err);
    }

    if expected_len.is_some_and(|len| len > *remaining_budget) {
        let err = ApiError::PayloadTooLarge(format!(
            "read-through fetch exceeds per-request budget (need={} remaining={})",
            expected_len.unwrap_or(0),
            *remaining_budget
        ));
        let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.metrics.observe_healed_seconds(elapsed_micros);
        state
            .metrics
            .inc_healed_fail_total(HealFailReason::NotAllowed);
        return Err(err);
    }

    if state.cfg.replication_peers.is_empty() {
        let err = ApiError::NotFound(
            "part not found locally and no peers configured for read-through fetch".to_string(),
        );
        let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.metrics.observe_healed_seconds(elapsed_micros);
        state
            .metrics
            .inc_healed_fail_total(HealFailReason::NotAllowed);
        return Err(err);
    }

    let Ok(_permit) = state.heal_limiter.clone().try_acquire_owned() else {
        let err = ApiError::TooManyRequests("too many concurrent read-through fetches".to_string());
        let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.metrics.observe_healed_seconds(elapsed_micros);
        state
            .metrics
            .inc_healed_fail_total(HealFailReason::NotAllowed);
        return Err(err);
    };

    let final_path = part_path(&state.cfg.parts_root, digest_hex);
    if final_path.is_file() {
        let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        state.metrics.observe_healed_seconds(elapsed_micros);
        return Ok(());
    }

    let _gc_guard = state.lifecycle.read_guard().await;

    let mut last_err: Option<ApiError> = None;

    for peer in &state.cfg.replication_peers {
        let Some(client) = state.heal_clients.get(&peer.peer_id) else {
            last_reason = Some(HealFailReason::NotAllowed);
            last_err = Some(ApiError::Internal(format!(
                "missing pinned heal client for peer {}",
                peer.peer_id
            )));
            continue;
        };

        let base = peer.base_url.trim_end_matches('/');
        let url = format!("{base}/v1/parts/{digest_hex}");

        let mut req = client.get(&url).header("x-omnisstream-internal-heal", "1");
        if let Some(token) = state
            .cfg
            .read_auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_reason = Some(if e.is_timeout() {
                    HealFailReason::Timeout
                } else if e.to_string().contains(PEER_IDENTITY_MISMATCH_ERROR) {
                    HealFailReason::NotAllowed
                } else {
                    HealFailReason::Http
                });
                last_err = Some(ApiError::Io(format!(
                    "read-through fetch failed for peer {}: {e}",
                    peer.peer_id
                )));
                continue;
            }
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            last_reason = Some(HealFailReason::Http);
            continue;
        }
        if resp.status() != reqwest::StatusCode::OK {
            last_reason = Some(HealFailReason::Http);
            last_err = Some(ApiError::Io(format!(
                "read-through fetch failed for peer {}: HTTP {}",
                peer.peer_id,
                resp.status()
            )));
            continue;
        }

        if let (Some(expected), Some(got)) = (expected_len, resp.content_length()) {
            if expected != got {
                last_reason = Some(HealFailReason::DigestMismatch);
                last_err = Some(ApiError::CorruptData(format!(
                    "peer {} returned Content-Length {} for digest {}, expected {}",
                    peer.peer_id, got, digest_hex, expected
                )));
                continue;
            }
        }

        match download_and_store_healed_part(
            state,
            digest_hex,
            expected_digest,
            resp,
            remaining_budget,
        )
        .await
        {
            Ok(len) => {
                state.metrics.inc_healed_parts_total();
                state.metrics.add_healed_bytes_total(len);
                let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                state.metrics.observe_healed_seconds(elapsed_micros);
                return Ok(());
            }
            Err(e) => {
                last_reason = Some(match &e {
                    ApiError::CorruptData(_) => HealFailReason::DigestMismatch,
                    ApiError::PayloadTooLarge(_) | ApiError::TooManyRequests(_) => {
                        HealFailReason::NotAllowed
                    }
                    ApiError::Unauthorized(_)
                    | ApiError::Forbidden(_)
                    | ApiError::InvalidArgument(_)
                    | ApiError::NotFound(_)
                    | ApiError::Conflict(_)
                    | ApiError::RangeNotSatisfiable(_)
                    | ApiError::Io(_)
                    | ApiError::Internal(_) => HealFailReason::Http,
                });
                last_err = Some(e);
                continue;
            }
        }
    }

    let err = last_err
        .unwrap_or_else(|| ApiError::NotFound("part not found on any configured peer".to_string()));
    let elapsed_micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    state.metrics.observe_healed_seconds(elapsed_micros);
    state
        .metrics
        .inc_healed_fail_total(last_reason.unwrap_or(match &err {
            ApiError::CorruptData(_) => HealFailReason::DigestMismatch,
            ApiError::PayloadTooLarge(_) | ApiError::TooManyRequests(_) => {
                HealFailReason::NotAllowed
            }
            _ => HealFailReason::Http,
        }));
    Err(err)
}

async fn download_and_store_healed_part(
    state: &AppState,
    digest_hex: &str,
    expected_digest: [u8; 32],
    resp: reqwest::Response,
    remaining_budget: &mut u64,
) -> Result<u64, ApiError> {
    let tmp_dir = state.cfg.parts_root.join("_tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create part tmp dir: {e}")))?;
    let tmp_path = tmp_dir.join(format!("{}.heal.part", uuid::Uuid::new_v4()));

    let mut tmp = state.disk_io.open_new_write(&tmp_path).await?;

    let mut hasher = blake3::Hasher::new();
    let mut len = 0_u64;
    let mut writer = state.disk_io.writer(&mut tmp, Route::Part);

    let mut reservation = PartsBytesReservation::new(state.lifecycle.as_ref());

    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ApiError::Io(format!("failed to read peer body: {e}")))?;
        if chunk.is_empty() {
            continue;
        }

        let chunk_len = chunk.len() as u64;
        if chunk_len > *remaining_budget {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::PayloadTooLarge(format!(
                "read-through fetch exceeded per-request budget (need={} remaining={})",
                chunk_len, *remaining_budget
            )));
        }
        *remaining_budget = remaining_budget.saturating_sub(chunk_len);

        if !reservation.reserve(chunk_len, state.cfg.parts_hard_limit_bytes) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            state.metrics.inc_quota_reject_total();
            let hard = state.cfg.parts_hard_limit_bytes.unwrap_or(0);
            let need = state
                .lifecycle
                .parts_bytes_current()
                .saturating_add(reservation.reserved())
                .saturating_add(chunk_len);
            return Err(ApiError::PayloadTooLarge(format!(
                "parts hard limit exceeded (need={} hard={})",
                need, hard
            )));
        }

        hasher.update(&chunk);
        writer
            .write_chunk(chunk)
            .await
            .map_err(|e| ApiError::Io(format!("failed to write temp part file: {e}")))?;
        len = len.saturating_add(chunk_len);
    }

    writer
        .finish()
        .await
        .map_err(|e| ApiError::Io(format!("failed to finalize temp part file: {e}")))?;
    tmp.flush()
        .await
        .map_err(|e| ApiError::Io(format!("failed to flush part file: {e}")))?;
    tmp.sync_all()
        .await
        .map_err(|e| ApiError::Io(format!("failed to fsync part file: {e}")))?;
    drop(tmp);

    if len == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::CorruptData(
            "peer returned empty part body".to_string(),
        ));
    }

    let actual = *hasher.finalize().as_bytes();
    if actual != expected_digest {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::CorruptData(
            "peer returned bytes that do not match digest".to_string(),
        ));
    }

    let final_path = part_path(&state.cfg.parts_root, digest_hex);
    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::Io(format!("failed to create part dir: {e}")))?;
    }

    match tokio::fs::rename(&tmp_path, &final_path).await {
        Ok(()) => {
            let new_bytes = reservation.commit_to_current();
            state.metrics.set_parts_bytes_current(new_bytes);
            state.metrics.set_parts_soft_exceeded(
                state
                    .cfg
                    .parts_soft_limit_bytes
                    .is_some_and(|soft| new_bytes >= soft),
            );

            let parent = final_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::fs_util::fsync_dir(&parent);
            })
            .await;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another concurrent healer (or replication) won the race; accept and drop temp file.
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::Io(format!("failed to store healed part: {e}")));
        }
    }

    let meta = tokio::fs::metadata(&final_path)
        .await
        .map_err(|e| ApiError::Io(format!("failed to stat healed part: {e}")))?;
    let fingerprint = FileFingerprint::from_metadata(&meta);
    state
        .verified_cache
        .insert_verified(digest_hex.to_string(), fingerprint);

    Ok(len)
}

async fn head_part(
    AxumPath(digest_hex): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    state
        .auth
        .require_read(Route::Part, &headers, state.metrics.as_ref())?;
    let digest = Blake3Digest::parse(&digest_hex)?;
    let path = part_path(&state.cfg.parts_root, &digest.hex);

    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                ApiError::NotFound(format!("part not found: {}", path.display()))
            }
            _ => ApiError::Io(format!("failed to stat part {}: {e}", path.display())),
        })?;
    let total_len = meta.len();

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::OK;

    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::ETAG, format_etag(&digest.hex)?);
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&total_len.to_string())
            .map_err(|_| ApiError::Internal("failed to encode Content-Length".to_string()))?,
    );

    Ok(resp)
}

async fn get_cat(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    cat_response(object_id, version, headers, state, true).await
}

async fn head_cat(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    cat_response(object_id, version, headers, state, false).await
}

#[derive(Clone, Debug)]
struct Segment {
    path: PathBuf,
    file_len: u64,
    offset: u64,
    len: u64,
}

async fn cat_response(
    object_id: String,
    version: String,
    headers: HeaderMap,
    state: AppState,
    include_body: bool,
) -> Result<Response, ApiError> {
    state
        .auth
        .require_read(Route::Cat, &headers, state.metrics.as_ref())?;
    validate_path_segment("object_id", &object_id)?;
    validate_hex_64("version", &version)?;

    let etag = format_etag(&version)?;
    if if_none_match(&headers, &etag)? {
        return Ok(response_not_modified(&etag));
    }

    let version_dir = state
        .cfg
        .manifests_root
        .join("objects")
        .join(&object_id)
        .join("versions")
        .join(&version);
    let manifest_path = version_dir.join("manifest.pb");

    let manifest_bytes = tokio::fs::read(&manifest_path)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                ApiError::NotFound(format!("manifest not found: {}", manifest_path.display()))
            }
            _ => ApiError::Io(format!(
                "failed to read manifest {}: {e}",
                manifest_path.display()
            )),
        })?;

    let manifest = pbv1::ObjectManifest::decode(manifest_bytes.as_slice())
        .map_err(|e| ApiError::Internal(format!("failed to decode manifest protobuf: {e}")))?;

    let total_len = manifest.object_length;
    if total_len == 0 {
        return Err(ApiError::CorruptData(
            "manifest object_length must be > 0".to_string(),
        ));
    }

    let mut range = match headers.get(header::RANGE) {
        None => None,
        Some(v) => {
            let s = v.to_str().map_err(|_| {
                ApiError::InvalidArgument("Range header must be valid ASCII".to_string())
            })?;
            Some(parse_range_header(s, total_len, state.cfg.max_range_bytes)?)
        }
    };

    if range.is_some() && !if_range_allows(&headers, &etag)? {
        range = None;
    }

    if state.cfg.direct_io && !state.cfg.direct_io_range_compat {
        if let Some(r) = &range {
            let align = state
                .storage_geometry
                .recommendations
                .io_alignment_bytes
                .max(1);
            if r.start % align != 0 || r.len % align != 0 {
                return Err(ApiError::RangeNotSatisfiable(format!(
                    "direct_io requires aligned Range requests (alignment_bytes={align})"
                )));
            }
        }
    }

    let (status, content_range, content_len, req_start, req_end_exclusive) = match range {
        None => (StatusCode::OK, None, total_len, 0_u64, total_len),
        Some(r) => (
            StatusCode::PARTIAL_CONTENT,
            Some(format!(
                "bytes {}-{}/{}",
                r.start,
                r.end_inclusive(),
                total_len
            )),
            r.len,
            r.start,
            r.start.saturating_add(r.len),
        ),
    };

    let mut segments: Vec<(Segment, String, [u8; 32], FileFingerprint)> = Vec::new();
    let mut heal_budget = if include_body && state.cfg.read_through_fetch_enabled {
        state.cfg.read_through_fetch_max_bytes_per_request
    } else {
        0
    };

    for part in &manifest.parts {
        if part.compression != pbv1::CompressionAlgorithm::None as i32 {
            return Err(ApiError::InvalidArgument(format!(
                "unsupported compression for part_number={}: {}",
                part.part_number, part.compression
            )));
        }

        let part_start = part.offset;
        let part_end = part.offset.saturating_add(part.length);

        let overlap_start = req_start.max(part_start);
        let overlap_end = req_end_exclusive.min(part_end);
        if overlap_start >= overlap_end {
            continue;
        }

        let within = overlap_start.saturating_sub(part_start);
        let seg_len = overlap_end.saturating_sub(overlap_start);

        let (digest_bytes, digest_hex) = part_blake3_digest(part)?;
        let is_digest_addressed = part.relative_path.is_empty();
        let part_path = if is_digest_addressed {
            part_path(&state.cfg.parts_root, &digest_hex)
        } else {
            version_dir.join(&part.relative_path)
        };

        let meta = match tokio::fs::metadata(&part_path).await {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if include_body && state.cfg.read_through_fetch_enabled && is_digest_addressed {
                    heal_part_from_peers(
                        &state,
                        &digest_hex,
                        digest_bytes,
                        Some(part.length),
                        &mut heal_budget,
                    )
                    .await?;
                }
                tokio::fs::metadata(&part_path)
                    .await
                    .map_err(|e| match e.kind() {
                        io::ErrorKind::NotFound => {
                            ApiError::NotFound(format!("part not found: {}", part_path.display()))
                        }
                        _ => ApiError::Io(format!(
                            "failed to stat part {}: {e}",
                            part_path.display()
                        )),
                    })?
            }
            Err(e) => {
                return Err(ApiError::Io(format!(
                    "failed to stat part {}: {e}",
                    part_path.display()
                )))
            }
        };
        let fingerprint = FileFingerprint::from_metadata(&meta);

        let file_end = within.saturating_add(seg_len);
        if file_end > fingerprint.len {
            return Err(ApiError::CorruptData(format!(
                "part file shorter than expected for {}",
                part_path.display()
            )));
        }

        segments.push((
            Segment {
                path: part_path,
                file_len: fingerprint.len,
                offset: within,
                len: seg_len,
            },
            digest_hex,
            digest_bytes,
            fingerprint,
        ));
    }

    if include_body {
        for (seg, digest_hex, digest_bytes, fingerprint) in &segments {
            ensure_part_verified(
                &state.verified_cache,
                &state.disk_io,
                &state.metrics,
                *digest_bytes,
                digest_hex,
                &seg.path,
                *fingerprint,
                Route::Cat,
            )
            .await?;
        }
    }

    let body = if include_body {
        let segs = segments.into_iter().map(|(seg, _hex, _bytes, _fp)| seg);
        let disk_io = state.disk_io.clone();
        let direct_io = state.cfg.direct_io;
        let direct_io_range_compat = state.cfg.direct_io_range_compat;
        let align = state
            .storage_geometry
            .recommendations
            .io_alignment_bytes
            .max(1);
        let stream = async_stream::try_stream! {
            for seg in segs {
                let (read_offset, read_len, slice) =
                    if direct_io && direct_io_range_compat && seg.offset % align != 0 {
                        let aligned_start = round_down_u64(seg.offset, align);
                        let skip = seg.offset.saturating_sub(aligned_start);
                        let read_offset = aligned_start;
                        let read_len = skip.saturating_add(seg.len);
                        let available = seg.file_len.saturating_sub(read_offset);
                        if read_len > available {
                            Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("unexpected EOF while reading {}", seg.path.display()),
                            ))?;
                        }
                        (read_offset, read_len, Some((skip, seg.len)))
                    } else {
                        (seg.offset, seg.len, None)
                    };

                let mut part_stream = disk_io
                    .stream_file_range(seg.path.clone(), read_offset, read_len, Route::Cat)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if let Some((skip, take)) = slice {
                    part_stream = slice_bytes_stream(part_stream, skip, take);
                }
                while let Some(chunk) = part_stream.next().await {
                    yield chunk?;
                }
            }
        };
        let stream: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, io::Error>> =
            Box::pin(stream);
        Body::from_stream(stream)
    } else {
        Body::empty()
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;

    let headers_out = resp.headers_mut();
    headers_out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers_out.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers_out.insert(header::ETAG, etag);
    headers_out.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&content_len.to_string())
            .map_err(|_| ApiError::Internal("failed to encode Content-Length".to_string()))?,
    );
    if let Some(cr) = content_range {
        headers_out.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&cr)
                .map_err(|_| ApiError::Internal("failed to encode Content-Range".to_string()))?,
        );
    }

    Ok(resp)
}

async fn upload_create(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<crate::uploads::CreateUploadRequest>,
) -> Result<axum::Json<crate::uploads::CreateUploadResponse>, ApiError> {
    let resp = create_upload(upload_deps(&state), peer.remote_addr, &headers, req).await?;
    Ok(axum::Json(resp))
}

async fn upload_get(
    AxumPath(upload_id): AxumPath<String>,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
) -> Result<axum::Json<crate::uploads::UploadStatusResponse>, ApiError> {
    let resp = get_upload(upload_deps(&state), peer.remote_addr, &headers, &upload_id).await?;
    Ok(axum::Json(resp))
}

async fn upload_abort(
    AxumPath(upload_id): AxumPath<String>,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
) -> Result<axum::Json<crate::uploads::UploadStatusResponse>, ApiError> {
    let resp = abort_upload(upload_deps(&state), peer.remote_addr, &headers, &upload_id).await?;
    Ok(axum::Json(resp))
}

async fn upload_put_part(
    AxumPath((upload_id, part_number)): AxumPath<(String, u32)>,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    body: Body,
) -> Result<axum::Json<crate::uploads::PutPartResponse>, ApiError> {
    let resp = put_upload_part(
        upload_deps(&state),
        peer.remote_addr,
        &headers,
        &upload_id,
        part_number,
        body,
    )
    .await?;
    Ok(axum::Json(resp))
}

async fn upload_complete(
    AxumPath(upload_id): AxumPath<String>,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<crate::uploads::CompleteUploadRequest>,
) -> Result<
    (
        StatusCode,
        axum::Json<crate::uploads::CompleteUploadResponse>,
    ),
    ApiError,
> {
    let (status, resp, _manifest_bytes) = complete_upload(
        upload_deps(&state),
        peer.remote_addr,
        &headers,
        &upload_id,
        req,
    )
    .await?;
    Ok((status, axum::Json(resp)))
}

fn require_replication_peer_identity(
    state: &AppState,
    peer: &PeerConnectionInfo,
    route: Route,
) -> Result<(), ApiError> {
    if !state.replication_allowed_peers.enabled() {
        return Ok(());
    }

    if peer.tls_peer_cert_sha256.is_none() && peer.tls_peer_spki_sha256.is_none() {
        state
            .metrics
            .inc_auth_reject_total(route, AuthRejectReason::MissingPeerIdentity);
        return Err(ApiError::Forbidden(
            "missing TLS client certificate for replication endpoint".to_string(),
        ));
    }

    let Some(peer_id) = state.replication_allowed_peers.match_peer(peer) else {
        state
            .metrics
            .inc_auth_reject_total(route, AuthRejectReason::UnknownPeerIdentity);
        return Err(ApiError::Forbidden(
            "unknown replication peer identity".to_string(),
        ));
    };

    tracing::debug!(
        route = route.as_str(),
        peer_id = peer_id,
        "replication peer authorized"
    );
    Ok(())
}

async fn replication_put_part(
    AxumPath(digest_hex): AxumPath<String>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Body,
) -> Result<(), ApiError> {
    state.metrics.inc_replication_parts_sent_total();

    let result = replication_put_part_impl(&state, &peer, digest_hex, &headers, body).await;
    match result {
        Ok(ReplicationPutPartOutcome::AlreadyPresent) => Ok(()),
        Ok(ReplicationPutPartOutcome::Uploaded { bytes, was_missing }) => {
            if was_missing {
                state.metrics.inc_replication_missing_parts_total();
            }
            state.metrics.add_replication_bytes_sent_total(bytes);
            Ok(())
        }
        Err(e) => {
            state.metrics.inc_replication_fail_total(&e);
            Err(e)
        }
    }
}

enum ReplicationPutPartOutcome {
    AlreadyPresent,
    Uploaded { bytes: u64, was_missing: bool },
}

async fn replication_put_part_impl(
    state: &AppState,
    peer: &PeerConnectionInfo,
    digest_hex: String,
    headers: &HeaderMap,
    body: Body,
) -> Result<ReplicationPutPartOutcome, ApiError> {
    state
        .auth
        .require_replication(Route::ReplicationPutPart, headers, state.metrics.as_ref())?;
    require_replication_peer_identity(state, peer, Route::ReplicationPutPart)?;

    let digest = Blake3Digest::parse(&digest_hex)?;
    let final_path = part_path(&state.cfg.parts_root, &digest.hex);

    let _gc_guard = state.lifecycle.read_guard().await;

    // Fast idempotency: if already present and valid, accept without reading the body.
    let mut is_new_part = true;
    if let Ok(meta) = tokio::fs::metadata(&final_path).await {
        is_new_part = false;
        let fingerprint = FileFingerprint::from_metadata(&meta);
        match ensure_part_verified(
            &state.verified_cache,
            &state.disk_io,
            &state.metrics,
            digest.bytes,
            &digest.hex,
            &final_path,
            fingerprint,
            Route::ReplicationPutPart,
        )
        .await
        {
            Ok(()) => return Ok(ReplicationPutPartOutcome::AlreadyPresent),
            Err(ApiError::CorruptData(_)) => {
                // Corrupt existing part: fall through and attempt to replace using the request body.
            }
            Err(e) => return Err(e),
        }
    }

    let tmp_dir = state.cfg.parts_root.join("_tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::Io(format!("failed to create part tmp dir: {e}")))?;
    let tmp_path = tmp_dir.join(format!("{}.part", uuid::Uuid::new_v4()));
    let mut tmp = state.disk_io.open_new_write(&tmp_path).await?;

    let mut hasher = blake3::Hasher::new();
    let mut body = body.into_data_stream();
    let mut len = 0_u64;
    let mut writer = state.disk_io.writer(&mut tmp, Route::ReplicationPutPart);

    let mut reservation = PartsBytesReservation::new(state.lifecycle.as_ref());

    while let Some(chunk) = body.next().await {
        let chunk =
            chunk.map_err(|e| ApiError::Io(format!("failed to read request body: {e:?}")))?;
        if chunk.is_empty() {
            continue;
        }

        let chunk_len = chunk.len() as u64;
        let next_len = len.saturating_add(chunk_len);
        if next_len > state.cfg.max_part_bytes {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::PayloadTooLarge(format!(
                "part exceeds configured limit (len={} max_part_bytes={})",
                next_len, state.cfg.max_part_bytes
            )));
        }

        if is_new_part && !reservation.reserve(chunk_len, state.cfg.parts_hard_limit_bytes) {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            state.metrics.inc_quota_reject_total();
            let hard = state.cfg.parts_hard_limit_bytes.unwrap_or(0);
            let need = state
                .lifecycle
                .parts_bytes_current()
                .saturating_add(reservation.reserved())
                .saturating_add(chunk_len);
            return Err(ApiError::PayloadTooLarge(format!(
                "parts hard limit exceeded (need={} hard={})",
                need, hard
            )));
        }

        hasher.update(&chunk);
        writer
            .write_chunk(chunk)
            .await
            .map_err(|e| ApiError::Io(format!("failed to write temp part file: {e}")))?;
        len = next_len;
    }

    writer
        .finish()
        .await
        .map_err(|e| ApiError::Io(format!("failed to finalize temp part file: {e}")))?;
    tmp.flush()
        .await
        .map_err(|e| ApiError::Io(format!("failed to flush part file: {e}")))?;
    tmp.sync_all()
        .await
        .map_err(|e| ApiError::Io(format!("failed to fsync part file: {e}")))?;
    drop(tmp);

    if len == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::InvalidArgument("empty part body".to_string()));
    }

    let actual = *hasher.finalize().as_bytes();
    if actual != digest.bytes {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ApiError::Conflict(
            "uploaded bytes do not match digest".to_string(),
        ));
    }

    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::Io(format!("failed to create part dir: {e}")))?;
    }

    match tokio::fs::rename(&tmp_path, &final_path).await {
        Ok(()) => {
            if is_new_part {
                let new_bytes = reservation.commit_to_current();
                state.metrics.set_parts_bytes_current(new_bytes);
                state.metrics.set_parts_soft_exceeded(
                    state
                        .cfg
                        .parts_soft_limit_bytes
                        .is_some_and(|soft| new_bytes >= soft),
                );
            }

            let parent = final_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::fs_util::fsync_dir(&parent);
            })
            .await;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && !is_new_part => {
            // Windows doesn't replace existing files on rename.
            tokio::fs::remove_file(&final_path).await.map_err(|e| {
                ApiError::Io(format!("failed to remove existing part for replace: {e}"))
            })?;
            tokio::fs::rename(&tmp_path, &final_path)
                .await
                .map_err(|e| ApiError::Io(format!("failed to store replaced part: {e}")))?;

            let parent = final_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::fs_util::fsync_dir(&parent);
            })
            .await;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ApiError::Io(format!("failed to store part: {e}")));
        }
    }

    Ok(ReplicationPutPartOutcome::Uploaded {
        bytes: len,
        was_missing: true,
    })
}

async fn replication_put_manifest(
    AxumPath((object_id, version)): AxumPath<(String, String)>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Body,
) -> Result<(), ApiError> {
    let start = std::time::Instant::now();

    let result =
        replication_put_manifest_impl(&state, &peer, object_id, version, &headers, body).await;
    let micros = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    state.metrics.observe_replication_seconds(micros);

    match result {
        Ok(manifest_len) => {
            state.metrics.inc_replication_run_success();
            state.metrics.add_replication_bytes_sent_total(manifest_len);
            Ok(())
        }
        Err(e) => {
            state.metrics.inc_replication_run_failure();
            state.metrics.inc_replication_fail_total(&e);
            Err(e)
        }
    }
}

async fn replication_put_manifest_impl(
    state: &AppState,
    peer: &PeerConnectionInfo,
    object_id: String,
    version: String,
    headers: &HeaderMap,
    body: Body,
) -> Result<u64, ApiError> {
    state.auth.require_replication(
        Route::ReplicationPutManifest,
        headers,
        state.metrics.as_ref(),
    )?;
    require_replication_peer_identity(state, peer, Route::ReplicationPutManifest)?;
    validate_path_segment("object_id", &object_id)?;
    validate_hex_64("version", &version)?;

    let _gc_guard = state.lifecycle.read_guard().await;

    let mut bytes = Vec::new();
    let mut body = body.into_data_stream();
    while let Some(chunk) = body.next().await {
        let chunk =
            chunk.map_err(|e| ApiError::Io(format!("failed to read request body: {e:?}")))?;
        if chunk.is_empty() {
            continue;
        }
        bytes.extend_from_slice(&chunk);
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(ApiError::PayloadTooLarge(
                "manifest exceeds 16MiB limit".to_string(),
            ));
        }
    }

    if bytes.is_empty() {
        return Err(ApiError::InvalidArgument("empty manifest body".to_string()));
    }

    let manifest_len = bytes.len().min(u64::MAX as usize) as u64;

    let manifest_path = state
        .cfg
        .manifests_root
        .join("objects")
        .join(&object_id)
        .join("versions")
        .join(&version)
        .join("manifest.pb");

    let existing_manifest_bytes = if manifest_path.is_file() {
        let existing = tokio::fs::read(&manifest_path)
            .await
            .map_err(|e| ApiError::Io(format!("failed to read existing manifest: {e}")))?;
        if existing != bytes {
            return Err(ApiError::Conflict(
                "manifest already exists with different bytes".to_string(),
            ));
        }
        Some(existing)
    } else {
        None
    };

    let pb = pbv1::ObjectManifest::decode(bytes.as_slice())
        .map_err(|e| ApiError::InvalidArgument(format!("invalid manifest protobuf: {e}")))?;

    if pb.object_id != object_id {
        return Err(ApiError::Conflict(format!(
            "manifest object_id mismatch: url={object_id} manifest={}",
            pb.object_id
        )));
    }

    let commit_id = pb
        .commit
        .as_ref()
        .map(|c| c.commit_id.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if commit_id.is_empty() {
        return Err(ApiError::Conflict(
            "manifest missing commit.commit_id".to_string(),
        ));
    }
    if commit_id != version {
        return Err(ApiError::Conflict(format!(
            "manifest commit_id mismatch: url={version} manifest={commit_id}"
        )));
    }

    // Use core validator to match spec rules exactly (protobuf is identical).
    let core_manifest = omnisstream::Manifest::from_pb_bytes(&bytes)
        .map_err(|e| ApiError::InvalidArgument(format!("manifest decode failed: {e}")))?;
    core_manifest
        .validate_basic()
        .map_err(|e| ApiError::Conflict(format!("manifest validation failed: {e}")))?;

    // Verify referenced parts exist and match digests.
    for part in &pb.parts {
        if part.compression != pbv1::CompressionAlgorithm::None as i32 {
            return Err(ApiError::InvalidArgument(format!(
                "unsupported compression for part_number={}: {}",
                part.part_number, part.compression
            )));
        }
        if !part.relative_path.is_empty() {
            return Err(ApiError::InvalidArgument(
                "relative_path parts are not supported by this server".to_string(),
            ));
        }

        let (digest_bytes, digest_hex) = part_blake3_digest(part)?;
        let path = part_path(&state.cfg.parts_root, &digest_hex);

        let meta = tokio::fs::metadata(&path)
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => {
                    ApiError::Conflict(format!("missing referenced part digest={digest_hex}"))
                }
                _ => ApiError::Io(format!("failed to stat part {}: {e}", path.display())),
            })?;
        let fingerprint = FileFingerprint::from_metadata(&meta);
        ensure_part_verified(
            &state.verified_cache,
            &state.disk_io,
            &state.metrics,
            digest_bytes,
            &digest_hex,
            &path,
            fingerprint,
            Route::ReplicationPutManifest,
        )
        .await?;
    }

    if existing_manifest_bytes.is_none() {
        crate::fs_util::atomic_write_bytes(&manifest_path, &bytes)
            .map_err(|e| ApiError::Io(format!("failed to write manifest: {e}")))?;
    }

    if let Some(catalog) = state.catalog.as_ref() {
        if let Err(e) = catalog
            .upsert_after_manifest_import(
                &state.cfg,
                &object_id,
                &version,
                bytes.clone(),
                manifest_path.clone(),
            )
            .await
        {
            state.metrics.inc_catalog_db_errors_total();
            tracing::warn!("catalog update failed (ignored): {e}");
        }

        if !state.cfg.replication_peers.is_empty() {
            if let Err(e) = catalog
                .replication_enqueue_jobs(&object_id, &version, &state.cfg.replication_peers)
                .await
            {
                state.metrics.inc_catalog_db_errors_total();
                tracing::warn!("replication enqueue failed (ignored): {e}");
            }
        }
    }

    Ok(manifest_len)
}

#[derive(Debug, Deserialize)]
struct ReplicationSetLatestRequest {
    version: String,
}

async fn replication_put_latest(
    AxumPath(object_id): AxumPath<String>,
    ConnectInfo(peer): ConnectInfo<PeerConnectionInfo>,
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::Json(req): axum::Json<ReplicationSetLatestRequest>,
) -> Result<(), ApiError> {
    let result = replication_put_latest_impl(&state, &peer, object_id, &headers, req).await;
    if let Err(e) = &result {
        state.metrics.inc_replication_fail_total(e);
    }
    result
}

async fn replication_put_latest_impl(
    state: &AppState,
    peer: &PeerConnectionInfo,
    object_id: String,
    headers: &HeaderMap,
    req: ReplicationSetLatestRequest,
) -> Result<(), ApiError> {
    state
        .auth
        .require_replication(Route::ReplicationSetLatest, headers, state.metrics.as_ref())?;
    require_replication_peer_identity(state, peer, Route::ReplicationSetLatest)?;
    validate_path_segment("object_id", &object_id)?;
    validate_hex_64("version", &req.version)?;

    let _gc_guard = state.lifecycle.read_guard().await;

    let manifest_path = state
        .cfg
        .manifests_root
        .join("objects")
        .join(&object_id)
        .join("versions")
        .join(&req.version)
        .join("manifest.pb");
    if !manifest_path.is_file() {
        return Err(ApiError::NotFound(format!(
            "manifest not found for object_id={object_id} version={}",
            req.version
        )));
    }

    let latest_path = state
        .cfg
        .manifests_root
        .join("objects")
        .join(&object_id)
        .join("latest");
    crate::fs_util::atomic_write_string(&latest_path, &req.version)
        .map_err(|e| ApiError::Io(format!("failed to update latest: {e}")))?;

    if let Some(catalog) = state.catalog.as_ref() {
        if let Err(e) = catalog
            .set_latest_version(object_id.clone(), req.version.clone())
            .await
        {
            state.metrics.inc_catalog_db_errors_total();
            tracing::warn!("catalog latest update failed (ignored): {e}");
        }
    }

    Ok(())
}

struct Blake3Digest {
    hex: String,
    bytes: [u8; 32],
}

impl Blake3Digest {
    fn parse(s: &str) -> Result<Self, ApiError> {
        let hex = s.trim().to_ascii_lowercase();
        if hex.len() != 64 {
            return Err(ApiError::InvalidArgument(format!(
                "digest must be 64 hex chars (32 bytes), got len={}",
                hex.len()
            )));
        }
        if !hex.as_bytes().iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::InvalidArgument("digest must be hex".to_string()));
        }
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(&hex, &mut bytes)
            .map_err(|_| ApiError::InvalidArgument("digest must be valid hex".to_string()))?;
        Ok(Self { hex, bytes })
    }
}

fn part_path(parts_root: &Path, digest_hex: &str) -> PathBuf {
    let p1 = &digest_hex[0..2];
    let p2 = &digest_hex[2..4];
    parts_root.join(p1).join(p2).join(digest_hex)
}

fn validate_path_segment(label: &str, s: &str) -> Result<(), ApiError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(ApiError::InvalidArgument(format!(
            "{label} must be non-empty"
        )));
    }
    if s.len() > 256 {
        return Err(ApiError::InvalidArgument(format!("{label} too long")));
    }
    if s == "." || s == ".." {
        return Err(ApiError::InvalidArgument(format!("{label} is invalid")));
    }
    if s.contains('/') || s.contains('\\') || s.contains('\0') {
        return Err(ApiError::InvalidArgument(format!(
            "{label} must not contain path separators"
        )));
    }
    Ok(())
}

fn validate_hex_64(label: &str, s: &str) -> Result<(), ApiError> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(ApiError::InvalidArgument(format!(
            "{label} must be 64 hex chars"
        )));
    }
    if !s.as_bytes().iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::InvalidArgument(format!("{label} must be hex")));
    }
    Ok(())
}

fn format_etag(value: &str) -> Result<HeaderValue, ApiError> {
    let v = format!("\"{value}\"");
    HeaderValue::from_str(&v).map_err(|_| ApiError::Internal("failed to encode ETag".to_string()))
}

fn if_none_match(headers: &HeaderMap, etag: &HeaderValue) -> Result<bool, ApiError> {
    let Some(v) = headers.get(header::IF_NONE_MATCH) else {
        return Ok(false);
    };
    let s = v
        .to_str()
        .map_err(|_| ApiError::InvalidArgument("If-None-Match must be valid ASCII".to_string()))?;
    etag_in_list(s, etag)
}

fn if_range_allows(headers: &HeaderMap, etag: &HeaderValue) -> Result<bool, ApiError> {
    let Some(v) = headers.get(header::IF_RANGE) else {
        return Ok(true);
    };

    let s = v
        .to_str()
        .map_err(|_| ApiError::InvalidArgument("If-Range must be valid ASCII".to_string()))?;
    let s = s.trim();

    if s.starts_with('"') || s.starts_with("W/") {
        return etag_in_list(s, etag);
    }

    Ok(false)
}

fn etag_in_list(list: &str, etag: &HeaderValue) -> Result<bool, ApiError> {
    let etag_str = etag
        .to_str()
        .map_err(|_| ApiError::Internal("ETag must be valid ASCII".to_string()))?;
    let etag_unquoted = etag_str.trim().trim_matches('"');

    for token in list.split(',') {
        let token = token.trim();
        if token == "*" {
            return Ok(true);
        }

        if token == etag_str || token == etag_unquoted {
            return Ok(true);
        }

        if let Some(rest) = token.strip_prefix("W/") {
            let rest = rest.trim();
            if rest == etag_str || rest == etag_unquoted {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn round_down_u64(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    value.saturating_sub(value % align)
}

fn slice_bytes_stream(
    mut inner: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, io::Error>>,
    mut skip: u64,
    mut take: u64,
) -> futures_util::stream::BoxStream<'static, Result<bytes::Bytes, io::Error>> {
    if take == 0 {
        return Box::pin(futures_util::stream::empty::<Result<bytes::Bytes, io::Error>>());
    }

    let stream = async_stream::try_stream! {
        while take > 0 {
            let chunk = match inner.next().await {
                Some(chunk) => chunk?,
                None => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while slicing stream",
                ))?,
            };

            let chunk_len = chunk.len() as u64;
            if skip >= chunk_len {
                skip = skip.saturating_sub(chunk_len);
                continue;
            }

            let start = skip as usize;
            skip = 0;
            let available = chunk.len().saturating_sub(start);
            let want = take.min(available as u64) as usize;
            take = take.saturating_sub(want as u64);
            yield chunk.slice(start..start.saturating_add(want));
        }
    };

    Box::pin(stream)
}

fn response_not_modified(etag: &HeaderValue) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::NOT_MODIFIED;
    let headers = resp.headers_mut();
    headers.insert(header::ETAG, etag.clone());
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp
}

fn part_blake3_digest(part: &pbv1::PartMeta) -> Result<([u8; 32], String), ApiError> {
    let digest = part
        .hashes
        .iter()
        .find(|h| h.alg == pbv1::HashAlgorithm::Blake3256 as i32)
        .ok_or_else(|| ApiError::Internal("manifest part missing blake3 digest".to_string()))?
        .digest
        .as_slice();
    if digest.len() != 32 {
        return Err(ApiError::Internal(
            "manifest part blake3 digest has invalid length".to_string(),
        ));
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest);
    Ok((out, hex::encode(out)))
}
