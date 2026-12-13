use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use axum::http::{header, HeaderMap};
use serde::Deserialize;
use tokio::sync::watch;

use crate::error::ApiError;
use crate::metrics::{AuthRejectReason, Metrics, Route};
use crate::ServiceConfig;

#[derive(Clone, Debug, Default)]
pub(crate) struct AuthTokens {
    pub read: Option<String>,
    pub write: Option<String>,
    pub admin: Option<String>,
    pub replication: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct AuthTokensFile {
    read: Option<String>,
    write: Option<String>,
    admin: Option<String>,
    replication: Option<String>,
}

impl AuthTokensFile {
    fn into_tokens(self) -> AuthTokens {
        AuthTokens {
            read: normalize_token(self.read),
            write: normalize_token(self.write),
            admin: normalize_token(self.admin),
            replication: normalize_token(self.replication),
        }
    }
}

fn normalize_token(token: Option<String>) -> Option<String> {
    token.and_then(|t| {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

pub(crate) struct AuthManager {
    tokens: RwLock<AuthTokens>,
}

impl AuthManager {
    pub(crate) fn from_config(cfg: &ServiceConfig) -> Arc<Self> {
        Arc::new(Self {
            tokens: RwLock::new(AuthTokens {
                read: normalize_token(cfg.read_auth_token.clone()),
                write: normalize_token(cfg.write_auth_token.clone()),
                admin: normalize_token(cfg.admin_auth_token.clone()),
                replication: normalize_token(cfg.replication_auth_token.clone()),
            }),
        })
    }

    pub(crate) fn start_reload_task(
        self: Arc<Self>,
        tokens_path: PathBuf,
        interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        tokio::spawn(async move {
            let mut last_modified: Option<SystemTime> = None;

            loop {
                if *shutdown_rx.borrow() {
                    return;
                }

                let reload = match std::fs::metadata(&tokens_path).and_then(|m| m.modified()) {
                    Ok(modified) => match last_modified {
                        None => {
                            last_modified = Some(modified);
                            true
                        }
                        Some(prev) => {
                            if modified > prev {
                                last_modified = Some(modified);
                                true
                            } else {
                                false
                            }
                        }
                    },
                    Err(e) => {
                        tracing::warn!(
                            "auth tokens reload skipped: failed to stat {}: {e}",
                            tokens_path.display()
                        );
                        false
                    }
                };

                if reload {
                    match std::fs::read_to_string(&tokens_path) {
                        Ok(text) => match serde_json::from_str::<AuthTokensFile>(&text) {
                            Ok(parsed) => {
                                let new_tokens = parsed.into_tokens();
                                if let Ok(mut guard) = self.tokens.write() {
                                    *guard = new_tokens;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "auth tokens reload failed: invalid json in {}: {e}",
                                    tokens_path.display()
                                );
                            }
                        },
                        Err(e) => {
                            tracing::warn!(
                                "auth tokens reload failed: failed to read {}: {e}",
                                tokens_path.display()
                            );
                        }
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    changed = shutdown_rx.changed() => {
                        match changed {
                            Ok(()) => {}
                            Err(_) => return,
                        }
                    }
                }
            }
        });
    }

    pub(crate) fn require_read(
        &self,
        route: Route,
        headers: &HeaderMap,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        let expected = self
            .tokens
            .read()
            .ok()
            .map(|t| t.clone())
            .unwrap_or_default()
            .read;
        let Some(expected) = expected else {
            return Ok(());
        };
        require_bearer(route, headers, metrics, &expected)
    }

    pub(crate) fn require_write(
        &self,
        cfg: &ServiceConfig,
        route: Route,
        headers: &HeaderMap,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        if cfg.allow_unauthenticated_writes {
            return Ok(());
        }

        let expected = self
            .tokens
            .read()
            .ok()
            .map(|t| t.clone())
            .unwrap_or_default()
            .write;
        let Some(expected) = expected else {
            metrics.inc_auth_reject_total(route, AuthRejectReason::Disabled);
            return Err(ApiError::Unauthorized(
                "uploads are disabled: set OMNISSTREAMD_WRITE_AUTH_TOKEN (or auth tokens file), or enable allow-unauthenticated-writes"
                    .to_string(),
            ));
        };
        require_bearer(route, headers, metrics, &expected)
    }

    pub(crate) fn require_admin(
        &self,
        route: Route,
        headers: &HeaderMap,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        let expected = self
            .tokens
            .read()
            .ok()
            .map(|t| t.clone())
            .unwrap_or_default()
            .admin;
        let Some(expected) = expected else {
            metrics.inc_auth_reject_total(route, AuthRejectReason::Disabled);
            return Err(ApiError::Unauthorized(
                "admin endpoints are disabled: set OMNISSTREAMD_ADMIN_AUTH_TOKEN (or auth tokens file)"
                    .to_string(),
            ));
        };
        require_bearer(route, headers, metrics, &expected)
    }

    pub(crate) fn require_replication(
        &self,
        route: Route,
        headers: &HeaderMap,
        metrics: &Metrics,
    ) -> Result<(), ApiError> {
        let expected = self
            .tokens
            .read()
            .ok()
            .map(|t| t.clone())
            .unwrap_or_default()
            .replication;
        let Some(expected) = expected else {
            metrics.inc_auth_reject_total(route, AuthRejectReason::Disabled);
            return Err(ApiError::Unauthorized(
                "replication endpoints are disabled: set OMNISSTREAMD_REPL_AUTH_TOKEN (or auth tokens file)"
                    .to_string(),
            ));
        };
        require_bearer(route, headers, metrics, &expected)
    }
}

fn require_bearer(
    route: Route,
    headers: &HeaderMap,
    metrics: &Metrics,
    expected: &str,
) -> Result<(), ApiError> {
    let Some(v) = headers.get(header::AUTHORIZATION) else {
        metrics.inc_auth_reject_total(route, AuthRejectReason::MissingHeader);
        return Err(ApiError::Unauthorized(
            "missing Authorization header".to_string(),
        ));
    };
    let auth = v.to_str().map_err(|_| {
        metrics.inc_auth_reject_total(route, AuthRejectReason::InvalidHeader);
        ApiError::Unauthorized("Authorization header must be valid ASCII".to_string())
    })?;
    let token = auth.strip_prefix("Bearer ").unwrap_or("").trim();
    if token == expected {
        Ok(())
    } else {
        metrics.inc_auth_reject_total(route, AuthRejectReason::InvalidToken);
        Err(ApiError::Unauthorized("invalid bearer token".to_string()))
    }
}
