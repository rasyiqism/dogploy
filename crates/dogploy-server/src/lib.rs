//! Axum HTTP server, CLI entrypoint, security headers, and embedded SPA host for `dogploy`.

pub mod api;
pub mod config;
pub mod deployer;
pub mod headers;
pub mod routes;
pub mod scheduler;
pub mod spa;
pub mod ws;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use dogploy_auth::AuthError;
use dogploy_crypto::CryptoError;
use dogploy_db::DbError;
use thiserror::Error;

pub use api::{build_trpc_router, AppServices};
pub use config::{
    bind_listener, generate_secret_hex, load_migrate_config, load_serve_config,
    normalize_bind_host, MigrateConfig, ServerConfig, DEFAULT_BASE_PATH, DEFAULT_HOST,
    DEFAULT_MIGRATIONS_DIR, DEFAULT_PORT,
};
pub use routes::AppState;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn build_app(state: AppState) -> Router {
    let auth_state = Arc::clone(&state.services.auth);
    Router::new()
        .route("/api/health", get(routes::health))
        .route("/api/__document-props", get(routes::document_props))
        .route(
            "/api/connect/{token}",
            get(api::connect::get_connect_script).post(api::connect::post_connect_register),
        )
        .route(
            "/api/deploy/github",
            post(api::webhooks::post_deploy_github)
                .layer(DefaultBodyLimit::max(api::webhooks::MAX_WEBHOOK_BODY_BYTES)),
        )
        .route(
            "/api/providers/github/setup",
            get(api::webhooks::get_github_setup),
        )
        .route(
            "/api/providers/github/webhook",
            post(api::webhooks::post_github_webhook)
                .layer(DefaultBodyLimit::max(api::webhooks::MAX_WEBHOOK_BODY_BYTES)),
        )
        .route(
            "/api/providers/gitlab/authorize",
            get(api::webhooks::get_gitlab_authorize),
        )
        .route(
            "/api/providers/gitlab/callback",
            get(api::webhooks::get_gitlab_callback),
        )
        .route(
            "/api/providers/gitea/authorize",
            get(api::webhooks::get_gitea_authorize),
        )
        .route(
            "/api/providers/gitea/callback",
            get(api::webhooks::get_gitea_callback),
        )
        .route(
            "/api/trpc/{*path}",
            get(routes::trpc_handler).post(routes::trpc_handler),
        )
        .route("/listen-deployment", get(ws::logs::listen_deployment_ws))
        .route("/drawer-logs", get(ws::logs::drawer_logs_ws))
        .route(
            "/docker-container-logs",
            get(ws::logs::docker_container_logs_ws),
        )
        .route(
            "/docker-container-terminal",
            get(ws::terminal::docker_container_terminal_ws),
        )
        .route("/terminal", get(ws::terminal::terminal_ws))
        .fallback(spa::serve_spa)
        .with_state(state)
        .nest("/api/auth", dogploy_auth::auth_router(auth_state))
        .layer(middleware::from_fn(headers::apply_security_headers))
}
