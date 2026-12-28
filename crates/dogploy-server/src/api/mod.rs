//! Core tRPC API routers for `dogploy`.

pub mod application;
pub mod azure_devops;
pub mod backup;
pub mod bitbucket;
pub mod certificates;
pub mod compose;
pub mod connect;
pub mod context;
pub mod db_common;
pub mod deployment;
pub mod destination;
pub mod docker;
pub mod docker_resources;
pub mod domain;
pub mod environment;
pub mod git_http;
pub mod git_provider;
pub mod gitea;
pub mod github;
pub mod gitlab;
pub mod libsql;
pub mod mariadb;
pub mod mongo;
pub mod mounts;
pub mod mysql;
pub mod network;
pub mod notifications_email;
pub mod notifications_extra;
pub mod org;
pub mod overview;
pub mod patch;
pub mod port;
pub mod postgres;
pub mod preview_deployment;
pub mod project;
pub mod redirects;
pub mod redis;
pub mod registry;
pub mod rollback;
pub mod schedule;
pub mod security;
pub mod sensitive_action;
pub mod server;
pub mod server_security;
pub mod settings;
pub mod ssh_key;
pub mod tag;
pub mod user;
pub mod volume_backups;
pub mod webhooks;

use std::sync::Arc;

use dogploy_trpc::TrpcRouter;

pub use context::AppServices;

/// Builds the tRPC router with all ported OSS procedures mounted.
pub fn build_trpc_router(services: Arc<AppServices>) -> TrpcRouter {
    let mut router = TrpcRouter::new();
    org::register(&mut router, Arc::clone(&services));
    user::register(&mut router, Arc::clone(&services));
    sensitive_action::register(&mut router, Arc::clone(&services));
    registry::register(&mut router, Arc::clone(&services));
    project::register(&mut router, Arc::clone(&services));
    environment::register(&mut router, Arc::clone(&services));
    tag::register(&mut router, Arc::clone(&services));
    ssh_key::register(&mut router, Arc::clone(&services));
    server::register(&mut router, Arc::clone(&services));
    server_security::register(&mut router, Arc::clone(&services));
    docker::register(&mut router, Arc::clone(&services));
    docker_resources::register(&mut router, Arc::clone(&services));
    network::register(&mut router, Arc::clone(&services));
    certificates::register(&mut router, Arc::clone(&services));
    redirects::register(&mut router, Arc::clone(&services));
    security::register(&mut router, Arc::clone(&services));
    port::register(&mut router, Arc::clone(&services));
    mounts::register(&mut router, Arc::clone(&services));
    domain::register(&mut router, Arc::clone(&services));
    deployment::register(&mut router, Arc::clone(&services));
    destination::register(&mut router, Arc::clone(&services));
    backup::register(&mut router, Arc::clone(&services));
    schedule::register(&mut router, Arc::clone(&services));
    volume_backups::register(&mut router, Arc::clone(&services));
    rollback::register(&mut router, Arc::clone(&services));
    patch::register(&mut router, Arc::clone(&services));
    settings::register(&mut router, Arc::clone(&services));
    overview::register(&mut router, Arc::clone(&services));
    git_provider::register(&mut router, Arc::clone(&services));
    github::register(&mut router, Arc::clone(&services));
    gitlab::register(&mut router, Arc::clone(&services));
    bitbucket::register(&mut router, Arc::clone(&services));
    gitea::register(&mut router, Arc::clone(&services));
    azure_devops::register(&mut router, Arc::clone(&services));
    notifications_email::register(&mut router, Arc::clone(&services));
    notifications_extra::register(&mut router, Arc::clone(&services));
    compose::register(&mut router, Arc::clone(&services));
    postgres::register(&mut router, Arc::clone(&services));
    mysql::register(&mut router, Arc::clone(&services));
    mariadb::register(&mut router, Arc::clone(&services));
    mongo::register(&mut router, Arc::clone(&services));
    redis::register(&mut router, Arc::clone(&services));
    libsql::register(&mut router, Arc::clone(&services));
    preview_deployment::register(&mut router, Arc::clone(&services));
    application::register(&mut router, services);
    router
}
