//! Core tRPC API routers for `dogploy`.

pub mod context;
pub mod org;
pub mod registry;
pub mod sensitive_action;
pub mod user;

use std::sync::Arc;

use dogploy_trpc::TrpcRouter;

pub use context::AppServices;

/// Builds the tRPC router with all ported OSS procedures mounted.
pub fn build_trpc_router(services: Arc<AppServices>) -> TrpcRouter {
    let mut router = TrpcRouter::new();
    org::register(&mut router, Arc::clone(&services));
    user::register(&mut router, Arc::clone(&services));
    sensitive_action::register(&mut router, Arc::clone(&services));
    registry::register(&mut router, services);
    router
}
