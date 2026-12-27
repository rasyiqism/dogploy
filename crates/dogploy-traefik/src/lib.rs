//! Dynamic Traefik YAML configuration generators (Apache-2.0, zero forward-auth).

mod config;
mod middleware;
mod types;

pub use config::{build_app_dynamic_yaml, build_certificates_yaml, build_web_server_yaml};
pub use middleware::build_middlewares_yaml;
pub use types::{
    BasicAuthSpec, CertificateSpec, CertificateType, DomainSpec, RedirectSpec, TraefikError,
};
