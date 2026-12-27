//! Runtime utilities for POSIX shell quoting, Dokploy paths, and Docker/Swarm operations.

mod docker;
mod paths;
mod shell;

use thiserror::Error;

pub use docker::{
    ContainerSummary, DockerClient, DockerCredentials, ImageSummary, Network, NetworkSummary,
    Service, ServiceSpec, SystemDataUsageResponse, Volume, VolumeSummary,
};
pub use paths::{BasePaths, DEFAULT_BASE_PATH};
pub use shell::{shell_join, shell_quote};

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid shell argument: contains NUL byte")]
    InvalidShellArg,

    #[error("docker swarm is not initialized on this node (HTTP 503): {message}")]
    SwarmUnavailable { message: String },

    #[error("docker API error (HTTP {status_code}): {message}")]
    DockerApi { status_code: u16, message: String },

    #[error("invalid service version {version}: exceeds Docker API i32 range")]
    InvalidServiceVersion { version: u64 },

    #[error("docker client error: {0}")]
    Docker(#[from] bollard::errors::Error),
}
