//! Runtime utilities for POSIX shell quoting, Dokploy paths, Docker/Swarm operations, and async SSH.

mod docker;
mod paths;
mod shell;
mod ssh;

use thiserror::Error;

pub use docker::{
    ContainerSummary, DockerClient, DockerCredentials, EndpointPortConfig,
    EndpointPortConfigProtocolEnum, EndpointPortConfigPublishModeEnum, EndpointSpec,
    EndpointSpecModeEnum, HealthConfig, ImageSummary, Limit, Mount, MountType, Network,
    NetworkAttachmentConfig, NetworkSummary, ResourceObject, Service, ServiceSpec, ServiceSpecMode,
    ServiceSpecModeReplicated, ServiceSpecUpdateConfig, ServiceSpecUpdateConfigFailureActionEnum,
    ServiceSpecUpdateConfigOrderEnum, SystemDataUsageResponse, TaskSpec, TaskSpecContainerSpec,
    TaskSpecResources, TaskSpecRestartPolicy, TaskSpecRestartPolicyConditionEnum, Volume,
    VolumeSummary,
};
pub use paths::{BasePaths, DEFAULT_BASE_PATH};
pub use shell::{shell_join, shell_quote};
pub use ssh::{
    generate_ed25519_keypair, generate_rsa_keypair, CommandOutput, SshPool, SshPoolConfig,
    SshPtyHandle, SshPtyReader, SshPtyWriter, SshTarget, StreamChunk,
};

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

    #[error("SSH key decode error: {message}")]
    SshKeyDecode { message: String },

    #[error("SSH key generation error: {message}")]
    SshKeyGen { message: String },

    #[error(
        "SSH host key fingerprint mismatch for server {server_id}: expected {expected}, got {actual}"
    )]
    SshHostKeyMismatch {
        server_id: String,
        expected: String,
        actual: String,
    },

    #[error("SSH authentication failed for {username}@{host}:{port}")]
    SshAuthFailed {
        host: String,
        port: u16,
        username: String,
    },

    #[error("SSH operation timed out after {timeout_ms}ms: {operation}")]
    SshTimeout {
        operation: &'static str,
        timeout_ms: u64,
    },

    #[error("SSH error: {message}")]
    Ssh { message: String },
}
