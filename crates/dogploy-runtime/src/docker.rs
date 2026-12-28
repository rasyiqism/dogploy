use bollard::query_parameters::{
    DataUsageOptions, ListContainersOptionsBuilder, ListImagesOptions, ListNetworksOptions,
    ListServicesOptions, ListVolumesOptions, UpdateServiceOptionsBuilder,
};
use bollard::{Docker, API_DEFAULT_VERSION};

const DEFAULT_SOCKET_TIMEOUT_SECS: u64 = 120;

pub use bollard::auth::DockerCredentials;
pub use bollard::models::{
    ContainerSummary, EndpointPortConfig, EndpointPortConfigProtocolEnum,
    EndpointPortConfigPublishModeEnum, EndpointSpec, EndpointSpecModeEnum, HealthConfig,
    ImageSummary, Limit, Mount, MountType, Network, NetworkAttachmentConfig, ResourceObject,
    Service, ServiceSpec, ServiceSpecMode, ServiceSpecModeReplicated, ServiceSpecUpdateConfig,
    ServiceSpecUpdateConfigFailureActionEnum, ServiceSpecUpdateConfigOrderEnum,
    SystemDataUsageResponse, TaskSpec, TaskSpecContainerSpec, TaskSpecResources,
    TaskSpecRestartPolicy, TaskSpecRestartPolicyConditionEnum, Volume,
};

/// Alias for [`bollard::models::Volume`] returned by `list_volumes`.
pub type VolumeSummary = Volume;
/// Alias for [`bollard::models::Network`] returned by `list_networks`.
/// (`bollard`'s `list_networks` returns `Vec<Network>`, not `models::NetworkSummary`.)
pub type NetworkSummary = Network;

use crate::RuntimeError;

fn map_docker_error(err: bollard::errors::Error, swarm: bool) -> RuntimeError {
    match err {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 503,
            message,
        } if swarm => RuntimeError::SwarmUnavailable { message },
        bollard::errors::Error::DockerResponseServerError {
            status_code,
            message,
        } => RuntimeError::DockerApi {
            status_code,
            message,
        },
        other => RuntimeError::Docker(other),
    }
}

/// Thin wrapper over `bollard::Docker` covering daemon inspection and Swarm service lifecycle.
#[derive(Debug, Clone)]
pub struct DockerClient {
    docker: Docker,
}

impl DockerClient {
    pub fn connect_local() -> Result<Self, RuntimeError> {
        let docker = Docker::connect_with_local_defaults().map_err(|e| map_docker_error(e, false))?;
        Ok(Self { docker })
    }

    pub fn connect_socket(path: &str) -> Result<Self, RuntimeError> {
        let docker = Docker::connect_with_socket(path, DEFAULT_SOCKET_TIMEOUT_SECS, API_DEFAULT_VERSION)
            .map_err(|e| map_docker_error(e, false))?;
        Ok(Self { docker })
    }

    pub async fn ping(&self) -> Result<(), RuntimeError> {
        self.docker
            .ping()
            .await
            .map(|_| ())
            .map_err(|e| map_docker_error(e, false))
    }

    pub async fn list_containers(&self, all: bool) -> Result<Vec<ContainerSummary>, RuntimeError> {
        let options = ListContainersOptionsBuilder::default().all(all).build();
        self.docker
            .list_containers(Some(options))
            .await
            .map_err(|e| map_docker_error(e, false))
    }

    pub async fn list_images(&self) -> Result<Vec<ImageSummary>, RuntimeError> {
        self.docker
            .list_images(None::<ListImagesOptions>)
            .await
            .map_err(|e| map_docker_error(e, false))
    }

    pub async fn list_volumes(&self) -> Result<Vec<VolumeSummary>, RuntimeError> {
        let response = self
            .docker
            .list_volumes(None::<ListVolumesOptions>)
            .await
            .map_err(|e| map_docker_error(e, false))?;
        Ok(response.volumes.unwrap_or_default())
    }

    pub async fn list_networks(&self) -> Result<Vec<NetworkSummary>, RuntimeError> {
        self.docker
            .list_networks(None::<ListNetworksOptions>)
            .await
            .map_err(|e| map_docker_error(e, false))
    }

    pub async fn disk_usage(&self) -> Result<SystemDataUsageResponse, RuntimeError> {
        self.docker
            .df(None::<DataUsageOptions>)
            .await
            .map_err(|e| map_docker_error(e, false))
    }

    pub async fn inspect_service(&self, name: &str) -> Result<Option<Service>, RuntimeError> {
        match self.docker.inspect_service(name, None).await {
            Ok(service) => Ok(Some(service)),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(None),
            Err(err) => Err(map_docker_error(err, true)),
        }
    }

    pub async fn list_services(&self) -> Result<Vec<Service>, RuntimeError> {
        self.docker
            .list_services(None::<ListServicesOptions>)
            .await
            .map_err(|e| map_docker_error(e, true))
    }

    pub async fn create_service(
        &self,
        spec: ServiceSpec,
        auth: Option<DockerCredentials>,
    ) -> Result<String, RuntimeError> {
        let response = self
            .docker
            .create_service(spec, auth)
            .await
            .map_err(|e| map_docker_error(e, true))?;
        response.id.ok_or_else(|| RuntimeError::DockerApi {
            status_code: 201,
            message: "missing service id in create response".to_owned(),
        })
    }

    pub async fn update_service(
        &self,
        id_or_name: &str,
        version: u64,
        spec: ServiceSpec,
        auth: Option<DockerCredentials>,
    ) -> Result<(), RuntimeError> {
        let version_i32 =
            i32::try_from(version).map_err(|_| RuntimeError::InvalidServiceVersion { version })?;
        let options = UpdateServiceOptionsBuilder::default()
            .version(version_i32)
            .build();
        self.docker
            .update_service(id_or_name, spec, options, auth)
            .await
            .map(|_| ())
            .map_err(|e| map_docker_error(e, true))
    }

    pub async fn remove_service(&self, id_or_name: &str) -> Result<(), RuntimeError> {
        self.docker
            .delete_service(id_or_name)
            .await
            .map_err(|e| map_docker_error(e, true))
    }
}
