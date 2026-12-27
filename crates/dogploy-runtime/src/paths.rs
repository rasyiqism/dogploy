use std::path::PathBuf;

pub const DEFAULT_BASE_PATH: &str = "/etc/dokploy";

/// Host filesystem layout mirroring Dokploy's `paths()` in `packages/server/src/constants/index.ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasePaths {
    pub base_path: PathBuf,
}

impl Default for BasePaths {
    fn default() -> Self {
        Self {
            base_path: PathBuf::from(DEFAULT_BASE_PATH),
        }
    }
}

impl BasePaths {
    pub fn new(base_path: impl Into<PathBuf>) -> Self {
        Self {
            base_path: base_path.into(),
        }
    }

    pub fn traefik_path(&self) -> PathBuf {
        self.base_path.join("traefik")
    }

    pub fn dynamic_traefik_path(&self) -> PathBuf {
        self.traefik_path().join("dynamic")
    }

    pub fn certificates_path(&self) -> PathBuf {
        self.dynamic_traefik_path().join("certificates")
    }

    pub fn applications_path(&self) -> PathBuf {
        self.base_path.join("applications")
    }

    pub fn compose_path(&self) -> PathBuf {
        self.base_path.join("compose")
    }

    pub fn ssh_path(&self) -> PathBuf {
        self.base_path.join("ssh")
    }

    pub fn logs_path(&self) -> PathBuf {
        self.base_path.join("logs")
    }

    pub fn schedules_path(&self) -> PathBuf {
        self.base_path.join("schedules")
    }

    pub fn volume_backups_path(&self) -> PathBuf {
        self.base_path.join("volume-backups")
    }
}
