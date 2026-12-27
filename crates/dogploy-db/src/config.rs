//! PostgreSQL pool configuration and connection helper.

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use crate::DbError;

/// Default minimum idle/warm connections in the PostgreSQL pool.
pub const DEFAULT_MIN_CONNECTIONS: u32 = 2;

/// Default maximum connections in the PostgreSQL pool.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 10;

/// Configuration for connecting to PostgreSQL and guarding schema migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbConfig {
    pub database_url: String,
    pub min_connections: u32,
    pub max_connections: u32,
    pub allow_schema_mismatch: bool,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            min_connections: DEFAULT_MIN_CONNECTIONS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            allow_schema_mismatch: false,
        }
    }
}

impl DbConfig {
    /// Creates a configuration with default pool sizing (`min = 2`, `max = 10`)
    /// and strict schema drift refusal (`allow_schema_mismatch = false`).
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            ..Self::default()
        }
    }

    /// Validates pool sizing and database URL presence before connecting.
    pub fn validate(&self) -> Result<(), DbError> {
        if self.database_url.trim().is_empty() {
            return Err(DbError::InvalidConfig(
                "database_url must not be empty".to_string(),
            ));
        }
        if self.max_connections == 0 {
            return Err(DbError::InvalidConfig(
                "max_connections must be greater than 0".to_string(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(DbError::InvalidConfig(format!(
                "min_connections ({}) must not exceed max_connections ({})",
                self.min_connections, self.max_connections
            )));
        }
        Ok(())
    }
}

/// Validates `cfg` and opens a `sqlx::PgPool`.
pub async fn connect_pool(cfg: &DbConfig) -> Result<PgPool, DbError> {
    cfg.validate()?;
    PgPoolOptions::new()
        .min_connections(cfg.min_connections)
        .max_connections(cfg.max_connections)
        .connect(&cfg.database_url)
        .await
        .map_err(DbError::from)
}
