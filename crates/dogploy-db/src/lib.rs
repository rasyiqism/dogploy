//! PostgreSQL access layer and upstream Drizzle migration bootstrapper.

mod config;
mod migrations;

use std::path::PathBuf;

use thiserror::Error;

pub use config::{connect_pool, DbConfig, DEFAULT_MAX_CONNECTIONS, DEFAULT_MIN_CONNECTIONS};
pub use migrations::{
    apply_migrations, inspect_schema, load_journal_migrations, split_statements, JournalEntry,
    MigrationFile, SchemaState, STATEMENT_BREAKPOINT,
};
pub use sqlx::PgPool;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("failed to read migrations path {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse migrations journal {path}: {source}")]
    JournalParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid migration journal: {0}")]
    InvalidJournal(String),
    #[error("schema drift detected: {0}")]
    SchemaDrift(String),
}
