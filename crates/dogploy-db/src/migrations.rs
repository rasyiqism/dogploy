//! Drizzle `_journal.json` migration loader, schema inspector, and transactional runner.

use std::fs;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::DbError;

/// Statement separator emitted by `drizzle-kit` in PostgreSQL SQL migrations.
pub const STATEMENT_BREAKPOINT: &str = "--> statement-breakpoint";

/// Single journal entry from `meta/_journal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub idx: usize,
    pub tag: String,
    pub when: i64,
}

/// Loaded migration SQL paired with its journal metadata and Drizzle-compatible SHA-256 hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFile {
    pub entry: JournalEntry,
    pub sql: String,
    pub sha256_hex: String,
}

/// Result of inspecting PostgreSQL migration state without mutating the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaState {
    Empty,
    UpToDate { applied: usize },
    NeedsMigrations { applied: usize, pending: usize },
    DriftDetected { reason: String },
}

#[derive(Debug, Deserialize)]
struct RawJournal {
    entries: Vec<RawJournalEntry>,
}

#[derive(Debug, Deserialize)]
struct RawJournalEntry {
    idx: usize,
    tag: String,
    when: i64,
}

/// Splits a Drizzle migration SQL file on `--> statement-breakpoint` and drops blank segments.
pub fn split_statements(sql: &str) -> Vec<&str> {
    sql.split(STATEMENT_BREAKPOINT)
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect()
}

fn compute_sha256_hex(raw_bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(raw_bytes))
}

fn validate_tag(tag: &str) -> Result<(), DbError> {
    if tag.is_empty() || tag.contains('/') || tag.contains('\\') || tag.contains("..") {
        return Err(DbError::InvalidJournal(format!(
            "invalid migration tag: {tag:?}"
        )));
    }
    Ok(())
}

/// Loads all migrations listed in `<dir>/meta/_journal.json`, ignoring unjournaled `.sql` files.
///
/// Computes `sha256_hex` over the raw `.sql` file bytes before splitting statements, matching
/// Drizzle ORM's `readMigrationFiles` hashing (`crypto.createHash('sha256').update(query).digest('hex')`).
pub fn load_journal_migrations(dir: &Path) -> Result<Vec<MigrationFile>, DbError> {
    let journal_path = dir.join("meta").join("_journal.json");
    let journal_bytes = fs::read(&journal_path).map_err(|source| DbError::Io {
        path: journal_path.clone(),
        source,
    })?;
    let journal: RawJournal =
        serde_json::from_slice(&journal_bytes).map_err(|source| DbError::JournalParse {
            path: journal_path.clone(),
            source,
        })?;

    let mut migrations = Vec::with_capacity(journal.entries.len());
    let mut prev_idx: Option<usize> = None;

    for raw in journal.entries {
        validate_tag(&raw.tag)?;
        if let Some(prev) = prev_idx {
            if raw.idx <= prev {
                return Err(DbError::InvalidJournal(format!(
                    "migration indices must be strictly increasing: {prev} followed by {}",
                    raw.idx
                )));
            }
        }
        prev_idx = Some(raw.idx);

        let sql_path = dir.join(format!("{}.sql", raw.tag));
        let raw_bytes = fs::read(&sql_path).map_err(|source| DbError::Io {
            path: sql_path.clone(),
            source,
        })?;
        // Hash raw bytes before splitting to match Drizzle's migration ledger hash verbatim.
        let sha256_hex = compute_sha256_hex(&raw_bytes);
        let sql = String::from_utf8(raw_bytes).map_err(|err| {
            DbError::InvalidJournal(format!(
                "migration file {} is not valid UTF-8: {err}",
                sql_path.display()
            ))
        })?;

        migrations.push(MigrationFile {
            entry: JournalEntry {
                idx: raw.idx,
                tag: raw.tag,
                when: raw.when,
            },
            sql,
            sha256_hex,
        });
    }

    Ok(migrations)
}

/// Inspects `drizzle.__drizzle_migrations` and `public."user"` without mutating the database.
pub async fn inspect_schema(
    pool: &PgPool,
    migrations: &[MigrationFile],
) -> Result<SchemaState, DbError> {
    let (ledger_table, user_table): (Option<String>, Option<String>) = sqlx::query_as(
        r#"SELECT to_regclass('drizzle.__drizzle_migrations')::text, to_regclass('public."user"')::text"#,
    )
    .fetch_one(pool)
    .await?;

    let Some(_) = ledger_table else {
        return if user_table.is_some() {
            Ok(SchemaState::DriftDetected {
                reason: "public.user exists but drizzle.__drizzle_migrations is missing"
                    .to_string(),
            })
        } else {
            Ok(SchemaState::Empty)
        };
    };

    let applied_rows: Vec<(String, Option<i64>)> = sqlx::query_as(
        r#"SELECT "hash", "created_at" FROM "drizzle"."__drizzle_migrations" ORDER BY "id" ASC"#,
    )
    .fetch_all(pool)
    .await?;

    if applied_rows.is_empty() {
        return if user_table.is_some() {
            Ok(SchemaState::DriftDetected {
                reason: "public.user exists but drizzle.__drizzle_migrations is empty".to_string(),
            })
        } else {
            Ok(SchemaState::Empty)
        };
    }

    if applied_rows.len() > migrations.len() {
        return Ok(SchemaState::DriftDetected {
            reason: format!(
                "database has {} applied migrations, exceeding the {} known journal migrations",
                applied_rows.len(),
                migrations.len()
            ),
        });
    }

    for (idx, (db_hash, db_created_at)) in applied_rows.iter().enumerate() {
        let expected = &migrations[idx];
        if *db_created_at != Some(expected.entry.when) {
            return Ok(SchemaState::DriftDetected {
                reason: format!(
                    "migration {idx} ({}): expected created_at {}, found {db_created_at:?}",
                    expected.entry.tag, expected.entry.when
                ),
            });
        }
        if db_hash != &expected.sha256_hex {
            return Ok(SchemaState::DriftDetected {
                reason: format!(
                    "migration {idx} ({}): expected hash {}, found {db_hash}",
                    expected.entry.tag, expected.sha256_hex
                ),
            });
        }
    }

    let applied = applied_rows.len();
    if applied == migrations.len() {
        Ok(SchemaState::UpToDate { applied })
    } else {
        Ok(SchemaState::NeedsMigrations {
            applied,
            pending: migrations.len() - applied,
        })
    }
}

async fn ensure_migrations_table(pool: &PgPool) -> Result<(), DbError> {
    sqlx::query(r#"CREATE SCHEMA IF NOT EXISTS "drizzle""#)
        .execute(pool)
        .await?;
    sqlx::query(
        r#"CREATE TABLE IF NOT EXISTS "drizzle"."__drizzle_migrations" (
            id SERIAL PRIMARY KEY,
            hash text NOT NULL,
            created_at bigint
        )"#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Applies pending journal migrations transactionally against PostgreSQL.
///
/// Inspects the database first and refuses `SchemaState::DriftDetected` with
/// `Err(DbError::SchemaDrift(_))` without creating any schema, table, or row
/// unless `allow_mismatch` is `true`.
pub async fn apply_migrations(
    pool: &PgPool,
    migrations: &[MigrationFile],
    allow_mismatch: bool,
) -> Result<usize, DbError> {
    let state = inspect_schema(pool, migrations).await?;

    let pending: Vec<&MigrationFile> = match state {
        SchemaState::Empty => migrations.iter().collect(),
        SchemaState::UpToDate { .. } => return Ok(0),
        SchemaState::NeedsMigrations { applied, .. } => migrations[applied..].iter().collect(),
        SchemaState::DriftDetected { reason } => {
            if !allow_mismatch {
                return Err(DbError::SchemaDrift(reason));
            }
            tracing::warn!(
                reason = %reason,
                "proceeding with pending migrations despite schema drift (allow_mismatch=true)"
            );
            ensure_migrations_table(pool).await?;
            let max_created_at: Option<i64> =
                sqlx::query_scalar(r#"SELECT MAX("created_at") FROM "drizzle"."__drizzle_migrations""#)
                    .fetch_one(pool)
                    .await?;
            migrations
                .iter()
                .filter(|m| match max_created_at {
                    None => true,
                    Some(ts) => m.entry.when > ts,
                })
                .collect()
        }
    };

    if pending.is_empty() {
        return Ok(0);
    }

    ensure_migrations_table(pool).await?;

    for migration in &pending {
        let mut tx = pool.begin().await?;
        for statement in split_statements(&migration.sql) {
            sqlx::raw_sql(statement).execute(&mut *tx).await?;
        }
        sqlx::query(
            r#"INSERT INTO "drizzle"."__drizzle_migrations" ("hash", "created_at") VALUES ($1, $2)"#,
        )
        .bind(&migration.sha256_hex)
        .bind(migration.entry.when)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    Ok(pending.len())
}
