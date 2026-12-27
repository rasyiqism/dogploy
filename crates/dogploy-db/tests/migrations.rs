use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dogploy_db::{
    apply_migrations, connect_pool, inspect_schema, load_journal_migrations, split_statements,
    DbConfig, DbError, SchemaState,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

fn upstream_migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream")
}

struct TempDb {
    admin_url: String,
    db_name: String,
    db_url: String,
    pool: PgPool,
}

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

fn replace_database_in_url(base_url: &str, db_name: &str) -> String {
    let (without_query, query) = match base_url.split_once('?') {
        Some((prefix, q)) => (prefix, Some(q)),
        None => (base_url, None),
    };
    let Some((authority_and_scheme, _current_db)) = without_query.rsplit_once('/') else {
        panic!("TEST_DATABASE_URL must contain a database path: {base_url}");
    };
    match query {
        Some(q) => format!("{authority_and_scheme}/{db_name}?{q}"),
        None => format!("{authority_and_scheme}/{db_name}"),
    }
}

async fn setup_temp_db() -> Option<TempDb> {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipping Postgres integration test: TEST_DATABASE_URL is not set");
        return None;
    };

    let admin_pool = connect_pool(&DbConfig {
        database_url: admin_url.clone(),
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect to TEST_DATABASE_URL");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let seq = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let db_name = format!("dogploy_test_{}_{}_{}", std::process::id(), nanos, seq);

    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create temporary test database");
    admin_pool.close().await;

    let db_url = replace_database_in_url(&admin_url, &db_name);
    let pool = connect_pool(&DbConfig {
        database_url: db_url.clone(),
        min_connections: 1,
        max_connections: 4,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect to temporary test database");

    Some(TempDb {
        admin_url,
        db_name,
        db_url,
        pool,
    })
}

async fn teardown_temp_db(temp: TempDb) {
    temp.pool.close().await;
    let admin_pool = connect_pool(&DbConfig {
        database_url: temp.admin_url,
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("reconnect admin pool for cleanup");

    sqlx::query(&format!(
        r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
        temp.db_name
    ))
    .execute(&admin_pool)
    .await
    .expect("drop temporary test database");
    admin_pool.close().await;
}

#[test]
fn test_db_config_defaults_min_2_max_10() {
    let cfg = DbConfig::default();
    assert_eq!(cfg.min_connections, 2);
    assert_eq!(cfg.max_connections, 10);
    assert!(!cfg.allow_schema_mismatch);
    assert!(cfg.database_url.is_empty());

    assert!(matches!(cfg.validate(), Err(DbError::InvalidConfig(_))));

    let zero_max = DbConfig {
        database_url: "postgres://localhost/dogploy".to_string(),
        min_connections: 0,
        max_connections: 0,
        allow_schema_mismatch: false,
    };
    assert!(matches!(zero_max.validate(), Err(DbError::InvalidConfig(_))));

    let inverted = DbConfig {
        database_url: "postgres://localhost/dogploy".to_string(),
        min_connections: 11,
        max_connections: 10,
        allow_schema_mismatch: false,
    };
    assert!(matches!(inverted.validate(), Err(DbError::InvalidConfig(_))));

    let valid = DbConfig::new("postgres://localhost/dogploy");
    assert_eq!(valid.min_connections, 2);
    assert_eq!(valid.max_connections, 10);
    assert!(!valid.allow_schema_mismatch);
    assert!(valid.validate().is_ok());

    let secret_cfg = DbConfig::new("postgres://admin:super-secret-pw@db.internal:5432/dogploy");
    let dbg = format!("{secret_cfg:?}");
    assert!(!dbg.contains("super-secret-pw"), "DbConfig Debug leaked password: {dbg}");
    assert!(!dbg.contains("postgres://"), "DbConfig Debug leaked database_url: {dbg}");
    assert!(dbg.contains("[REDACTED]"), "DbConfig Debug missing redaction: {dbg}");
    assert!(dbg.contains("min_connections"));
    assert!(dbg.contains("max_connections"));
    assert!(dbg.contains("allow_schema_mismatch"));
}

#[test]
fn test_load_journal_migrations_reads_229_entries_and_ignores_unjournaled_sql() {
    let dir = upstream_migrations_dir();
    let migrations = load_journal_migrations(&dir).expect("load upstream journal migrations");

    assert_eq!(migrations.len(), 229);
    assert!(
        migrations
            .iter()
            .all(|m| m.entry.tag != "0130_abandoned_dagger"),
        "unjournaled 0130_abandoned_dagger.sql must be ignored"
    );

    assert_eq!(migrations[0].entry.idx, 0);
    assert_eq!(migrations[0].entry.tag, "0000_reflective_puck");
    assert_eq!(migrations[0].entry.when, 1713262741218);

    assert_eq!(migrations[228].entry.idx, 228);
    assert_eq!(migrations[228].entry.tag, "0228_vault_onepassword");
    assert_eq!(migrations[228].entry.when, 1798194426675);

    let raw_0000 = fs::read(dir.join("0000_reflective_puck.sql")).expect("read 0000 sql");
    let expected_hash = hex::encode(Sha256::digest(&raw_0000));
    assert_eq!(migrations[0].sha256_hex, expected_hash);
    assert_eq!(migrations[0].sha256_hex.len(), 64);
    assert_eq!(
        migrations[0].sha256_hex,
        migrations[0].sha256_hex.to_ascii_lowercase()
    );
}

#[test]
fn test_split_statement_breakpoint_handles_multiple_statements() {
    let sql = "\
CREATE TABLE \"a\" (id int);--> statement-breakpoint\n\
\n\n\n--> statement-breakpoint\n\
ALTER TABLE \"a\" ADD COLUMN name text;--> statement-breakpoint\n\
   \n\
";
    let statements = split_statements(sql);
    assert_eq!(
        statements,
        vec![
            "CREATE TABLE \"a\" (id int);",
            "ALTER TABLE \"a\" ADD COLUMN name text;",
        ]
    );

    let single = split_statements("SELECT 1;");
    assert_eq!(single, vec!["SELECT 1;"]);

    let empty = split_statements("  \n--> statement-breakpoint\n  ");
    assert!(empty.is_empty());
}

#[tokio::test]
async fn test_inspect_empty_db_bootstraps_all_229_migrations_idempotently() {
    let Some(temp) = setup_temp_db().await else {
        return;
    };
    let _db_url = &temp.db_url;
    let migrations = load_journal_migrations(&upstream_migrations_dir()).expect("load migrations");

    let initial = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect empty schema");
    assert_eq!(initial, SchemaState::Empty);

    let ledger_exists: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('drizzle.__drizzle_migrations')::text")
            .fetch_one(&temp.pool)
            .await
            .expect("check ledger table");
    assert!(
        ledger_exists.is_none(),
        "inspect_schema must not create drizzle.__drizzle_migrations"
    );

    let applied_first = apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect("apply all 229 migrations");
    assert_eq!(applied_first, 229);

    let after_first = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect after bootstrap");
    assert_eq!(after_first, SchemaState::UpToDate { applied: 229 });

    let applied_second = apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect("second apply is idempotent no-op");
    assert_eq!(applied_second, 0);

    let count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "drizzle"."__drizzle_migrations""#)
        .fetch_one(&temp.pool)
        .await
        .expect("count applied rows");
    assert_eq!(count, 229);

    let user_table: Option<String> =
        sqlx::query_scalar(r#"SELECT to_regclass('public."user"')::text"#)
            .fetch_one(&temp.pool)
            .await
            .expect("check public.user table");
    assert!(user_table.is_some(), "public.user must exist after 229 migrations");

    let rows: Vec<(String, i64)> = sqlx::query_as(
        r#"SELECT hash, created_at FROM "drizzle"."__drizzle_migrations" ORDER BY id ASC"#,
    )
    .fetch_all(&temp.pool)
    .await
    .expect("read migration rows");
    assert_eq!(rows[0], (migrations[0].sha256_hex.clone(), migrations[0].entry.when));
    assert_eq!(
        rows[228],
        (migrations[228].sha256_hex.clone(), migrations[228].entry.when)
    );

    teardown_temp_db(temp).await;
}

#[tokio::test]
async fn test_inspect_detects_unknown_newer_migration_without_mutation() {
    let Some(temp) = setup_temp_db().await else {
        return;
    };
    let migrations = load_journal_migrations(&upstream_migrations_dir()).expect("load migrations");

    apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect("bootstrap 229 migrations");

    sqlx::query(
        r#"INSERT INTO "drizzle"."__drizzle_migrations" ("hash", "created_at") VALUES ($1, $2)"#,
    )
    .bind("deadbeef_unknown_future_migration")
    .bind(9_999_999_999_999_i64)
    .execute(&temp.pool)
    .await
    .expect("insert fake newer migration");

    let state = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect drifted schema");
    assert!(
        matches!(state, SchemaState::DriftDetected { .. }),
        "expected DriftDetected, got {state:?}"
    );

    let err = apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect_err("refuse to migrate drifted schema");
    assert!(
        matches!(err, DbError::SchemaDrift(_)),
        "expected DbError::SchemaDrift, got {err:?}"
    );

    let count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "drizzle"."__drizzle_migrations""#)
        .fetch_one(&temp.pool)
        .await
        .expect("count applied rows after refusal");
    assert_eq!(count, 230, "row count must remain unchanged");

    teardown_temp_db(temp).await;
}

#[tokio::test]
async fn test_inspect_detects_mismatched_hash_without_mutation() {
    let Some(temp) = setup_temp_db().await else {
        return;
    };
    let migrations = load_journal_migrations(&upstream_migrations_dir()).expect("load migrations");

    let applied = apply_migrations(&temp.pool, &migrations[..2], false)
        .await
        .expect("apply first 2 migrations");
    assert_eq!(applied, 2);

    let pending_state = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect partial schema");
    assert_eq!(
        pending_state,
        SchemaState::NeedsMigrations {
            applied: 2,
            pending: 227,
        }
    );

    let bad_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    sqlx::query(
        r#"UPDATE "drizzle"."__drizzle_migrations" SET "hash" = $1 WHERE "created_at" = $2"#,
    )
    .bind(bad_hash)
    .bind(migrations[1].entry.when)
    .execute(&temp.pool)
    .await
    .expect("corrupt migration hash");

    let state = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect hash-mismatched schema");
    assert!(
        matches!(state, SchemaState::DriftDetected { .. }),
        "expected DriftDetected, got {state:?}"
    );

    let err = apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect_err("refuse to migrate hash-mismatched schema");
    assert!(
        matches!(err, DbError::SchemaDrift(_)),
        "expected DbError::SchemaDrift, got {err:?}"
    );

    let count: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "drizzle"."__drizzle_migrations""#)
        .fetch_one(&temp.pool)
        .await
        .expect("count applied rows after refusal");
    assert_eq!(count, 2, "row count must remain unchanged");

    let stored_hash: String = sqlx::query_scalar(
        r#"SELECT "hash" FROM "drizzle"."__drizzle_migrations" WHERE "created_at" = $1"#,
    )
    .bind(migrations[1].entry.when)
    .fetch_one(&temp.pool)
    .await
    .expect("read corrupted hash");
    assert_eq!(stored_hash, bad_hash, "stored hash must remain untouched");

    teardown_temp_db(temp).await;
}

#[tokio::test]
async fn test_inspect_detects_existing_user_table_without_journal_no_mutation() {
    let Some(temp) = setup_temp_db().await else {
        return;
    };
    let migrations = load_journal_migrations(&upstream_migrations_dir()).expect("load migrations");

    sqlx::query(r#"CREATE TABLE "public"."user" (id text PRIMARY KEY)"#)
        .execute(&temp.pool)
        .await
        .expect("create orphan public.user table");

    let state = inspect_schema(&temp.pool, &migrations)
        .await
        .expect("inspect orphan schema");
    assert!(
        matches!(state, SchemaState::DriftDetected { .. }),
        "expected DriftDetected, got {state:?}"
    );

    let err = apply_migrations(&temp.pool, &migrations, false)
        .await
        .expect_err("refuse to overwrite orphan public.user schema");
    assert!(
        matches!(err, DbError::SchemaDrift(_)),
        "expected DbError::SchemaDrift, got {err:?}"
    );

    let ledger_exists: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('drizzle.__drizzle_migrations')::text")
            .fetch_one(&temp.pool)
            .await
            .expect("check ledger table");
    assert!(
        ledger_exists.is_none(),
        "apply_migrations must not create drizzle.__drizzle_migrations when refusing drift"
    );

    teardown_temp_db(temp).await;
}
