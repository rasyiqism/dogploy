use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use dogploy_auth::AuthState;
use dogploy_crypto::{CryptoError, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, DockerClient, SshPool, SshPoolConfig};
use dogploy_server::{
    bind_listener, build_app, build_trpc_router, generate_secret_hex, load_migrate_config,
    load_serve_config, AppServices, AppState, ServerError,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "dogploy",
    version,
    about = "Dokploy-compatible Rust control plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP server (default subcommand)
    Serve(ServeArgs),
    /// Run upstream Drizzle SQL migrations and exit
    Migrate(MigrateArgs),
    /// Print a fresh 32-byte cryptographically random hex secret
    InitSecret,
}

#[derive(Args, Default)]
struct ServeArgs {
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    base_path: Option<String>,
    #[arg(long)]
    database_url: Option<String>,
    #[arg(long)]
    migrations_dir: Option<String>,
    #[arg(long)]
    public_url: Option<String>,
    #[arg(long)]
    db_min_connections: Option<u32>,
    #[arg(long)]
    db_max_connections: Option<u32>,
    #[arg(long, default_value_t = false)]
    allow_legacy_decrypt: bool,
    #[arg(long, default_value_t = false)]
    allow_schema_mismatch: bool,
    #[arg(long, default_value_t = false)]
    secure_cookies: bool,
    #[arg(long, default_value_t = false)]
    trust_proxy: bool,
}

#[derive(Args, Default)]
struct MigrateArgs {
    #[arg(long)]
    database_url: Option<String>,
    #[arg(long)]
    migrations_dir: Option<String>,
    #[arg(long)]
    db_min_connections: Option<u32>,
    #[arg(long)]
    db_max_connections: Option<u32>,
    #[arg(long, default_value_t = false)]
    allow_schema_mismatch: bool,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn env_with_serve_overrides(args: &ServeArgs, key: &str) -> Option<String> {
    let override_val = match key {
        "HOST" => args.host.clone(),
        "PORT" => args.port.map(|v| v.to_string()),
        "BASE_PATH" => args.base_path.clone(),
        "DATABASE_URL" => args.database_url.clone(),
        "MIGRATIONS_DIR" => args.migrations_dir.clone(),
        "PUBLIC_URL" => args.public_url.clone(),
        "DB_MIN_CONNECTIONS" => args.db_min_connections.map(|v| v.to_string()),
        "DB_MAX_CONNECTIONS" => args.db_max_connections.map(|v| v.to_string()),
        "ALLOW_LEGACY_DECRYPT" => args.allow_legacy_decrypt.then(|| "true".to_owned()),
        "ALLOW_SCHEMA_MISMATCH" => args.allow_schema_mismatch.then(|| "true".to_owned()),
        "SECURE_COOKIES" => args.secure_cookies.then(|| "true".to_owned()),
        "TRUST_PROXY" => args.trust_proxy.then(|| "true".to_owned()),
        _ => None,
    };
    override_val.or_else(|| std::env::var(key).ok())
}

fn env_with_migrate_overrides(args: &MigrateArgs, key: &str) -> Option<String> {
    let override_val = match key {
        "DATABASE_URL" => args.database_url.clone(),
        "MIGRATIONS_DIR" => args.migrations_dir.clone(),
        "DB_MIN_CONNECTIONS" => args.db_min_connections.map(|v| v.to_string()),
        "DB_MAX_CONNECTIONS" => args.db_max_connections.map(|v| v.to_string()),
        "ALLOW_SCHEMA_MISMATCH" => args.allow_schema_mismatch.then(|| "true".to_owned()),
        _ => None,
    };
    override_val.or_else(|| std::env::var(key).ok())
}

async fn run_serve(args: ServeArgs) -> Result<(), ServerError> {
    let cfg = load_serve_config(|key| env_with_serve_overrides(&args, key))?;

    let backup_key_path = cfg.base_path.join("encryption.key");
    let cipher = FieldCipher::new(&cfg.secrets, Some(&backup_key_path))?;

    let migrations = load_journal_migrations(&cfg.migrations_dir)?;
    let pool = connect_pool(&cfg.db_config()).await?;
    let applied = apply_migrations(&pool, &migrations, cfg.allow_schema_mismatch).await?;

    match dogploy_queue::cancel_stale_deployments(&pool).await {
        Ok(cancelled) if cancelled > 0 => {
            tracing::warn!(cancelled, "marked stale running deployments as error on startup");
        }
        Ok(_) => {}
        Err(err) => {
            tracing::error!(error = %err, "failed to recover stale deployments on startup");
        }
    }

    let auth = Arc::new(
        AuthState::new(
            pool.clone(),
            cfg.secrets.better_auth_secret.clone(),
            cfg.secure_cookies,
        )?
        .with_trust_proxy(cfg.trust_proxy),
    );
    let ssh = SshPool::new(SshPoolConfig::default());
    let docker = match DockerClient::connect_local() {
        Ok(client) => Some(client),
        Err(err) => {
            tracing::warn!(error = %err, "local Docker client unavailable");
            None
        }
    };
    let deployer_cipher = FieldCipher::new(&cfg.secrets, Some(&backup_key_path))?;
    let paths = BasePaths::new(cfg.base_path.clone());
    let deployer_deps = dogploy_server::deployer::DeployerDeps::new(
        pool.clone(),
        deployer_cipher,
        ssh.clone(),
        docker.clone(),
        paths.clone(),
    );
    let queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        dogploy_server::deployer::make_processor(deployer_deps),
    );
    let services = Arc::new(AppServices::new(
        pool,
        cipher,
        ssh,
        docker,
        queue,
        auth,
        paths,
        cfg.trust_proxy,
    ));
    let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));

    let listener = bind_listener(&cfg.host, cfg.port).await?;
    let local_addr = listener.local_addr()?;

    let state = AppState::new(
        services,
        trpc,
        cfg.public_url.clone(),
        cfg.host.clone(),
        local_addr.port(),
    );
    let app = build_app(state);

    tracing::info!(
        addr = %local_addr,
        base_path = %cfg.base_path.display(),
        migrations_applied = applied,
        allow_legacy_decrypt = cfg.allow_legacy_decrypt,
        allow_schema_mismatch = cfg.allow_schema_mismatch,
        trust_proxy = cfg.trust_proxy,
        "dogploy server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    tracing::info!("dogploy server stopped cleanly");
    Ok(())
}

async fn run_migrate(args: MigrateArgs) -> Result<(), ServerError> {
    let cfg = load_migrate_config(|key| env_with_migrate_overrides(&args, key))?;
    let migrations = load_journal_migrations(&cfg.migrations_dir)?;
    let pool = connect_pool(&cfg.db_config()).await?;
    let applied = apply_migrations(&pool, &migrations, cfg.allow_schema_mismatch).await?;
    tracing::info!(
        migrations_applied = applied,
        total_known = migrations.len(),
        "database migrations complete"
    );
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install SIGINT handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}

fn report_error(err: &ServerError) {
    match err {
        ServerError::Crypto(CryptoError::InsecureOrMissingAuthSecret) => {
            eprintln!(
                "error: {err}\nGenerate a new secret with `dogploy init-secret` and set BETTER_AUTH_SECRET (or BETTER_AUTH_SECRET_FILE)."
            );
        }
        _ => {
            eprintln!("error: {err}");
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Some(Command::InitSecret) => {
            println!("{}", generate_secret_hex());
            ExitCode::SUCCESS
        }
        Some(Command::Migrate(args)) => {
            init_tracing();
            match run_migrate(args).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    report_error(&err);
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Serve(args)) => {
            init_tracing();
            match run_serve(args).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    report_error(&err);
                    ExitCode::FAILURE
                }
            }
        }
        None => {
            init_tracing();
            match run_serve(ServeArgs::default()).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    report_error(&err);
                    ExitCode::FAILURE
                }
            }
        }
    }
}
