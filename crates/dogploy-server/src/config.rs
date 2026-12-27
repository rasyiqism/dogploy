use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use dogploy_crypto::{resolve_secrets, ResolvedSecrets};
use dogploy_db::{DbConfig, DEFAULT_MAX_CONNECTIONS, DEFAULT_MIN_CONNECTIONS};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::net::TcpListener;

use crate::ServerError;

pub const DEFAULT_HOST: &str = "0.0.0.0";
pub const DEFAULT_PORT: u16 = 3000;
pub const DEFAULT_BASE_PATH: &str = "/etc/dokploy";
pub const DEFAULT_MIGRATIONS_DIR: &str = "migrations-upstream";

#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub base_path: PathBuf,
    pub database_url: String,
    pub migrations_dir: PathBuf,
    pub db_min_connections: u32,
    pub db_max_connections: u32,
    pub allow_legacy_decrypt: bool,
    pub allow_schema_mismatch: bool,
    pub secure_cookies: bool,
    pub trust_proxy: bool,
    pub public_url: Option<String>,
    pub secrets: ResolvedSecrets,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("base_path", &self.base_path)
            .field("database_url", &"[REDACTED]")
            .field("migrations_dir", &self.migrations_dir)
            .field("db_min_connections", &self.db_min_connections)
            .field("db_max_connections", &self.db_max_connections)
            .field("allow_legacy_decrypt", &self.allow_legacy_decrypt)
            .field("allow_schema_mismatch", &self.allow_schema_mismatch)
            .field("secure_cookies", &self.secure_cookies)
            .field("trust_proxy", &self.trust_proxy)
            .field("public_url", &self.public_url)
            .field("secrets", &self.secrets)
            .finish()
    }
}

impl ServerConfig {
    pub fn db_config(&self) -> DbConfig {
        DbConfig {
            database_url: self.database_url.clone(),
            min_connections: self.db_min_connections,
            max_connections: self.db_max_connections,
            allow_schema_mismatch: self.allow_schema_mismatch,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MigrateConfig {
    pub database_url: String,
    pub migrations_dir: PathBuf,
    pub db_min_connections: u32,
    pub db_max_connections: u32,
    pub allow_schema_mismatch: bool,
}

impl fmt::Debug for MigrateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrateConfig")
            .field("database_url", &"[REDACTED]")
            .field("migrations_dir", &self.migrations_dir)
            .field("db_min_connections", &self.db_min_connections)
            .field("db_max_connections", &self.db_max_connections)
            .field("allow_schema_mismatch", &self.allow_schema_mismatch)
            .finish()
    }
}

impl MigrateConfig {
    pub fn db_config(&self) -> DbConfig {
        DbConfig {
            database_url: self.database_url.clone(),
            min_connections: self.db_min_connections,
            max_connections: self.db_max_connections,
            allow_schema_mismatch: self.allow_schema_mismatch,
        }
    }
}

pub fn generate_secret_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Strips enclosing `[`/`]` only when wrapping a valid IPv6 literal so both
/// `::1` and `[::1]` bind cleanly via `SocketAddr::new`.
pub fn normalize_bind_host(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<Ipv6Addr>().is_ok() {
            return inner;
        }
    }
    trimmed
}

/// Binds a TCP listener handling IPv4, bare IPv6 (`::1`, `::`), bracketed IPv6
/// (`[::1]`, `[::]`), and hostnames.
pub async fn bind_listener(host: &str, port: u16) -> io::Result<TcpListener> {
    let normalized = normalize_bind_host(host);
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        TcpListener::bind(SocketAddr::new(ip, port)).await
    } else {
        TcpListener::bind((normalized, port)).await
    }
}

fn non_empty(lookup: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    lookup(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_bool_env(lookup: &impl Fn(&str) -> Option<String>, key: &str) -> Result<bool, ServerError> {
    let Some(raw) = non_empty(lookup, key) else {
        return Ok(false);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(ServerError::Config(format!(
            "invalid boolean value for {key} (expected true/false/1/0/yes/no)"
        ))),
    }
}

fn parse_u16_env(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u16,
) -> Result<u16, ServerError> {
    let Some(raw) = non_empty(lookup, key) else {
        return Ok(default);
    };
    raw.parse::<u16>()
        .map_err(|_| ServerError::Config(format!("invalid port value for {key}")))
}

fn parse_u32_env(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u32,
) -> Result<u32, ServerError> {
    let Some(raw) = non_empty(lookup, key) else {
        return Ok(default);
    };
    raw.parse::<u32>()
        .map_err(|_| ServerError::Config(format!("invalid integer value for {key}")))
}

pub fn parse_public_url(lookup: &impl Fn(&str) -> Option<String>) -> Result<Option<String>, ServerError> {
    let Some(raw) = non_empty(lookup, "PUBLIC_URL") else {
        return Ok(None);
    };
    let trimmed = raw.trim_end_matches('/');
    let has_bad_chars = trimmed.chars().any(|c| c.is_whitespace() || c.is_control());
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(after_scheme) = rest.filter(|_| !has_bad_chars) else {
        return Err(ServerError::Config(
            "PUBLIC_URL must be an http:// or https:// URL without whitespace".to_owned(),
        ));
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.contains('@') {
        return Err(ServerError::Config(
            "PUBLIC_URL must not contain userinfo (@)".to_owned(),
        ));
    }
    let parsed = authority.parse::<axum::http::uri::Authority>().ok();
    let valid_host = parsed.as_ref().is_some_and(|a| {
        let host = a.host();
        !host.is_empty()
            && a.as_str() == authority
            && (host.len() == authority.len() || a.port_u16().is_some())
            && if host.starts_with('[') || host.ends_with(']') {
                host.strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .is_some_and(|inner| inner.parse::<Ipv6Addr>().is_ok())
            } else {
                true
            }
    });
    if !valid_host {
        return Err(ServerError::Config(
            "PUBLIC_URL must include a valid host authority".to_owned(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn require_database_url(lookup: &impl Fn(&str) -> Option<String>) -> Result<String, ServerError> {
    non_empty(lookup, "DATABASE_URL")
        .ok_or_else(|| ServerError::Config("DATABASE_URL must be set to a PostgreSQL connection URL".to_owned()))
}

/// Resolves and validates configuration for `dogploy serve`.
///
/// Validates `BETTER_AUTH_SECRET` / `ENCRYPTION_KEY` first so missing or legacy
/// hardcoded secrets fail closed before connecting to PostgreSQL or binding a port.
pub fn load_serve_config(lookup: impl Fn(&str) -> Option<String>) -> Result<ServerConfig, ServerError> {
    let allow_legacy_decrypt = parse_bool_env(&lookup, "ALLOW_LEGACY_DECRYPT")?;
    let secrets = resolve_secrets(&lookup, allow_legacy_decrypt)?;

    let database_url = require_database_url(&lookup)?;
    let host = non_empty(&lookup, "HOST").unwrap_or_else(|| DEFAULT_HOST.to_owned());
    let port = parse_u16_env(&lookup, "PORT", DEFAULT_PORT)?;
    let base_path = non_empty(&lookup, "BASE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BASE_PATH));
    let migrations_dir = non_empty(&lookup, "MIGRATIONS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_MIGRATIONS_DIR));
    let db_min_connections = parse_u32_env(&lookup, "DB_MIN_CONNECTIONS", DEFAULT_MIN_CONNECTIONS)?;
    let db_max_connections = parse_u32_env(&lookup, "DB_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS)?;
    let allow_schema_mismatch = parse_bool_env(&lookup, "ALLOW_SCHEMA_MISMATCH")?;
    let secure_cookies = parse_bool_env(&lookup, "SECURE_COOKIES")?;
    let trust_proxy = parse_bool_env(&lookup, "TRUST_PROXY")?;
    let public_url = parse_public_url(&lookup)?;

    let cfg = ServerConfig {
        host,
        port,
        base_path,
        database_url,
        migrations_dir,
        db_min_connections,
        db_max_connections,
        allow_legacy_decrypt,
        allow_schema_mismatch,
        secure_cookies,
        trust_proxy,
        public_url,
        secrets,
    };
    cfg.db_config().validate()?;
    Ok(cfg)
}

pub fn load_migrate_config(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<MigrateConfig, ServerError> {
    let database_url = require_database_url(&lookup)?;
    let migrations_dir = non_empty(&lookup, "MIGRATIONS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_MIGRATIONS_DIR));
    let db_min_connections = parse_u32_env(&lookup, "DB_MIN_CONNECTIONS", DEFAULT_MIN_CONNECTIONS)?;
    let db_max_connections = parse_u32_env(&lookup, "DB_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS)?;
    let allow_schema_mismatch = parse_bool_env(&lookup, "ALLOW_SCHEMA_MISMATCH")?;

    let cfg = MigrateConfig {
        database_url,
        migrations_dir,
        db_min_connections,
        db_max_connections,
        allow_schema_mismatch,
    };
    cfg.db_config().validate()?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup_url(val: &'static str) -> impl Fn(&str) -> Option<String> {
        move |key| (key == "PUBLIC_URL").then(|| val.to_owned())
    }

    #[test]
    fn parse_public_url_rejects_hostless_and_invalid_authorities() {
        for bad in [
            "http://",
            "https://",
            "http:///path",
            "https:///path",
            "http://?query=1",
            "http://#frag",
            "http://:3000",
            "http://example.com:",
            "http://example.com:99999",
            "http://user@example.com",
            "http://[::not-ip]:3000",
            "ftp://example.com",
            "http://bad host",
        ] {
            assert!(
                parse_public_url(&lookup_url(bad)).is_err(),
                "expected PUBLIC_URL {bad:?} to be rejected"
            );
        }

        assert_eq!(
            parse_public_url(&lookup_url("http://localhost:3000")).unwrap(),
            Some("http://localhost:3000".to_owned())
        );
        assert_eq!(
            parse_public_url(&lookup_url("https://panel.example.com/")).unwrap(),
            Some("https://panel.example.com".to_owned())
        );
        assert_eq!(
            parse_public_url(&lookup_url("http://[::1]:3000/app/")).unwrap(),
            Some("http://[::1]:3000/app".to_owned())
        );
        assert_eq!(parse_public_url(&|_| None).unwrap(), None);
    }
}
