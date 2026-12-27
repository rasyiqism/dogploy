use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_CERT_RESOLVER: &str = "letsencrypt";
pub const REDIRECT_TO_HTTPS_MIDDLEWARE: &str = "redirect-to-https";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateType {
    LetsEncrypt,
    None,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    pub host: String,
    pub path: Option<String>,
    pub internal_path: Option<String>,
    pub strip_path: bool,
    pub port: u16,
    pub https: bool,
    pub certificate_type: CertificateType,
    pub custom_cert_resolver: Option<String>,
    pub service_name: String,
    pub middlewares: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectSpec {
    pub id: String,
    pub regex: String,
    pub replacement: String,
    pub permanent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicAuthSpec {
    pub id: String,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSpec {
    pub cert_file: String,
    pub key_file: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TraefikError {
    #[error("invalid app name: {0}")]
    InvalidAppName(String),
    #[error("invalid host: {0}")]
    InvalidHost(String),
    #[error("invalid service name: {0}")]
    InvalidServiceName(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid port: {0}")]
    InvalidPort(u16),
    #[error("invalid certificate resolver: {0}")]
    InvalidCertResolver(String),
    #[error("invalid middleware identifier: {0}")]
    InvalidMiddlewareName(String),
    #[error("invalid redirect specification: {0}")]
    InvalidRedirect(String),
    #[error("invalid basic auth specification: {0}")]
    InvalidBasicAuth(String),
    #[error("invalid certificate path: {0}")]
    InvalidCertificatePath(String),
    #[error("failed to serialize traefik YAML: {0}")]
    YamlSerialize(String),
}

#[derive(Debug, Serialize)]
pub(crate) struct AppFileConfig {
    pub(crate) http: AppHttpConfig,
}

#[derive(Debug, Serialize)]
pub(crate) struct AppHttpConfig {
    pub(crate) routers: BTreeMap<String, HttpRouter>,
    pub(crate) services: BTreeMap<String, HttpService>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) middlewares: BTreeMap<String, HttpMiddleware>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MiddlewaresFileConfig {
    pub(crate) http: MiddlewaresHttpConfig,
}

#[derive(Debug, Serialize)]
pub(crate) struct MiddlewaresHttpConfig {
    pub(crate) middlewares: BTreeMap<String, HttpMiddleware>,
}

#[derive(Debug, Serialize)]
pub(crate) struct HttpRouter {
    pub(crate) rule: String,
    pub(crate) service: String,
    #[serde(rename = "entryPoints")]
    pub(crate) entry_points: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) middlewares: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tls: Option<RouterTls>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RouterTls {
    #[serde(rename = "certResolver")]
    pub(crate) cert_resolver: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct HttpService {
    #[serde(rename = "loadBalancer")]
    pub(crate) load_balancer: LoadBalancerService,
}

#[derive(Debug, Serialize)]
pub(crate) struct LoadBalancerService {
    pub(crate) servers: Vec<ServerUrl>,
    #[serde(rename = "passHostHeader")]
    pub(crate) pass_host_header: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct ServerUrl {
    pub(crate) url: String,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct HttpMiddleware {
    #[serde(rename = "addPrefix", skip_serializing_if = "Option::is_none")]
    pub(crate) add_prefix: Option<AddPrefixMiddleware>,
    #[serde(rename = "stripPrefix", skip_serializing_if = "Option::is_none")]
    pub(crate) strip_prefix: Option<StripPrefixMiddleware>,
    #[serde(rename = "redirectRegex", skip_serializing_if = "Option::is_none")]
    pub(crate) redirect_regex: Option<RedirectRegexMiddleware>,
    #[serde(rename = "basicAuth", skip_serializing_if = "Option::is_none")]
    pub(crate) basic_auth: Option<BasicAuthMiddleware>,
}

impl HttpMiddleware {
    pub(crate) fn add_prefix(prefix: String) -> Self {
        Self {
            add_prefix: Some(AddPrefixMiddleware { prefix }),
            ..Self::default()
        }
    }

    pub(crate) fn strip_prefix(prefixes: Vec<String>) -> Self {
        Self {
            strip_prefix: Some(StripPrefixMiddleware { prefixes }),
            ..Self::default()
        }
    }

    pub(crate) fn redirect_regex(regex: String, replacement: String, permanent: bool) -> Self {
        Self {
            redirect_regex: Some(RedirectRegexMiddleware {
                regex,
                replacement,
                permanent,
            }),
            ..Self::default()
        }
    }

    pub(crate) fn basic_auth(users: Vec<String>) -> Self {
        Self {
            basic_auth: Some(BasicAuthMiddleware {
                remove_header: true,
                users,
            }),
            ..Self::default()
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct AddPrefixMiddleware {
    pub(crate) prefix: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct StripPrefixMiddleware {
    pub(crate) prefixes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RedirectRegexMiddleware {
    pub(crate) regex: String,
    pub(crate) replacement: String,
    pub(crate) permanent: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct BasicAuthMiddleware {
    #[serde(rename = "removeHeader")]
    pub(crate) remove_header: bool,
    pub(crate) users: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CertificatesFileConfig {
    pub(crate) tls: TlsCertificatesSection,
}

#[derive(Debug, Serialize)]
pub(crate) struct TlsCertificatesSection {
    pub(crate) certificates: Vec<TlsCertificate>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TlsCertificate {
    #[serde(rename = "certFile")]
    pub(crate) cert_file: String,
    #[serde(rename = "keyFile")]
    pub(crate) key_file: String,
}

pub(crate) fn is_valid_ident(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && !value.starts_with('-')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn validate_host(host: &str) -> Result<(), TraefikError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(TraefikError::InvalidHost(host.to_string()));
    }

    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(TraefikError::InvalidHost(host.to_string()));
        }
    }

    Ok(())
}

pub(crate) fn validate_path(path: &str) -> Result<(), TraefikError> {
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-'))
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(TraefikError::InvalidPath(path.to_string()));
    }

    Ok(())
}

pub(crate) fn validate_port(port: u16) -> Result<(), TraefikError> {
    if port == 0 {
        return Err(TraefikError::InvalidPort(port));
    }
    Ok(())
}

pub(crate) fn validate_middleware_ref(name: &str) -> Result<(), TraefikError> {
    let valid_chars = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'));
    let valid_provider = match name.split_once('@') {
        None => true,
        Some((mw, provider)) => {
            !mw.is_empty() && !provider.is_empty() && !provider.contains('@')
        }
    };
    if name.is_empty()
        || name.len() > 192
        || name.starts_with('.')
        || name.starts_with('-')
        || name.contains("..")
        || !valid_chars
        || !valid_provider
    {
        return Err(TraefikError::InvalidMiddlewareName(name.to_string()));
    }
    Ok(())
}

pub(crate) fn validate_redirect(spec: &RedirectSpec) -> Result<(), TraefikError> {
    if !is_valid_ident(&spec.id) {
        return Err(TraefikError::InvalidRedirect(format!(
            "invalid redirect id: {}",
            spec.id
        )));
    }
    if spec.regex.is_empty() || spec.regex.chars().any(char::is_control) {
        return Err(TraefikError::InvalidRedirect(
            "regex must be non-empty and free of control characters".to_string(),
        ));
    }
    if spec.replacement.is_empty() || spec.replacement.chars().any(char::is_control) {
        return Err(TraefikError::InvalidRedirect(
            "replacement must be non-empty and free of control characters".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_basic_auth(spec: &BasicAuthSpec) -> Result<(), TraefikError> {
    if !is_valid_ident(&spec.id) {
        return Err(TraefikError::InvalidBasicAuth(format!(
            "invalid basic auth id: {}",
            spec.id
        )));
    }
    if spec.users.is_empty() {
        return Err(TraefikError::InvalidBasicAuth(
            "users list must not be empty".to_string(),
        ));
    }
    for entry in &spec.users {
        if entry.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(TraefikError::InvalidBasicAuth(
                "user entry must not contain control characters or whitespace".to_string(),
            ));
        }
        let Some((user, hash)) = entry.split_once(':') else {
            return Err(TraefikError::InvalidBasicAuth(
                "user entry must use username:hash format".to_string(),
            ));
        };
        if user.is_empty() || hash.is_empty() {
            return Err(TraefikError::InvalidBasicAuth(
                "username and hash must be non-empty".to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_cert_path(path: &str) -> Result<(), TraefikError> {
    if path.trim().is_empty()
        || path.chars().any(char::is_control)
        || path.split('/').any(|seg| seg == "..")
        || path.split('\\').any(|seg| seg == "..")
    {
        return Err(TraefikError::InvalidCertificatePath(path.to_string()));
    }
    Ok(())
}

pub(crate) fn to_yaml<T: Serialize>(value: &T) -> Result<String, TraefikError> {
    serde_yaml_ng::to_string(value).map_err(|err| TraefikError::YamlSerialize(err.to_string()))
}
