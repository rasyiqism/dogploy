use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use dogploy_auth::{resolve_session, AuthSession};
use dogploy_trpc::{TrpcContext, TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Serialize;
use serde_json::json;

use crate::api::AppServices;

const MAX_TRPC_BODY_BYTES: usize = 10 * 1024 * 1024;
const APP_NAME: &str = "Dokploy";
const APP_DESCRIPTION: &str = "The Open Source alternative to Netlify, Vercel, Heroku.";

#[derive(Clone)]
pub struct AppState {
    pub services: Arc<AppServices>,
    pub trpc: Arc<TrpcRouter>,
    pub public_url: Option<String>,
    pub default_host: String,
    pub port: u16,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("services", &self.services)
            .field("trpc_procedures", &self.trpc.registered_paths().len())
            .field("public_url", &self.public_url)
            .field("default_host", &self.default_host)
            .field("port", &self.port)
            .finish()
    }
}

impl AppState {
    pub fn new(
        services: Arc<AppServices>,
        trpc: Arc<TrpcRouter>,
        public_url: Option<String>,
        default_host: String,
        port: u16,
    ) -> Self {
        Self {
            services,
            trpc,
            public_url,
            default_host,
            port,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DocumentProps {
    app_name: &'static str,
    app_description: &'static str,
    og_image_url: Option<&'static str>,
    favicon_href: Option<&'static str>,
    favicon_light_href: Option<&'static str>,
    custom_css: Option<&'static str>,
    base_url: String,
}

pub(crate) fn first_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn is_safe_host(host: &str) -> bool {
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return false;
    }

    let Ok(authority) = host.parse::<Authority>() else {
        return false;
    };
    if authority.as_str() != host {
        return false;
    }

    let host_part = authority.host();
    if host_part.is_empty() {
        return false;
    }
    if host_part.starts_with('[') || host_part.ends_with(']') {
        let Some(inner) = host_part.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return false;
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return false;
        }
    }

    host_part.len() == host.len() || authority.port_u16().is_some()
}

fn derive_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(ref url) = state.public_url {
        return url.clone();
    }

    let trust_proxy = state.services.trust_proxy;
    let proto = if trust_proxy {
        match first_header_value(headers, "x-forwarded-proto")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("https") => "https",
            _ => "http",
        }
    } else {
        "http"
    };

    let candidate_host = if trust_proxy {
        first_header_value(headers, "x-forwarded-host")
            .or_else(|| first_header_value(headers, "host"))
    } else {
        first_header_value(headers, "host")
    };

    if let Some(host) = candidate_host.filter(|h| is_safe_host(h)) {
        return format!("{proto}://{host}");
    }

    let fallback_host = match state.default_host.as_str() {
        "0.0.0.0" | "::" | "[::]" | "" => "localhost".to_owned(),
        other if other.contains(':') && !other.starts_with('[') => format!("[{other}]"),
        other => other.to_owned(),
    };
    format!("{proto}://{fallback_host}:{}", state.port)
}

fn auth_session_to_json(session: &AuthSession) -> serde_json::Value {
    json!({
        "sessionId": session.session_id,
        "userId": session.user_id,
        "email": session.email,
        "name": session.name,
        "role": session.role,
        "activeOrganizationId": session.active_organization_id,
        "twoFactorEnabled": session.two_factor_enabled,
        "expiresAt": session.expires_at.to_rfc3339(),
    })
}

pub(crate) fn extract_client_ip(
    headers: &HeaderMap,
    connect_addr: Option<SocketAddr>,
    trust_proxy: bool,
) -> Option<String> {
    if trust_proxy {
        first_header_value(headers, "x-forwarded-for")
            .or_else(|| first_header_value(headers, "x-real-ip"))
            .map(str::to_owned)
            .or_else(|| connect_addr.map(|addr| addr.ip().to_string()))
    } else {
        connect_addr.map(|addr| addr.ip().to_string())
    }
}

pub async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "ok": true })))
}

pub async fn document_props(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let props = DocumentProps {
        app_name: APP_NAME,
        app_description: APP_DESCRIPTION,
        og_image_url: None,
        favicon_href: None,
        favicon_light_href: None,
        custom_css: None,
        base_url: derive_base_url(&state, &headers),
    };
    (StatusCode::OK, Json(props))
}

pub async fn trpc_handler(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let method = parts.method;
    let query = parts.uri.query().unwrap_or("").to_owned();
    let connect_addr = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);

    let session = match resolve_session(&state.services.auth, &headers).await {
        Ok(session) => session.as_ref().map(auth_session_to_json),
        Err(err) => {
            tracing::error!(error = %err, "failed to resolve session for tRPC request");
            let trpc_err = TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Authentication backend error",
            );
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(trpc_err.to_wire_json()))
                .into_response();
        }
    };

    let body_bytes = match to_bytes(body, MAX_TRPC_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let trpc_err = if err.to_string().contains("length limit") {
                TrpcError::new(TrpcErrorCode::PayloadTooLarge, "Request body too large")
            } else {
                TrpcError::new(TrpcErrorCode::BadRequest, "Invalid request body")
            }
            .with_path(path);
            return (trpc_err.code.axum_status(), Json(trpc_err.to_wire_json())).into_response();
        }
    };

    let client_ip = extract_client_ip(&headers, connect_addr, state.services.trust_proxy);
    let ctx = TrpcContext {
        session,
        request_headers: headers,
        client_ip,
    };

    let (status, resp_headers, resp_body) = state
        .trpc
        .handle_http(method, &path, &query, &body_bytes, ctx)
        .await;

    let mut response = (status, resp_body).into_response();
    response.headers_mut().extend(resp_headers);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn host_validation_rejects_metacharacters_and_userinfo() {
        assert!(is_safe_host("panel.example.com"));
        assert!(is_safe_host("panel.example.com:8443"));
        assert!(is_safe_host("localhost:3000"));
        assert!(is_safe_host("[::1]:3000"));
        assert!(is_safe_host("[2001:db8::1]"));

        for bad in [
            "",
            "evil.com\"><script>",
            "evil.com'><script>",
            "evil.com;foo=bar",
            "user@evil.com",
            "evil.com/path",
            "evil.com?a=1",
            "evil.com#frag",
            "evil.com:99999",
            "[not-ipv6]:3000",
            "::1",
            "evil.com<x>",
        ] {
            assert!(!is_safe_host(bad), "expected host {bad:?} to be rejected");
        }
    }

    #[test]
    fn client_ip_respects_trust_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.10, 10.0.0.1"));
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();

        assert_eq!(
            extract_client_ip(&headers, Some(peer), false).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), true).as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(extract_client_ip(&headers, None, false), None);
    }

    #[tokio::test]
    async fn trpc_handler_returns_413_wire_error_for_oversized_body() {
        let pool = dogploy_db::PgPool::connect_lazy("postgres://u:p@127.0.0.1:5432/db")
            .expect("lazy pool");
        let auth = Arc::new(
            dogploy_auth::AuthState::new(
                pool.clone(),
                "test-secret-0123456789abcdef0123456789",
                false,
            )
            .expect("auth state"),
        );
        let secrets = dogploy_crypto::ResolvedSecrets {
            better_auth_secret: "test-secret-0123456789abcdef0123456789".to_owned(),
            encryption_secret: None,
            allow_legacy_decrypt: false,
        };
        let cipher = dogploy_crypto::FieldCipher::new(&secrets, None).expect("cipher");
        let ssh = dogploy_runtime::SshPool::new(dogploy_runtime::SshPoolConfig::default());
        let queue = dogploy_queue::DeploymentQueue::new(
            Arc::new(|_| 1),
            Arc::new(|_| Box::pin(async { Err("not implemented".to_owned()) })),
        );
        let services = Arc::new(AppServices::new(
            pool,
            cipher,
            ssh,
            None,
            queue,
            auth,
            dogploy_runtime::BasePaths::new("/tmp/dogploy-test"),
            false,
        ));
        let state = AppState::new(
            services,
            Arc::new(TrpcRouter::new()),
            None,
            "127.0.0.1".to_owned(),
            3000,
        );

        let oversized = vec![b'a'; MAX_TRPC_BODY_BYTES + 1];
        let req = Request::builder()
            .method("POST")
            .uri("/api/trpc/demo.upload")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(oversized))
            .expect("request");

        let resp = trpc_handler(State(state), Path("demo.upload".to_owned()), req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let body = to_bytes(resp.into_body(), 16 * 1024).await.expect("body");
        let wire: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(wire["error"]["json"]["message"], "Request body too large");
        assert_eq!(wire["error"]["json"]["code"], -32013);
        assert_eq!(wire["error"]["json"]["data"]["code"], "PAYLOAD_TOO_LARGE");
        assert_eq!(wire["error"]["json"]["data"]["httpStatus"], 413);
        assert_eq!(wire["error"]["json"]["data"]["path"], "demo.upload");
    }
}
