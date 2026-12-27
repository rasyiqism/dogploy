use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;

use dogploy_auth::{sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher, HARDCODED_LEGACY_SECRET};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::{
    bind_listener, build_app, load_serve_config, normalize_bind_host, AppServices, AppState,
};
use dogploy_trpc::TrpcRouter;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "server-test-secret-do-not-use-in-production-0123456789abcdef";
const TEST_DB_URL: &str = "postgres://dogploy_user:super_secret_db_pass@127.0.0.1:1/dogploy_test";

const EXPECTED_SECURITY_HEADERS: [(&str, &str); 7] = [
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    ),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    ),
    ("x-permitted-cross-domain-policies", "none"),
    ("cross-origin-opener-policy", "same-origin"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
];

struct RawResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("expected JSON body, got {:?}: {e}", self.body))
    }
}

fn assert_all_7_security_headers(res: &RawResponse) {
    for (name, expected) in EXPECTED_SECURITY_HEADERS {
        assert_eq!(
            res.header(name),
            Some(expected),
            "header {name} mismatch on response status={} body={:?}",
            res.status,
            res.body
        );
    }
}

fn test_state_with_proxy(public_url: Option<String>, trust_proxy: bool) -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(200))
        .connect_lazy(TEST_DB_URL)
        .expect("lazy postgres pool");
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("valid auth state"));
    let secrets = resolve_secrets(
        |k| match k {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("resolve test secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("build cipher");
    let ssh = SshPool::new(SshPoolConfig::default());
    let queue = DeploymentQueue::new(
        Arc::new(|_| 1),
        Arc::new(|_| Box::pin(async { Err("unused".to_owned()) })),
    );
    let services = Arc::new(AppServices::new(
        pool,
        cipher,
        ssh,
        None,
        queue,
        auth,
        BasePaths::new("/etc/dokploy"),
        trust_proxy,
    ));
    let trpc = Arc::new(TrpcRouter::new());

    AppState::new(services, trpc, public_url, "0.0.0.0".to_owned(), 3000)
}

fn test_state(public_url: Option<String>) -> AppState {
    test_state_with_proxy(public_url, false)
}

async fn spawn_server(state: AppState) -> (String, tokio::task::JoinHandle<()>) {
    let app = build_app(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });
    (format!("127.0.0.1:{}", addr.port()), handle)
}

async fn send_request(
    addr: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let mut has_host = false;
    let mut req = format!("{method} {target} HTTP/1.1\r\n");
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await.expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let raw_str = String::from_utf8(raw).expect("utf8 response");
    let (head, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .expect("HTTP header/body separator");
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    RawResponse {
        status,
        headers,
        body: resp_body.to_owned(),
    }
}

#[tokio::test]
async fn test_health_endpoint_and_all_7_security_headers() {
    let (addr, handle) = spawn_server(test_state(None)).await;

    let res = send_request(&addr, "GET", "/api/health", &[], "").await;
    assert_eq!(res.status, 200);
    assert_all_7_security_headers(&res);
    assert_eq!(res.json(), serde_json::json!({ "ok": true }));

    let method_not_allowed = send_request(&addr, "POST", "/api/health", &[], "").await;
    assert_eq!(method_not_allowed.status, 405);
    assert_all_7_security_headers(&method_not_allowed);

    let auth_err = send_request(&addr, "GET", "/api/auth/error?error=denied", &[], "").await;
    assert_eq!(auth_err.status, 400);
    assert_all_7_security_headers(&auth_err);

    handle.abort();
}

#[tokio::test]
async fn test_document_props_shape_matches_dokploy_interface() {
    // Default trust_proxy = false ignores X-Forwarded-Proto / X-Forwarded-Host.
    let (addr_untrusted, handle_untrusted) = spawn_server(test_state_with_proxy(None, false)).await;
    let res_untrusted = send_request(
        &addr_untrusted,
        "GET",
        "/api/__document-props",
        &[
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "panel.example.com"),
            ("Host", "internal.local:3000"),
        ],
        "",
    )
    .await;
    assert_eq!(res_untrusted.status, 200);
    assert_all_7_security_headers(&res_untrusted);
    assert_eq!(
        res_untrusted.json().get("baseUrl").and_then(Value::as_str),
        Some("http://internal.local:3000")
    );
    handle_untrusted.abort();

    // trust_proxy = true honors valid X-Forwarded-Proto / X-Forwarded-Host.
    let (addr, handle) = spawn_server(test_state_with_proxy(None, true)).await;

    let res = send_request(
        &addr,
        "GET",
        "/api/__document-props",
        &[
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "panel.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(res.status, 200);
    assert_all_7_security_headers(&res);

    let body = res.json();
    let obj = body.as_object().expect("json object");
    assert_eq!(obj.len(), 7, "expected exact 7 DocumentProps keys: {obj:?}");
    assert_eq!(obj.get("appName").and_then(Value::as_str), Some("Dokploy"));
    assert_eq!(
        obj.get("appDescription").and_then(Value::as_str),
        Some("The Open Source alternative to Netlify, Vercel, Heroku.")
    );
    assert_eq!(obj.get("ogImageUrl"), Some(&Value::Null));
    assert_eq!(obj.get("faviconHref"), Some(&Value::Null));
    assert_eq!(obj.get("faviconLightHref"), Some(&Value::Null));
    assert_eq!(obj.get("customCss"), Some(&Value::Null));
    assert_eq!(
        obj.get("baseUrl").and_then(Value::as_str),
        Some("https://panel.example.com")
    );

    // Invalid forwarded host with HTML/attribute metacharacters is rejected even when trust_proxy = true.
    let res_xss = send_request(
        &addr,
        "GET",
        "/api/__document-props",
        &[
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "evil.com\"><script>"),
            ("Host", "safe.example.com:3000"),
        ],
        "",
    )
    .await;
    assert_eq!(res_xss.status, 200);
    assert_all_7_security_headers(&res_xss);
    let xss_base = res_xss
        .json()
        .get("baseUrl")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(!xss_base.contains('<') && !xss_base.contains('>') && !xss_base.contains('"'));
    assert_eq!(xss_base, "https://localhost:3000");

    // Invalid forwarded proto falls back safely to http.
    let res_host = send_request(
        &addr,
        "GET",
        "/api/__document-props",
        &[
            ("X-Forwarded-Proto", "javascript"),
            ("Host", "localhost:3000"),
        ],
        "",
    )
    .await;
    assert_eq!(res_host.status, 200);
    assert_eq!(
        res_host.json().get("baseUrl").and_then(Value::as_str),
        Some("http://localhost:3000")
    );
    handle.abort();

    // Explicit public URL overrides request headers even when trust_proxy = true.
    let (addr2, handle2) = spawn_server(test_state_with_proxy(
        Some("https://deploy.internal:8443".to_owned()),
        true,
    ))
    .await;
    let res_override = send_request(
        &addr2,
        "GET",
        "/api/__document-props",
        &[
            ("X-Forwarded-Host", "spoofed.example.com"),
            ("Host", "spoofed.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(res_override.status, 200);
    assert_all_7_security_headers(&res_override);
    assert_eq!(
        res_override.json().get("baseUrl").and_then(Value::as_str),
        Some("https://deploy.internal:8443")
    );
    handle2.abort();
}

#[tokio::test]
async fn test_unknown_api_path_returns_404_not_spa_index() {
    let (addr, handle) = spawn_server(test_state(None)).await;

    for target in ["/api", "/api/", "/api/unknown", "/api/auth/unknown", "/api/v2/items"] {
        let res = send_request(&addr, "GET", target, &[], "").await;
        assert_eq!(res.status, 404, "expected 404 for {target}");
        assert_all_7_security_headers(&res);
        assert!(
            res.header("content-type")
                .is_some_and(|ct| ct.contains("application/json")),
            "expected JSON content-type for {target}, got {:?}",
            res.header("content-type")
        );
        assert!(
            !res.body.to_ascii_lowercase().contains("<html"),
            "API 404 must not return SPA HTML for {target}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn test_spa_client_route_falls_back_to_index_html_with_no_store() {
    let (addr, handle) = spawn_server(test_state(None)).await;

    for target in ["/", "/index.html", "/dashboard/projects", "/settings/domains/example.com"] {
        let res = send_request(&addr, "GET", target, &[], "").await;
        assert_eq!(res.status, 200, "expected 200 for {target}");
        assert_all_7_security_headers(&res);
        assert_eq!(res.header("cache-control"), Some("no-store"));
        assert!(
            res.header("content-type")
                .is_some_and(|ct| ct.starts_with("text/html")),
            "expected text/html for {target}, got {:?}",
            res.header("content-type")
        );
        assert!(
            res.body.to_ascii_lowercase().contains("<!doctype html"),
            "expected HTML document for {target}"
        );
    }

    // HEAD returns empty body with same headers.
    let head = send_request(&addr, "HEAD", "/dashboard", &[], "").await;
    assert_eq!(head.status, 200);
    assert_all_7_security_headers(&head);
    assert_eq!(head.header("cache-control"), Some("no-store"));
    assert!(head.body.is_empty());

    // Missing hashed asset must return 404, never index.html.
    let missing_asset = send_request(&addr, "GET", "/assets/nonexistent.js", &[], "").await;
    assert_eq!(missing_asset.status, 404);
    assert_all_7_security_headers(&missing_asset);
    assert!(!missing_asset.body.to_ascii_lowercase().contains("<html"));

    // Internal placeholder marker must never be served.
    let gitkeep = send_request(&addr, "GET", "/.gitkeep", &[], "").await;
    assert_eq!(gitkeep.status, 404);
    assert_all_7_security_headers(&gitkeep);

    // Path traversal attempt must return 404.
    let traversal = send_request(&addr, "GET", "/..%2FCargo.toml", &[], "").await;
    assert_eq!(traversal.status, 404);
    assert_all_7_security_headers(&traversal);

    // Non-GET/HEAD on non-API path returns 405.
    let post_spa = send_request(&addr, "POST", "/dashboard", &[], "").await;
    assert_eq!(post_spa.status, 405);
    assert_all_7_security_headers(&post_spa);

    handle.abort();
}

#[tokio::test]
async fn test_trpc_unported_procedure_returns_501_not_implemented() {
    let (addr, handle) = spawn_server(test_state(None)).await;

    let get_res = send_request(&addr, "GET", "/api/trpc/user.get", &[], "").await;
    assert_eq!(get_res.status, 501);
    assert_all_7_security_headers(&get_res);
    let get_json = get_res.json();
    assert_eq!(
        get_json
            .pointer("/error/json/data/code")
            .and_then(Value::as_str),
        Some("NOT_IMPLEMENTED")
    );

    let post_res = send_request(
        &addr,
        "POST",
        "/api/trpc/project.create",
        &[("Content-Type", "application/json")],
        "{}",
    )
    .await;
    assert_eq!(post_res.status, 501);
    assert_all_7_security_headers(&post_res);
    let post_json = post_res.json();
    assert_eq!(
        post_json
            .pointer("/error/json/data/code")
            .and_then(Value::as_str),
        Some("NOT_IMPLEMENTED")
    );

    // Validly signed cookie hitting an unreachable Postgres pool must fail closed with 500.
    let signed = sign_session_token("tok-db-down", TEST_SECRET);
    let cookie = format!("{SESSION_COOKIE_NAME}={signed}");
    let db_err_res = send_request(
        &addr,
        "GET",
        "/api/trpc/user.get",
        &[("Cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(db_err_res.status, 500);
    assert_all_7_security_headers(&db_err_res);

    handle.abort();
}

#[test]
fn test_startup_refuses_missing_or_legacy_auth_secret() {
    // 1. Missing BETTER_AUTH_SECRET fails closed even when DATABASE_URL is missing.
    let err_missing = load_serve_config(|_| None).expect_err("missing secret must fail");
    assert!(
        err_missing.to_string().contains("BETTER_AUTH_SECRET"),
        "unexpected error: {err_missing}"
    );

    // 2. Legacy hardcoded secret fails closed even with ALLOW_LEGACY_DECRYPT=true.
    let err_legacy = load_serve_config(|k| match k {
        "BETTER_AUTH_SECRET" => Some(HARDCODED_LEGACY_SECRET.to_owned()),
        "DATABASE_URL" => Some(TEST_DB_URL.to_owned()),
        "ALLOW_LEGACY_DECRYPT" => Some("true".to_owned()),
        _ => None,
    })
    .expect_err("legacy secret must fail");
    assert!(
        err_legacy.to_string().contains("BETTER_AUTH_SECRET"),
        "unexpected error: {err_legacy}"
    );

    // 3. Valid config defaults trust_proxy = false and redacts database_url and secrets in Debug output.
    let cfg = load_serve_config(|k| match k {
        "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
        "DATABASE_URL" => Some(TEST_DB_URL.to_owned()),
        "ENCRYPTION_KEY" => Some("custom-encryption-secret-value".to_owned()),
        _ => None,
    })
    .expect("valid config should load");
    assert!(!cfg.trust_proxy);
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains(TEST_SECRET));
    assert!(!debug_str.contains("super_secret_db_pass"));
    assert!(!debug_str.contains("custom-encryption-secret-value"));

    let cfg_proxy = load_serve_config(|k| match k {
        "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
        "DATABASE_URL" => Some(TEST_DB_URL.to_owned()),
        "TRUST_PROXY" => Some("true".to_owned()),
        _ => None,
    })
    .expect("valid config with TRUST_PROXY=true should load");
    assert!(cfg_proxy.trust_proxy);

    // 4. Compiled CLI binary fails closed on missing and legacy secret without leaking secret values.
    let bin = env!("CARGO_BIN_EXE_dogploy");
    for secret in [None, Some(HARDCODED_LEGACY_SECRET)] {
        let mut cmd = Command::new(bin);
        cmd.arg("serve")
            .env_remove("BETTER_AUTH_SECRET")
            .env_remove("BETTER_AUTH_SECRET_FILE")
            .env_remove("ENCRYPTION_KEY")
            .env_remove("ENCRYPTION_KEY_FILE")
            .env("DATABASE_URL", TEST_DB_URL);
        if let Some(s) = secret {
            cmd.env("BETTER_AUTH_SECRET", s);
        }
        let output = cmd.output().expect("run dogploy serve");
        assert!(
            !output.status.success(),
            "dogploy serve must exit non-zero for secret={secret:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stderr.contains("BETTER_AUTH_SECRET"),
            "expected guidance mentioning BETTER_AUTH_SECRET, got stderr={stderr:?} stdout={stdout:?}"
        );
        assert!(!stderr.contains(HARDCODED_LEGACY_SECRET));
        assert!(!stdout.contains(HARDCODED_LEGACY_SECRET));
        assert!(!stderr.contains("super_secret_db_pass"));
    }
}

#[test]
fn test_init_secret_outputs_64_hex_chars() {
    let bin = env!("CARGO_BIN_EXE_dogploy");
    let out1 = Command::new(bin)
        .arg("init-secret")
        .output()
        .expect("run dogploy init-secret (1)");
    assert!(out1.status.success(), "init-secret failed: {:?}", out1.stderr);
    let s1 = String::from_utf8(out1.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_owned();
    assert_eq!(s1.len(), 64, "expected 64 hex chars, got {}", s1.len());
    assert!(
        s1.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected lowercase hex secret, got {s1:?}"
    );

    let out2 = Command::new(bin)
        .arg("init-secret")
        .output()
        .expect("run dogploy init-secret (2)");
    assert!(out2.status.success());
    let s2 = String::from_utf8(out2.stdout)
        .expect("utf8 stdout")
        .trim()
        .to_owned();
    assert_eq!(s2.len(), 64);
    assert_ne!(s1, s2, "two generated secrets must differ");
}

#[tokio::test]
async fn test_bind_listener_handles_bare_and_bracketed_ipv6() {
    assert_eq!(normalize_bind_host("::1"), "::1");
    assert_eq!(normalize_bind_host("[::1]"), "::1");
    assert_eq!(normalize_bind_host("::"), "::");
    assert_eq!(normalize_bind_host("[::]"), "::");
    assert_eq!(normalize_bind_host("0.0.0.0"), "0.0.0.0");
    assert_eq!(normalize_bind_host("127.0.0.1"), "127.0.0.1");
    assert_eq!(normalize_bind_host("localhost"), "localhost");
    assert_eq!(normalize_bind_host("[localhost]"), "[localhost]");

    for host in ["::1", "[::1]"] {
        match bind_listener(host, 0).await {
            Ok(listener) => {
                let addr = listener.local_addr().expect("local addr");
                assert!(addr.is_ipv6(), "expected IPv6 listener for {host}, got {addr}");
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => {
                // IPv6 loopback unavailable in this environment.
            }
            Err(err) => panic!("failed to bind {host}:0: {err}"),
        }
    }

    let v4 = bind_listener("127.0.0.1", 0).await.expect("bind IPv4 loopback");
    assert!(v4.local_addr().expect("v4 local addr").is_ipv4());
}

#[test]
fn test_parse_public_url_rejects_userinfo_with_port() {
    let lookup = |val: &'static str| move |key: &str| (key == "PUBLIC_URL").then(|| val.to_owned());

    for bad in [
        "http://user@example.com:3000",
        "http://user:pass@example.com:3000",
        "https://@example.com:443",
        "http://user@[::1]:3000",
    ] {
        assert!(
            dogploy_server::config::parse_public_url(&lookup(bad)).is_err(),
            "expected PUBLIC_URL {bad:?} to be rejected"
        );
    }

    assert_eq!(
        dogploy_server::config::parse_public_url(&lookup("https://panel.example.com:8443/"))
            .unwrap(),
        Some("https://panel.example.com:8443".to_owned())
    );
}
