use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dogploy_auth::{AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{resolve_secrets, FieldCipher};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::DeploymentQueue;
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::{build_app, AppServices, AppState};
use dogploy_trpc::TrpcRouter;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &str = "e2e-phase0-test-secret-do-not-use-in-production-abcdef0123456789";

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
    set_cookies: Vec<String>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("UTF-8 response body")
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("expected JSON body, got {:?}: {e}", self.text()))
    }
}

fn assert_all_7_security_headers(res: &RawResponse) {
    for (name, expected) in EXPECTED_SECURITY_HEADERS {
        assert_eq!(
            res.header(name),
            Some(expected),
            "header {name} mismatch on status={} body={:?}",
            res.status,
            String::from_utf8_lossy(&res.body)
        );
    }
}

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

fn extract_attr_asset(html: &str, needle: &str) -> String {
    let start = html
        .find(needle)
        .unwrap_or_else(|| panic!("expected {needle:?} in built index.html:\n{html}"));
    let rest = &html[start + needle.len()..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated attribute after {needle:?}"));
    rest[..end].to_owned()
}

async fn send_request(
    addr: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await.expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");

    let sep = b"\r\n\r\n";
    let split_idx = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .expect("HTTP header/body separator");
    let head = std::str::from_utf8(&raw[..split_idx]).expect("UTF-8 HTTP headers");
    let resp_body = raw[split_idx + sep.len()..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut headers = HashMap::new();
    let mut set_cookies = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "set-cookie" {
                set_cookies.push(val.clone());
            }
            headers.insert(key, val);
        }
    }

    RawResponse {
        status,
        headers,
        set_cookies,
        body: resp_body,
    }
}

async fn setup_temp_db(admin_url: &str) -> (String, PgPool) {
    let admin_pool = connect_pool(&DbConfig {
        database_url: admin_url.to_owned(),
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
    let db_name = format!("dogploy_e2e_{}_{}", std::process::id(), nanos);

    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create temporary e2e database");
    admin_pool.close().await;

    let db_url = replace_database_in_url(admin_url, &db_name);
    let pool = connect_pool(&DbConfig {
        database_url: db_url,
        min_connections: 1,
        max_connections: 5,
        allow_schema_mismatch: false,
    })
    .await
    .expect("connect to temporary e2e database");

    (db_name, pool)
}

async fn teardown_temp_db(admin_url: &str, db_name: &str, pool: PgPool) {
    pool.close().await;
    let admin_pool = connect_pool(&DbConfig {
        database_url: admin_url.to_owned(),
        min_connections: 1,
        max_connections: 2,
        allow_schema_mismatch: false,
    })
    .await
    .expect("reconnect admin pool for teardown");

    sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)"#))
        .execute(&admin_pool)
        .await
        .expect("drop temporary e2e database");
    admin_pool.close().await;
}

async fn run_e2e_checks(pool: PgPool) {
    let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth state"));
    let secrets = resolve_secrets(
        |k| match k {
            "BETTER_AUTH_SECRET" => Some(TEST_SECRET.to_owned()),
            _ => None,
        },
        false,
    )
    .expect("resolve test secrets");
    let cipher = FieldCipher::new(&secrets, None).expect("cipher");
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
        false,
    ));
    let trpc = Arc::new(TrpcRouter::new());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let local_addr = listener.local_addr().expect("local addr");
    let addr = format!("127.0.0.1:{}", local_addr.port());

    let state = AppState::new(
        services,
        trpc,
        None,
        "127.0.0.1".to_owned(),
        local_addr.port(),
    );
    let app = build_app(state);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });

    // 1. GET / serves the real embedded built SPA index.html and immutable hashed assets.
    let index = send_request(&addr, "GET", "/", &[], "").await;
    assert_eq!(index.status, 200);
    assert_all_7_security_headers(&index);
    assert_eq!(index.header("cache-control"), Some("no-store"));
    assert!(
        index
            .header("content-type")
            .is_some_and(|ct| ct.starts_with("text/html")),
        "expected text/html, got {:?}",
        index.header("content-type")
    );
    let html = index.text();
    assert!(
        !html.contains("Frontend bundle has not been built"),
        "expected real built web/dist/index.html, got placeholder HTML"
    );
    assert!(
        html.contains(r#"<script type="module""#) && html.contains("/assets/"),
        "expected Vite module script referencing /assets/ in index.html:\n{html}"
    );

    let js_path = extract_attr_asset(&html, r#"src=""#);
    assert!(js_path.starts_with("/assets/") && js_path.ends_with(".js"));
    let js_res = send_request(&addr, "GET", &js_path, &[], "").await;
    assert_eq!(js_res.status, 200, "failed to fetch embedded {js_path}");
    assert_all_7_security_headers(&js_res);
    assert_eq!(
        js_res.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert!(
        js_res
            .header("content-type")
            .is_some_and(|ct| ct.contains("javascript")),
        "unexpected JS content-type for {js_path}: {:?}",
        js_res.header("content-type")
    );
    assert!(!js_res.body.is_empty());

    let css_path = extract_attr_asset(&html, r#"rel="stylesheet" crossorigin href=""#);
    assert!(css_path.starts_with("/assets/") && css_path.ends_with(".css"));
    let css_res = send_request(&addr, "GET", &css_path, &[], "").await;
    assert_eq!(css_res.status, 200, "failed to fetch embedded {css_path}");
    assert_all_7_security_headers(&css_res);
    assert_eq!(
        css_res.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert!(
        css_res
            .header("content-type")
            .is_some_and(|ct| ct.contains("text/css")),
        "unexpected CSS content-type for {css_path}: {:?}",
        css_res.header("content-type")
    );
    assert!(!css_res.body.is_empty());

    // 2. GET /api/health returns {"ok":true}.
    let health = send_request(&addr, "GET", "/api/health", &[], "").await;
    assert_eq!(health.status, 200);
    assert_all_7_security_headers(&health);
    assert_eq!(health.json(), json!({ "ok": true }));

    // 3. GET /api/__document-props returns expected DocumentProps JSON keys.
    let doc_props = send_request(&addr, "GET", "/api/__document-props", &[], "").await;
    assert_eq!(doc_props.status, 200);
    assert_all_7_security_headers(&doc_props);
    let props_json = doc_props.json();
    let props_obj = props_json.as_object().expect("document-props object");
    assert_eq!(props_obj.len(), 7, "expected 7 DocumentProps keys: {props_obj:?}");
    for key in [
        "appName",
        "appDescription",
        "ogImageUrl",
        "faviconHref",
        "faviconLightHref",
        "customCss",
        "baseUrl",
    ] {
        assert!(props_obj.contains_key(key), "missing key {key:?} in {props_obj:?}");
    }
    assert_eq!(props_obj.get("appName").and_then(Value::as_str), Some("Dokploy"));
    assert_eq!(
        props_obj.get("baseUrl").and_then(Value::as_str),
        Some(format!("http://{addr}").as_str())
    );

    // 4. Sign up via better-auth compatible endpoint -> Set-Cookie -> get-session returns user.
    let signup_body = json!({
        "email": "e2e-owner@example.com",
        "password": "Str0ng!Pass#2026",
        "name": "PhaseZero",
        "lastName": "Owner"
    })
    .to_string();
    let signup = send_request(
        &addr,
        "POST",
        "/api/auth/sign-up/email",
        &[("Content-Type", "application/json")],
        &signup_body,
    )
    .await;
    assert_eq!(signup.status, 200, "sign-up failed: {}", signup.text());
    assert_all_7_security_headers(&signup);
    let signup_json = signup.json();
    let user_id = signup_json
        .pointer("/user/id")
        .and_then(Value::as_str)
        .expect("created user.id")
        .to_owned();
    assert_eq!(
        signup_json.pointer("/user/email").and_then(Value::as_str),
        Some("e2e-owner@example.com")
    );

    let set_cookie = signup
        .set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("Set-Cookie with better-auth.session_token");
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .expect("cookie key=value")
        .trim()
        .to_owned();

    let session = send_request(
        &addr,
        "GET",
        "/api/auth/get-session",
        &[("Cookie", &cookie_pair)],
        "",
    )
    .await;
    assert_eq!(session.status, 200, "get-session failed: {}", session.text());
    assert_all_7_security_headers(&session);
    let session_json = session.json();
    assert_eq!(
        session_json.pointer("/user/id").and_then(Value::as_str),
        Some(user_id.as_str())
    );
    assert_eq!(
        session_json.pointer("/user/email").and_then(Value::as_str),
        Some("e2e-owner@example.com")
    );
    assert_eq!(
        session_json.pointer("/user/name").and_then(Value::as_str),
        Some("PhaseZero")
    );

    // 5. POST /api/trpc/unknown.proc?batch=1 returns 501 tRPC NOT_IMPLEMENTED JSON shape.
    let trpc_res = send_request(
        &addr,
        "POST",
        "/api/trpc/unknown.proc?batch=1",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_pair),
        ],
        r#"{"0":{"json":null}}"#,
    )
    .await;
    assert_eq!(trpc_res.status, 501, "trpc body: {}", trpc_res.text());
    assert_all_7_security_headers(&trpc_res);
    let trpc_json = trpc_res.json();
    let arr = trpc_json.as_array().expect("batched tRPC JSON array");
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]
            .pointer("/error/json/data/code")
            .and_then(Value::as_str),
        Some("NOT_IMPLEMENTED")
    );
    assert_eq!(
        arr[0]
            .pointer("/error/json/data/httpStatus")
            .and_then(Value::as_u64),
        Some(501)
    );
    assert_eq!(
        arr[0]
            .pointer("/error/json/data/path")
            .and_then(Value::as_str),
        Some("unknown.proc")
    );

    server.abort();
}

#[tokio::test]
async fn test_phase0_end_to_end_postgres_auth_trpc_and_embedded_spa() {
    let Ok(admin_url) = std::env::var("TEST_DATABASE_URL").map(|v| v.trim().to_owned()) else {
        eprintln!("skipping e2e_phase0: TEST_DATABASE_URL is not set");
        return;
    };
    if admin_url.is_empty() {
        eprintln!("skipping e2e_phase0: TEST_DATABASE_URL is empty");
        return;
    }

    let (db_name, pool) = setup_temp_db(&admin_url).await;
    let teardown_pool = pool.clone();

    let migrations_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream");
    let migrations = load_journal_migrations(&migrations_dir).expect("load upstream migrations");
    let apply_res = apply_migrations(&pool, &migrations, false).await;
    let result = match apply_res {
        Ok(applied) => {
            if applied != migrations.len() || applied < 229 {
                teardown_temp_db(&admin_url, &db_name, teardown_pool).await;
                panic!(
                    "expected all >= 229 journaled migrations to apply, applied={applied} total={}",
                    migrations.len()
                );
            }
            tokio::spawn(run_e2e_checks(pool)).await
        }
        Err(err) => {
            teardown_temp_db(&admin_url, &db_name, teardown_pool).await;
            panic!("apply upstream migrations failed: {err}");
        }
    };
    teardown_temp_db(&admin_url, &db_name, teardown_pool).await;

    if let Err(err) = result {
        std::panic::resume_unwind(err.into_panic());
    }
}
