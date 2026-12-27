use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rust_embed::RustEmbed;
use serde_json::json;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebAssets;

const PLACEHOLDER_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Dokploy</title>
  </head>
  <body>
    <main>
      <h1>Dokploy (dogploy)</h1>
      <p>Frontend bundle has not been built into <code>web/dist/</code> yet.</p>
    </main>
  </body>
</html>
"#;

const CACHE_NO_STORE: &str = "no-store";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_STATIC: &str = "public, max-age=3600";

fn is_unsafe_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    rel_path.contains("..")
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%5c")
        || lower.contains("%00")
        || rel_path == ".gitkeep"
        || rel_path.ends_with("/.gitkeep")
}

fn api_not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "Not Found" }))).into_response()
}

fn plain_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))],
        "Not Found",
    )
        .into_response()
}

fn build_response(bytes: Vec<u8>, content_type: &str, cache_control: &'static str, is_head: bool) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache_control);
    if is_head {
        builder = builder.header(header::CONTENT_LENGTH, bytes.len());
        builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    } else {
        builder
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

fn index_response(is_head: bool) -> Response {
    let bytes = WebAssets::get("index.html")
        .map(|file| file.data.into_owned())
        .unwrap_or_else(|| PLACEHOLDER_INDEX_HTML.as_bytes().to_vec());
    build_response(bytes, "text/html; charset=utf-8", CACHE_NO_STORE, is_head)
}

fn cache_control_for_asset(rel_path: &str, mime: &mime_guess::Mime) -> &'static str {
    if rel_path.starts_with("assets/") {
        CACHE_IMMUTABLE
    } else if mime.type_() == "text" && mime.subtype() == "html" {
        CACHE_NO_STORE
    } else {
        CACHE_STATIC
    }
}

pub async fn serve_spa(req: Request) -> Response {
    let path = req.uri().path();
    if path == "/api" || path.starts_with("/api/") {
        return api_not_found();
    }

    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))],
            "Method Not Allowed",
        )
            .into_response();
    }
    let is_head = method == Method::HEAD;

    let rel_path = path.trim_start_matches('/');
    if is_unsafe_path(rel_path) {
        return plain_not_found();
    }

    if rel_path.is_empty() || rel_path == "index.html" {
        return index_response(is_head);
    }

    if let Some(asset) = WebAssets::get(rel_path) {
        let mime = mime_guess::from_path(rel_path).first_or_octet_stream();
        let cache = cache_control_for_asset(rel_path, &mime);
        return build_response(asset.data.into_owned(), mime.as_ref(), cache, is_head);
    }

    if rel_path.starts_with("assets/") {
        return plain_not_found();
    }

    index_response(is_head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control_rules() {
        let js = mime_guess::from_path("assets/index-abc123.js").first_or_octet_stream();
        assert_eq!(cache_control_for_asset("assets/index-abc123.js", &js), CACHE_IMMUTABLE);

        let html = mime_guess::from_path("index.html").first_or_octet_stream();
        assert_eq!(cache_control_for_asset("index.html", &html), CACHE_NO_STORE);

        let icon = mime_guess::from_path("favicon.ico").first_or_octet_stream();
        assert_eq!(cache_control_for_asset("favicon.ico", &icon), CACHE_STATIC);
    }

    #[test]
    fn unsafe_path_rejects_mixed_dot_encodings() {
        for bad in [
            "../secret",
            "foo/../bar",
            "%2e%2e/secret",
            "%2E%2E/secret",
            "%2e./secret",
            ".%2e/secret",
            "%2E./secret",
            ".%2E/secret",
            "foo/%2e./bar",
            "foo/.%2e/bar",
            "a\\b",
            "a%5cb",
            "a%00b",
            ".gitkeep",
            "sub/.gitkeep",
        ] {
            assert!(is_unsafe_path(bad), "expected path {bad:?} to be rejected");
        }

        for good in ["", "index.html", "assets/index-abc123.js", "v1.2/app.js"] {
            assert!(!is_unsafe_path(good), "expected path {good:?} to be allowed");
        }
    }
}
