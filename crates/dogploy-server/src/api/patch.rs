//! Port of upstream `patch` tRPC router (12 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, verifies owning
//!   `application`/`compose` entity membership and `MemberPermissions`
//!   (`service:*`) BEFORE any DB write, disk read, or SSH/git call.
//! - Repo-relative paths in `create`, `update`, `readRepoFile`,
//!   `readRepoDirectories`, `saveFileAsPatch`, and `markFileForDeletion` reject
//!   NUL bytes, control chars, backslashes, leading `/`, `..` segments, and
//!   URL-encoded traversal (`%2e%2e`, `%2e.`, `.%2e`, `%2f`, `%5c`, `%00`).
//! - Local directory traversal uses `entry.file_type()` and explicitly skips
//!   symlinks (preventing symlink loops and escapes). Local file reads reject
//!   symlinks at every path component and verify canonical root confinement.
//! - Every dynamic git/SSH argument is quoted with `dogploy_runtime::shell_quote`.
//! - No DB transaction is held across filesystem or SSH/git I/O.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::can_access_server;
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, AppServices,
};
use crate::api::redirects::{check_application_access, check_compose_access};

const PATCH_COLS: &str = r#"
    "patchId", "type"::text AS "type", "filePath", "enabled", "content",
    "createdAt", "updatedAt", "applicationId", "composeId"
"#;

const MAX_DIR_DEPTH: usize = 64;
const MAX_PATCH_FILE_BYTES: u64 = 10 * 1024 * 1024;
const DELETE_FALLBACK_CONTENT: &str =
    "(File not found in repo - will be removed if it exists)";

fn row_to_patch(row: &PgRow) -> Value {
    json!({
        "patchId": row.get::<String, _>("patchId"),
        "type": row.get::<String, _>("type"),
        "filePath": row.get::<String, _>("filePath"),
        "enabled": row.get::<bool, _>("enabled"),
        "content": row.get::<String, _>("content"),
        "createdAt": row.get::<String, _>("createdAt"),
        "updatedAt": row.get::<Option<String>, _>("updatedAt"),
        "applicationId": row.get::<Option<String>, _>("applicationId"),
        "composeId": row.get::<Option<String>, _>("composeId"),
    })
}

fn validate_entity_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "application" => Ok("application"),
        "compose" => Ok("compose"),
        _ => Err(TrpcError::bad_request(format!(
            "Invalid entity type: {raw}"
        ))),
    }
}

fn validate_patch_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "create" => Ok("create"),
        "update" => Ok("update"),
        "delete" => Ok("delete"),
        _ => Err(TrpcError::bad_request(format!(
            "Invalid patch type: {raw}"
        ))),
    }
}

fn contains_encoded_traversal(lower: &str) -> bool {
    lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
}

/// Strictly validates a repo-relative POSIX file path.
fn validate_repo_relative_path(raw: &str, field: &str) -> Result<String, TrpcError> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(TrpcError::bad_request(format!(
            "Invalid {field}: must be between 1 and 4096 bytes"
        )));
    }
    if raw.starts_with('/') || raw.contains('\\') {
        return Err(TrpcError::bad_request(format!(
            "Invalid {field}: must be a relative POSIX path"
        )));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request(format!(
            "Invalid {field}: contains control characters or NUL byte"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if contains_encoded_traversal(&lower) {
        return Err(TrpcError::bad_request(format!(
            "Invalid {field}: contains encoded path traversal sequence"
        )));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(TrpcError::bad_request(format!(
                "Invalid {field}: path traversal or empty segment is not allowed"
            )));
        }
    }
    Ok(raw.to_owned())
}

fn validate_app_name_segment(raw: &str) -> Result<&str, TrpcError> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.contains('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(TrpcError::bad_request("Invalid entity appName"));
    }
    Ok(raw)
}

fn normalize_patch_content(content: String) -> String {
    if !content.is_empty() && !content.ends_with('\n') {
        format!("{content}\n")
    } else {
        content
    }
}

fn map_patch_db_err(err: sqlx::Error) -> TrpcError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return TrpcError::new(
                TrpcErrorCode::Conflict,
                "A patch for this file path already exists",
            );
        }
    }
    map_db_err(err)
}

async fn load_patch_row(services: &AppServices, patch_id: &str) -> Result<PgRow, TrpcError> {
    let sql = format!(r#"SELECT {PATCH_COLS} FROM "patch" WHERE "patchId" = $1 LIMIT 1"#);
    sqlx::query(&sql)
        .bind(patch_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Patch not found"))
}

struct PatchEntityInfo {
    app_name: String,
    server_id: Option<String>,
}

async fn check_entity_access(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    id: &str,
    entity_type: &str,
    action: &str,
) -> Result<PatchEntityInfo, TrpcError> {
    match entity_type {
        "application" => {
            let ctx = check_application_access(services, org_id, perms, id, action).await?;
            // Upstream uses buildServerId || serverId for application patch repos.
            let build_server_id: Option<String> = sqlx::query_scalar(
                r#"SELECT "buildServerId" FROM "application" WHERE "applicationId" = $1 LIMIT 1"#,
            )
            .bind(id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .flatten();
            Ok(PatchEntityInfo {
                app_name: ctx.app_name,
                server_id: build_server_id.or(ctx.server_id),
            })
        }
        "compose" => {
            let ctx = check_compose_access(services, org_id, perms, id, "service", action).await?;
            Ok(PatchEntityInfo {
                app_name: ctx.app_name,
                server_id: ctx.server_id,
            })
        }
        _ => Err(TrpcError::bad_request("Invalid entity type")),
    }
}

async fn check_patch_row_access(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    row: &PgRow,
    action: &str,
) -> Result<PatchEntityInfo, TrpcError> {
    let app_id: Option<String> = row.get("applicationId");
    let cmp_id: Option<String> = row.get("composeId");
    match (app_id, cmp_id) {
        (Some(id), _) => check_entity_access(services, org_id, perms, &id, "application", action).await,
        (None, Some(id)) => check_entity_access(services, org_id, perms, &id, "compose", action).await,
        (None, None) => Err(TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Patch has no associated service",
        )),
    }
}

async fn load_server_ssh_target(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    server_id: &str,
) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", s."organizationId",
               k."privateKey"
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

    let srv_org_id: String = row.get("organizationId");
    if srv_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }
    if !matches!(perms.role.as_str(), "owner" | "admin") && !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    let encrypted_key: Option<String> = row.get("privateKey");
    let Some(encrypted_key) = encrypted_key else {
        return Err(TrpcError::bad_request(
            "Server does not have an SSH key configured",
        ));
    };
    let private_key_pem = services
        .cipher
        .decrypt(&encrypted_key)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to decrypt SSH key"))?;
    let port: i32 = row.get("port");
    let port = u16::try_from(port).map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;

    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

fn patch_repos_base(services: &AppServices, is_remote: bool) -> PathBuf {
    if is_remote {
        PathBuf::from("/etc/dokploy/patch-repos")
    } else {
        services.paths.base_path.join("patch-repos")
    }
}

fn patch_repo_path(
    services: &AppServices,
    entity_type: &str,
    app_name: &str,
    is_remote: bool,
) -> Result<PathBuf, TrpcError> {
    let valid_type = validate_entity_type(entity_type)?;
    let valid_name = validate_app_name_segment(app_name)?;
    Ok(patch_repos_base(services, is_remote)
        .join(valid_type)
        .join(valid_name))
}

fn build_tree_from_paths(paths: &[String]) -> Vec<Value> {
    enum Node {
        File { name: String, path: String },
        Dir {
            name: String,
            path: String,
            children: BTreeMap<String, Node>,
        },
    }

    fn node_to_json(node: Node) -> Value {
        match node {
            Node::File { name, path } => json!({
                "name": name,
                "path": path,
                "type": "file",
            }),
            Node::Dir {
                name,
                path,
                children,
            } => {
                let mut dirs = Vec::new();
                let mut files = Vec::new();
                for child in children.into_values() {
                    let is_dir = matches!(child, Node::Dir { .. });
                    let val = node_to_json(child);
                    if is_dir {
                        dirs.push(val);
                    } else {
                        files.push(val);
                    }
                }
                dirs.extend(files);
                json!({
                    "name": name,
                    "path": path,
                    "type": "directory",
                    "children": dirs,
                })
            }
        }
    }

    let mut root: BTreeMap<String, Node> = BTreeMap::new();
    for raw_path in paths {
        if validate_repo_relative_path(raw_path, "filePath").is_err() {
            continue;
        }
        let parts: Vec<&str> = raw_path.split('/').collect();
        let mut current = &mut root;
        let mut acc = String::new();
        for (i, part) in parts.iter().enumerate() {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            let is_file = i + 1 == parts.len();
            if is_file {
                current.entry((*part).to_owned()).or_insert_with(|| Node::File {
                    name: (*part).to_owned(),
                    path: acc.clone(),
                });
            } else {
                let entry = current.entry((*part).to_owned()).or_insert_with(|| Node::Dir {
                    name: (*part).to_owned(),
                    path: acc.clone(),
                    children: BTreeMap::new(),
                });
                match entry {
                    Node::Dir { children, .. } => current = children,
                    Node::File { .. } => break,
                }
            }
        }
    }

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for node in root.into_values() {
        let is_dir = matches!(node, Node::Dir { .. });
        let val = node_to_json(node);
        if is_dir {
            dirs.push(val);
        } else {
            files.push(val);
        }
    }
    dirs.extend(files);
    dirs
}

fn read_local_repo_dir(dir: &Path, rel_prefix: &str, depth: usize) -> Result<Vec<Value>, TrpcError> {
    if depth > MAX_DIR_DEPTH {
        return Ok(Vec::new());
    }
    let read_dir = std::fs::read_dir(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TrpcError::new(TrpcErrorCode::NotFound, "Patch repository not found")
        } else {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                format!("Failed to read repository directory: {e}"),
            )
        }
    })?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();

    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                format!("Failed to read directory entry: {e}"),
            )
        })?;
        // Use entry.file_type() which does NOT follow symlinks, preventing
        // both symlink escapes and infinite symlink loops.
        let ft = entry.file_type().map_err(|e| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                format!("Failed to inspect directory entry: {e}"),
            )
        })?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || name.is_empty() {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if ft.is_dir() {
            let children = read_local_repo_dir(&entry.path(), &rel, depth + 1)?;
            dirs.push(json!({
                "name": name,
                "path": rel,
                "type": "directory",
                "children": children,
            }));
        } else if ft.is_file() {
            files.push(json!({
                "name": name,
                "path": rel,
                "type": "file",
            }));
        }
    }

    dirs.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    files.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    dirs.extend(files);
    Ok(dirs)
}

fn read_local_repo_file(repo_root: &Path, rel_path: &str) -> Result<String, TrpcError> {
    let valid_rel = validate_repo_relative_path(rel_path, "filePath")?;
    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TrpcError::new(TrpcErrorCode::NotFound, "Patch repository not found")
        } else {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to resolve repository path",
            )
        }
    })?;

    // Walk every component without following symlinks.
    let mut cur = canon_root.clone();
    for seg in valid_rel.split('/') {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TrpcError::new(TrpcErrorCode::NotFound, "File not found in repository")
            } else {
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to inspect file in repository",
                )
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(TrpcError::bad_request(
                "Invalid file path: symlinks are not allowed",
            ));
        }
    }

    let canon_file = std::fs::canonicalize(&cur)
        .map_err(|_| TrpcError::new(TrpcErrorCode::NotFound, "File not found in repository"))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(TrpcError::bad_request(
            "Invalid file path: escapes repository root",
        ));
    }
    let meta = std::fs::metadata(&canon_file)
        .map_err(|_| TrpcError::new(TrpcErrorCode::NotFound, "File not found in repository"))?;
    if !meta.is_file() {
        return Err(TrpcError::bad_request("Path is not a regular file"));
    }
    if meta.len() > MAX_PATCH_FILE_BYTES {
        return Err(TrpcError::bad_request("File exceeds maximum patch size"));
    }
    std::fs::read_to_string(&canon_file)
        .map_err(|_| TrpcError::bad_request("File is not valid UTF-8 text"))
}

async fn run_local_shell(cmd: &str) -> Result<String, TrpcError> {
    let out = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .output()
        .await
        .map_err(|e| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                format!("Failed to execute command: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(TrpcError::new(
            TrpcErrorCode::InternalServerError,
            format!("Command failed: {}", stderr.trim()),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn find_patch_by_file_path(
    services: &AppServices,
    file_path: &str,
    id: &str,
    entity_type: &str,
) -> Result<Option<PgRow>, TrpcError> {
    let sql = if entity_type == "application" {
        format!(
            r#"SELECT {PATCH_COLS} FROM "patch" WHERE "filePath" = $1 AND "applicationId" = $2 LIMIT 1"#
        )
    } else {
        format!(
            r#"SELECT {PATCH_COLS} FROM "patch" WHERE "filePath" = $1 AND "composeId" = $2 LIMIT 1"#
        )
    };
    sqlx::query(&sql)
        .bind(file_path)
        .bind(id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePatchInput {
    file_path: String,
    content: String,
    #[serde(default = "default_update_type")]
    r#type: String,
    #[serde(default = "default_true")]
    enabled: bool,
    application_id: Option<String>,
    compose_id: Option<String>,
}

fn default_update_type() -> String {
    "update".to_owned()
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchIdInput {
    patch_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntityInput {
    id: String,
    r#type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdatePatchInput {
    patch_id: String,
    file_path: Option<String>,
    content: Option<String>,
    r#type: Option<String>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleEnabledInput {
    patch_id: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadRepoDirsInput {
    id: String,
    r#type: String,
    #[serde(default)]
    repo_path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadRepoFileInput {
    id: String,
    r#type: String,
    file_path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveFileAsPatchInput {
    id: String,
    r#type: String,
    file_path: String,
    content: String,
    #[serde(default = "default_update_type")]
    patch_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MarkDeleteInput {
    id: String,
    r#type: String,
    file_path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CleanPatchReposInput {
    server_id: Option<String>,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. patch.create
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.create", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: CreatePatchInput = parse_input(input)?;
                let file_path = validate_repo_relative_path(&req.file_path, "filePath")?;
                let patch_type = validate_patch_type(&req.r#type)?;

                let (app_id, cmp_id) = match (req.application_id, req.compose_id) {
                    (Some(a), None) if !a.is_empty() => {
                        check_entity_access(&services, &org_id, &perms, &a, "application", "create")
                            .await?;
                        (Some(a), None)
                    }
                    (None, Some(c)) if !c.is_empty() => {
                        check_entity_access(&services, &org_id, &perms, &c, "compose", "create")
                            .await?;
                        (None, Some(c))
                    }
                    _ => {
                        return Err(TrpcError::bad_request(
                            "Exactly one of applicationId or composeId must be provided",
                        ));
                    }
                };

                let patch_id = generate_id();
                let now = Utc::now().to_rfc3339();
                let sql = format!(
                    r#"
                    INSERT INTO "patch" (
                        "patchId", "type", "filePath", "enabled", "content",
                        "createdAt", "applicationId", "composeId"
                    )
                    VALUES ($1, $2::"patchType", $3, $4, $5, $6, $7, $8)
                    RETURNING {PATCH_COLS}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&patch_id)
                    .bind(patch_type)
                    .bind(&file_path)
                    .bind(req.enabled)
                    .bind(&req.content)
                    .bind(&now)
                    .bind(app_id)
                    .bind(cmp_id)
                    .fetch_one(&services.pool)
                    .await
                    .map_err(map_patch_db_err)?;

                Ok(row_to_patch(&row))
            }
        });
    }

    // 2. patch.one
    {
        let services = Arc::clone(&services);
        router.register_query("patch.one", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: PatchIdInput = parse_input(input)?;
                let row = load_patch_row(&services, &req.patch_id).await?;
                check_patch_row_access(&services, &org_id, &perms, &row, "read").await?;
                Ok(row_to_patch(&row))
            }
        });
    }

    // 3. patch.byEntityId
    {
        let services = Arc::clone(&services);
        router.register_query("patch.byEntityId", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: EntityInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "read")
                    .await?;

                let sql = if entity_type == "application" {
                    format!(
                        r#"SELECT {PATCH_COLS} FROM "patch" WHERE "applicationId" = $1 ORDER BY "filePath" ASC"#
                    )
                } else {
                    format!(
                        r#"SELECT {PATCH_COLS} FROM "patch" WHERE "composeId" = $1 ORDER BY "filePath" ASC"#
                    )
                };
                let rows = sqlx::query(&sql)
                    .bind(&req.id)
                    .fetch_all(&services.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(rows.iter().map(row_to_patch).collect()))
            }
        });
    }

    // 4. patch.update
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.update", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: UpdatePatchInput = parse_input(input)?;
                let existing = load_patch_row(&services, &req.patch_id).await?;
                check_patch_row_access(&services, &org_id, &perms, &existing, "create").await?;

                let file_path = match req.file_path {
                    Some(fp) => validate_repo_relative_path(&fp, "filePath")?,
                    None => existing.get("filePath"),
                };
                let patch_type = match req.r#type {
                    Some(t) => validate_patch_type(&t)?.to_owned(),
                    None => existing.get("type"),
                };
                let content = match req.content {
                    Some(c) => normalize_patch_content(c),
                    None => existing.get("content"),
                };
                let enabled = req.enabled.unwrap_or_else(|| existing.get("enabled"));
                let now = Utc::now().to_rfc3339();

                let sql = format!(
                    r#"
                    UPDATE "patch"
                    SET "filePath" = $2,
                        "type" = $3::"patchType",
                        "content" = $4,
                        "enabled" = $5,
                        "updatedAt" = $6
                    WHERE "patchId" = $1
                    RETURNING {PATCH_COLS}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&req.patch_id)
                    .bind(&file_path)
                    .bind(&patch_type)
                    .bind(&content)
                    .bind(enabled)
                    .bind(&now)
                    .fetch_one(&services.pool)
                    .await
                    .map_err(map_patch_db_err)?;

                Ok(row_to_patch(&row))
            }
        });
    }

    // 5. patch.delete
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.delete", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: PatchIdInput = parse_input(input)?;
                let existing = load_patch_row(&services, &req.patch_id).await?;
                check_patch_row_access(&services, &org_id, &perms, &existing, "delete").await?;

                let sql = format!(
                    r#"DELETE FROM "patch" WHERE "patchId" = $1 RETURNING {PATCH_COLS}"#
                );
                let row = sqlx::query(&sql)
                    .bind(&req.patch_id)
                    .fetch_one(&services.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(row_to_patch(&row))
            }
        });
    }

    // 6. patch.toggleEnabled
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.toggleEnabled", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: ToggleEnabledInput = parse_input(input)?;
                let existing = load_patch_row(&services, &req.patch_id).await?;
                check_patch_row_access(&services, &org_id, &perms, &existing, "create").await?;

                let now = Utc::now().to_rfc3339();
                let sql = format!(
                    r#"
                    UPDATE "patch"
                    SET "enabled" = $2, "updatedAt" = $3
                    WHERE "patchId" = $1
                    RETURNING {PATCH_COLS}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&req.patch_id)
                    .bind(req.enabled)
                    .bind(&now)
                    .fetch_one(&services.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(row_to_patch(&row))
            }
        });
    }

    // 7. patch.ensureRepo
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.ensureRepo", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: EntityInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                let info =
                    check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "create")
                        .await?;

                let repo_path = patch_repo_path(
                    &services,
                    entity_type,
                    &info.app_name,
                    info.server_id.is_some(),
                )?;
                let repo_str = repo_path.to_string_lossy().into_owned();

                let (git_url, git_branch): (Option<String>, Option<String>) =
                    if entity_type == "application" {
                        let row = sqlx::query(
                            r#"
                            SELECT "customGitUrl", "customGitBranch"
                            FROM "application"
                            WHERE "applicationId" = $1
                            LIMIT 1
                            "#,
                        )
                        .bind(&req.id)
                        .fetch_optional(&services.pool)
                        .await
                        .map_err(map_db_err)?;
                        match row {
                            Some(r) => (r.get("customGitUrl"), r.get("customGitBranch")),
                            None => (None, None),
                        }
                    } else {
                        let row = sqlx::query(
                            r#"
                            SELECT "customGitUrl", "customGitBranch"
                            FROM "compose"
                            WHERE "composeId" = $1
                            LIMIT 1
                            "#,
                        )
                        .bind(&req.id)
                        .fetch_optional(&services.pool)
                        .await
                        .map_err(map_db_err)?;
                        match row {
                            Some(r) => (r.get("customGitUrl"), r.get("customGitBranch")),
                            None => (None, None),
                        }
                    };

                let Some(url) = git_url.filter(|u| !u.is_empty()) else {
                    return Err(TrpcError::bad_request(
                        "No Git repository URL is configured for this service",
                    ));
                };
                if !(url.starts_with("https://")
                    || url.starts_with("http://")
                    || url.starts_with("ssh://")
                    || url.starts_with("git@"))
                {
                    return Err(TrpcError::bad_request("Unsupported Git repository URL scheme"));
                }

                let quoted_repo = shell_quote(&repo_str)
                    .map_err(|_| TrpcError::bad_request("Invalid repository path"))?;
                let quoted_url = shell_quote(&url)
                    .map_err(|_| TrpcError::bad_request("Invalid repository URL"))?;
                let branch_flag = match git_branch.filter(|b| !b.is_empty()) {
                    Some(b) => {
                        let qb = shell_quote(&b)
                            .map_err(|_| TrpcError::bad_request("Invalid branch name"))?;
                        format!(" --branch {qb}")
                    }
                    None => String::new(),
                };
                let cmd = format!(
                    "set -e; rm -rf -- {quoted_repo} && mkdir -p -- {quoted_repo} && git clone --depth 1{branch_flag} -- {quoted_url} {quoted_repo}"
                );

                if let Some(server_id) = info.server_id.as_deref() {
                    let target = load_server_ssh_target(&services, &org_id, &perms, server_id).await?;
                    let res = services.ssh.exec(&target, &cmd).await.map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to clone repository on remote server: {e}"),
                        )
                    })?;
                    if res.exit_code != 0 {
                        return Err(TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to clone repository: {}", res.stderr.trim()),
                        ));
                    }
                } else {
                    run_local_shell(&cmd).await?;
                }

                Ok(Value::String(repo_str))
            }
        });
    }

    // 8. patch.readRepoDirectories
    {
        let services = Arc::clone(&services);
        router.register_query("patch.readRepoDirectories", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: ReadRepoDirsInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                if !req.repo_path.is_empty() {
                    let _ = validate_repo_relative_path(&req.repo_path, "repoPath")?;
                }
                let info =
                    check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "read")
                        .await?;

                let repo_path = patch_repo_path(
                    &services,
                    entity_type,
                    &info.app_name,
                    info.server_id.is_some(),
                )?;

                if let Some(server_id) = info.server_id.as_deref() {
                    let target = load_server_ssh_target(&services, &org_id, &perms, server_id).await?;
                    let quoted_repo = shell_quote(&repo_path.to_string_lossy())
                        .map_err(|_| TrpcError::bad_request("Invalid repository path"))?;
                    let cmd = format!("git -C {quoted_repo} ls-tree -r --name-only HEAD");
                    let res = services.ssh.exec(&target, &cmd).await.map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to read repository: {e}"),
                        )
                    })?;
                    if res.exit_code != 0 {
                        return Err(TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to read repository: {}", res.stderr.trim()),
                        ));
                    }
                    let files: Vec<String> = res
                        .stdout
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect();
                    Ok(Value::Array(build_tree_from_paths(&files)))
                } else {
                    let tree = read_local_repo_dir(&repo_path, "", 0)?;
                    Ok(Value::Array(tree))
                }
            }
        });
    }

    // 9. patch.readRepoFile
    {
        let services = Arc::clone(&services);
        router.register_query("patch.readRepoFile", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: ReadRepoFileInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                let file_path = validate_repo_relative_path(&req.file_path, "filePath")?;
                let info =
                    check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "read")
                        .await?;

                let existing =
                    find_patch_by_file_path(&services, &file_path, &req.id, entity_type).await?;
                let is_delete_patch = existing
                    .as_ref()
                    .map(|r| r.get::<String, _>("type") == "delete")
                    .unwrap_or(false);

                if !is_delete_patch {
                    if let Some(row) = existing.as_ref() {
                        let content: String = row.get("content");
                        if !content.is_empty() {
                            return Ok(Value::String(content));
                        }
                    }
                }

                let repo_path = patch_repo_path(
                    &services,
                    entity_type,
                    &info.app_name,
                    info.server_id.is_some(),
                )?;

                let read_res = if let Some(server_id) = info.server_id.as_deref() {
                    let target = load_server_ssh_target(&services, &org_id, &perms, server_id).await?;
                    let quoted_repo = shell_quote(&repo_path.to_string_lossy())
                        .map_err(|_| TrpcError::bad_request("Invalid repository path"))?;
                    let quoted_spec = shell_quote(&format!("HEAD:{file_path}"))
                        .map_err(|_| TrpcError::bad_request("Invalid file path"))?;
                    let cmd = format!("git -C {quoted_repo} cat-file --filters {quoted_spec}");
                    match services.ssh.exec(&target, &cmd).await {
                        Ok(out) if out.exit_code == 0 => Ok(out.stdout),
                        Ok(out) => Err(TrpcError::new(
                            TrpcErrorCode::NotFound,
                            out.stderr.trim().to_owned(),
                        )),
                        Err(e) => Err(TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to read file: {e}"),
                        )),
                    }
                } else {
                    read_local_repo_file(&repo_path, &file_path)
                };

                match read_res {
                    Ok(content) => Ok(Value::String(content)),
                    Err(_) if is_delete_patch => {
                        Ok(Value::String(DELETE_FALLBACK_CONTENT.to_owned()))
                    }
                    Err(e) => Err(e),
                }
            }
        });
    }

    // 10. patch.saveFileAsPatch
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.saveFileAsPatch", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: SaveFileAsPatchInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                let file_path = validate_repo_relative_path(&req.file_path, "filePath")?;
                let patch_type = match req.patch_type.as_str() {
                    "create" => "create",
                    "update" => "update",
                    other => {
                        return Err(TrpcError::bad_request(format!(
                            "Invalid patchType: {other}"
                        )));
                    }
                };
                check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "create")
                    .await?;

                let existing =
                    find_patch_by_file_path(&services, &file_path, &req.id, entity_type).await?;
                let now = Utc::now().to_rfc3339();

                let row = if let Some(existing_row) = existing {
                    let patch_id: String = existing_row.get("patchId");
                    let content = normalize_patch_content(req.content);
                    let sql = format!(
                        r#"
                        UPDATE "patch"
                        SET "content" = $2, "type" = $3::"patchType", "updatedAt" = $4
                        WHERE "patchId" = $1
                        RETURNING {PATCH_COLS}
                        "#
                    );
                    sqlx::query(&sql)
                        .bind(&patch_id)
                        .bind(&content)
                        .bind(patch_type)
                        .bind(&now)
                        .fetch_one(&services.pool)
                        .await
                        .map_err(map_db_err)?
                } else {
                    let patch_id = generate_id();
                    let (app_id, cmp_id) = if entity_type == "application" {
                        (Some(req.id), None)
                    } else {
                        (None, Some(req.id))
                    };
                    let sql = format!(
                        r#"
                        INSERT INTO "patch" (
                            "patchId", "type", "filePath", "enabled", "content",
                            "createdAt", "applicationId", "composeId"
                        )
                        VALUES ($1, $2::"patchType", $3, true, $4, $5, $6, $7)
                        RETURNING {PATCH_COLS}
                        "#
                    );
                    sqlx::query(&sql)
                        .bind(&patch_id)
                        .bind(patch_type)
                        .bind(&file_path)
                        .bind(&req.content)
                        .bind(&now)
                        .bind(app_id)
                        .bind(cmp_id)
                        .fetch_one(&services.pool)
                        .await
                        .map_err(map_patch_db_err)?
                };

                Ok(row_to_patch(&row))
            }
        });
    }

    // 11. patch.markFileForDeletion
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.markFileForDeletion", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let req: MarkDeleteInput = parse_input(input)?;
                let entity_type = validate_entity_type(&req.r#type)?;
                let file_path = validate_repo_relative_path(&req.file_path, "filePath")?;
                check_entity_access(&services, &org_id, &perms, &req.id, entity_type, "create")
                    .await?;

                let existing =
                    find_patch_by_file_path(&services, &file_path, &req.id, entity_type).await?;
                let now = Utc::now().to_rfc3339();

                let row = if let Some(existing_row) = existing {
                    let patch_id: String = existing_row.get("patchId");
                    let sql = format!(
                        r#"
                        UPDATE "patch"
                        SET "type" = 'delete'::"patchType", "content" = '', "updatedAt" = $2
                        WHERE "patchId" = $1
                        RETURNING {PATCH_COLS}
                        "#
                    );
                    sqlx::query(&sql)
                        .bind(&patch_id)
                        .bind(&now)
                        .fetch_one(&services.pool)
                        .await
                        .map_err(map_db_err)?
                } else {
                    let patch_id = generate_id();
                    let (app_id, cmp_id) = if entity_type == "application" {
                        (Some(req.id), None)
                    } else {
                        (None, Some(req.id))
                    };
                    let sql = format!(
                        r#"
                        INSERT INTO "patch" (
                            "patchId", "type", "filePath", "enabled", "content",
                            "createdAt", "applicationId", "composeId"
                        )
                        VALUES ($1, 'delete'::"patchType", $2, true, '', $3, $4, $5)
                        RETURNING {PATCH_COLS}
                        "#
                    );
                    sqlx::query(&sql)
                        .bind(&patch_id)
                        .bind(&file_path)
                        .bind(&now)
                        .bind(app_id)
                        .bind(cmp_id)
                        .fetch_one(&services.pool)
                        .await
                        .map_err(map_patch_db_err)?
                };

                Ok(row_to_patch(&row))
            }
        });
    }

    // 12. patch.cleanPatchRepos (adminProcedure)
    {
        let services = Arc::clone(&services);
        router.register_mutation("patch.cleanPatchRepos", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                if !matches!(perms.role.as_str(), "owner" | "admin") {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Admin access required",
                    ));
                }
                let req: CleanPatchReposInput = parse_input(input)?;

                if let Some(server_id) = req.server_id.as_deref().filter(|s| !s.is_empty()) {
                    let target = load_server_ssh_target(&services, &org_id, &perms, server_id).await?;
                    let base = patch_repos_base(&services, true);
                    let quoted_base = shell_quote(&base.to_string_lossy())
                        .map_err(|_| TrpcError::bad_request("Invalid patch repos path"))?;
                    let cmd = format!("rm -rf -- {quoted_base}/* 2>/dev/null || true");
                    let _ = services.ssh.exec(&target, &cmd).await.map_err(|e| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            format!("Failed to clean remote patch repos: {e}"),
                        )
                    })?;
                } else {
                    let base = patch_repos_base(&services, false);
                    if let Ok(entries) = std::fs::read_dir(&base) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if let Ok(ft) = entry.file_type() {
                                if ft.is_dir() && !ft.is_symlink() {
                                    let _ = std::fs::remove_dir_all(&path);
                                } else {
                                    let _ = std::fs::remove_file(&path);
                                }
                            }
                        }
                    }
                }

                Ok(Value::Bool(true))
            }
        });
    }
}
