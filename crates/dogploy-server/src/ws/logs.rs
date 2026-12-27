//! Authorized WebSocket log streaming endpoints:
//! - `/listen-deployment`
//! - `/drawer-logs`
//! - `/docker-container-logs`

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use dogploy_runtime::{shell_quote, SshTarget, StreamChunk};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::api::AppServices;
use crate::routes::AppState;
use crate::ws::authorize::{
    authorize_deployment_log_ws, ensure_docker_access_ws, ensure_server_access_ws,
    is_valid_container_id, is_valid_search, is_valid_since, is_valid_tail, load_ws_ssh_target,
    require_org_ctx_ws, verify_container_belongs_to_service, ws_error,
};

const STREAM_CHANNEL_CAPACITY: usize = 128;

/// `GET /listen-deployment?logPath=...&serverId=...`
///
/// Streams live deployment logs confined under `logs_path()` locally or
/// `/etc/dokploy/logs/` remotely.
pub async fn listen_deployment_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let auth = match require_org_ctx_ws(&state, &headers).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let Some(log_path) = params
        .get("logPath")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return ws_error(StatusCode::BAD_REQUEST, "logPath not provided");
    };

    let server_id = params
        .get("serverId")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "local");

    let canonical_local = match authorize_deployment_log_ws(
        &state.services,
        &auth.org_id,
        &auth.perms,
        log_path,
        server_id,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let ssh_target = if let Some(srv_id) = server_id {
        if let Err(resp) =
            ensure_server_access_ws(&state.services, &auth.org_id, &auth.perms, srv_id).await
        {
            return resp;
        }
        match load_ws_ssh_target(&state.services, &auth.org_id, srv_id).await {
            Ok(t) => Some(t),
            Err(resp) => return resp,
        }
    } else {
        None
    };

    let log_path_owned = log_path.to_owned();
    let services = Arc::clone(&state.services);

    ws.on_upgrade(move |socket| {
        handle_listen_deployment(socket, services, canonical_local, log_path_owned, ssh_target)
    })
}

async fn handle_listen_deployment(
    socket: WebSocket,
    services: Arc<AppServices>,
    canonical_local: Option<PathBuf>,
    log_path: String,
    ssh_target: Option<SshTarget>,
) {
    if let Some(target) = ssh_target {
        let Ok(quoted_path) = shell_quote(&log_path) else {
            let mut socket = socket;
            let _ = socket.send(Message::Text("Invalid log path".into())).await;
            let _ = socket.close().await;
            return;
        };
        let cmd = format!("tail -n +1 -f -- {quoted_path}");
        stream_remote_command(socket, services, target, cmd).await;
        return;
    }

    let Some(path) = canonical_local else {
        let mut socket = socket;
        let _ = socket.send(Message::Text("Log file not found".into())).await;
        let _ = socket.close().await;
        return;
    };

    let mut cmd = Command::new("tail");
    cmd.args(["-n", "+1", "-f", "--"])
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    stream_local_command(socket, cmd, None).await;
}

/// `GET /drawer-logs`
///
/// Authorized tRPC v11 WebSocket subscription endpoint.
pub async fn drawer_logs_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_org_ctx_ws(&state, &headers).await {
        return resp;
    }

    ws.on_upgrade(handle_drawer_logs)
}

async fn handle_drawer_logs(socket: WebSocket) {
    let (mut sender, mut receiver) = socket.split();

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    let err_payload = json!({
                        "error": { "code": -32700, "message": "Parse error" }
                    });
                    if sender
                        .send(Message::Text(err_payload.to_string().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };

                let id = value.get("id").cloned().unwrap_or(serde_json::Value::Null);
                let method = value.get("method").and_then(|v| v.as_str()).unwrap_or("");

                if method == "subscription.stop" {
                    let stopped = json!({
                        "id": id,
                        "result": { "type": "stopped" }
                    });
                    if sender
                        .send(Message::Text(stopped.to_string().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }

                let not_found = json!({
                    "id": id,
                    "error": {
                        "code": -32004,
                        "message": "Subscription procedure not supported on drawer-logs"
                    }
                });
                if sender
                    .send(Message::Text(not_found.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Ping(payload) => {
                if sender.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
}

/// `GET /docker-container-logs?containerId=...&tail=100&since=all&search=...&serverId=...&runType=...&serviceId=...`
///
/// Streams Docker container or Swarm service logs with strict argument validation
/// and POSIX shell quoting for remote SSH commands.
pub async fn docker_container_logs_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let auth = match require_org_ctx_ws(&state, &headers).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let Some(container_id) = params
        .get("containerId")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return ws_error(StatusCode::BAD_REQUEST, "containerId not provided");
    };
    if !is_valid_container_id(container_id) {
        return ws_error(StatusCode::BAD_REQUEST, "Invalid container ID format");
    }

    let tail = params.get("tail").map(String::as_str).unwrap_or("100");
    if !is_valid_tail(tail) {
        return ws_error(StatusCode::BAD_REQUEST, "Invalid tail parameter");
    }

    let since = params.get("since").map(String::as_str).unwrap_or("all");
    if !is_valid_since(since) {
        return ws_error(StatusCode::BAD_REQUEST, "Invalid since parameter");
    }

    let search = params.get("search").map(String::as_str).unwrap_or("");
    if !search.is_empty() && !is_valid_search(search) {
        return ws_error(StatusCode::BAD_REQUEST, "Invalid search parameter");
    }

    let server_id = params
        .get("serverId")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "local");
    let service_id = params
        .get("serviceId")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let is_swarm = params.get("runType").map(String::as_str) == Some("swarm");

    let service_app_name = match ensure_docker_access_ws(
        &state.services,
        &auth.org_id,
        &auth.perms,
        server_id,
        service_id,
    )
    .await
    {
        Ok(name) => name,
        Err(resp) => return resp,
    };

    let ssh_target = if let Some(srv_id) = server_id {
        match load_ws_ssh_target(&state.services, &auth.org_id, srv_id).await {
            Ok(t) => Some(t),
            Err(resp) => return resp,
        }
    } else {
        None
    };

    if let Some(ref app_name) = service_app_name {
        if let Err(resp) = verify_container_belongs_to_service(
            &state.services,
            ssh_target.as_ref(),
            container_id,
            app_name,
            is_swarm,
        )
        .await
        {
            return resp;
        }
    }

    let container_id = container_id.to_owned();
    let tail = tail.to_owned();
    let since = since.to_owned();
    let search = search.to_owned();
    let services = Arc::clone(&state.services);

    ws.on_upgrade(move |socket| {
        handle_docker_container_logs(
            socket,
            services,
            ssh_target,
            container_id,
            tail,
            since,
            search,
            is_swarm,
        )
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_docker_container_logs(
    socket: WebSocket,
    services: Arc<AppServices>,
    ssh_target: Option<SshTarget>,
    container_id: String,
    tail: String,
    since: String,
    search: String,
    is_swarm: bool,
) {
    if let Some(target) = ssh_target {
        let mut args = vec![
            "docker".to_owned(),
            if is_swarm { "service" } else { "container" }.to_owned(),
            "logs".to_owned(),
            "--timestamps".to_owned(),
        ];
        if is_swarm {
            args.push("--raw".to_owned());
        }
        args.push("--tail".to_owned());
        args.push(tail);
        if since != "all" {
            args.push("--since".to_owned());
            args.push(since);
        }
        args.push("--follow".to_owned());
        args.push(container_id);

        let quoted_args: Result<Vec<String>, _> = args.iter().map(|a| shell_quote(a)).collect();
        let Ok(quoted_args) = quoted_args else {
            let mut socket = socket;
            let _ = socket.send(Message::Text("Invalid log arguments".into())).await;
            let _ = socket.close().await;
            return;
        };
        let base_cmd = quoted_args.join(" ");
        let cmd = if search.is_empty() {
            base_cmd
        } else {
            let Ok(quoted_search) = shell_quote(&search) else {
                let mut socket = socket;
                let _ = socket.send(Message::Text("Invalid search parameter".into())).await;
                let _ = socket.close().await;
                return;
            };
            format!("{base_cmd} 2>&1 | grep --line-buffered -iF -- {quoted_search}")
        };

        stream_remote_command(socket, services, target, cmd).await;
        return;
    }

    let mut cmd = Command::new("docker");
    cmd.arg(if is_swarm { "service" } else { "container" })
        .arg("logs")
        .arg("--timestamps");
    if is_swarm {
        cmd.arg("--raw");
    }
    cmd.arg("--tail").arg(&tail);
    if since != "all" {
        cmd.arg("--since").arg(&since);
    }
    cmd.arg("--follow")
        .arg(&container_id)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let filter = (!search.is_empty()).then(|| search.to_ascii_lowercase());
    stream_local_command(socket, cmd, filter).await;
}

async fn stream_local_command(
    socket: WebSocket,
    mut cmd: Command,
    search_lower: Option<String>,
) {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let mut socket = socket;
            let _ = socket
                .send(Message::Text(format!("Failed to start stream: {err}").into()))
                .await;
            let _ = socket.close().await;
            return;
        }
    };

    let (tx, mut rx) = mpsc::channel::<String>(STREAM_CHANNEL_CAPACITY);

    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        let filter = search_lower.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if let Some(ref needle) = filter {
                    if !line.to_ascii_lowercase().contains(needle) {
                        continue;
                    }
                }
                if tx_out.send(format!("{line}\n")).await.is_err() {
                    break;
                }
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx.clone();
        let filter = search_lower;
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if let Some(ref needle) = filter {
                    if !line.to_ascii_lowercase().contains(needle) {
                        continue;
                    }
                }
                if tx_err.send(format!("{line}\n")).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            chunk = rx.recv() => {
                match chunk {
                    Some(text) => {
                        if sender.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        if sender.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    let _ = child.kill().await;
    let _ = sender.close().await;
}

async fn stream_remote_command(
    socket: WebSocket,
    services: Arc<AppServices>,
    target: SshTarget,
    command: String,
) {
    let (tx, mut rx) = mpsc::channel::<String>(STREAM_CHANNEL_CAPACITY);

    let ssh_task = tokio::spawn(async move {
        let res = services
            .ssh
            .exec_streaming(&target, &command, |chunk| {
                let bytes = match chunk {
                    StreamChunk::Stdout(b) | StreamChunk::Stderr(b) => b,
                };
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let _ = tx.try_send(text);
            })
            .await;
        if let Err(err) = res {
            let _ = tx.try_send(format!("\nSSH error: {err}\n"));
        }
    });

    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            chunk = rx.recv() => {
                match chunk {
                    Some(text) => {
                        if sender.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        if sender.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    ssh_task.abort();
    let _ = sender.close().await;
}
