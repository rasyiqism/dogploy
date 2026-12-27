//! Authorized WebSocket interactive terminal endpoints:
//! - `/docker-container-terminal`
//! - `/terminal`

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use dogploy_runtime::{shell_quote, SshPtyHandle, SshTarget, StreamChunk};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::api::AppServices;
use crate::routes::AppState;
use crate::ws::authorize::{
    ensure_docker_access_ws, ensure_terminal_access_ws, is_valid_container_id, is_valid_shell,
    load_ws_ssh_target, parse_resize_message, parse_terminal_size, require_org_ctx_ws,
    verify_container_belongs_to_service, ws_error,
};

const IO_BUF_BYTES: usize = 4096;

/// `GET /docker-container-terminal?containerId=...&activeWay=sh&serverId=...&serviceId=...&cols=80&rows=30`
pub async fn docker_container_terminal_ws(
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

    let shell = params.get("activeWay").map(String::as_str).unwrap_or("sh");
    if !is_valid_shell(shell) {
        return ws_error(StatusCode::BAD_REQUEST, "Invalid shell specified");
    }

    let server_id = params
        .get("serverId")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "local");
    let service_id = params
        .get("serviceId")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let (cols, rows) = parse_terminal_size(
        params.get("cols").map(String::as_str),
        params.get("rows").map(String::as_str),
    );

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
            false,
        )
        .await
        {
            return resp;
        }
    }

    let container_id = container_id.to_owned();
    let shell = shell.to_owned();
    let services = Arc::clone(&state.services);

    ws.on_upgrade(move |socket| {
        handle_docker_container_terminal(socket, services, ssh_target, container_id, shell, cols, rows)
    })
}

async fn handle_docker_container_terminal(
    socket: WebSocket,
    services: Arc<AppServices>,
    ssh_target: Option<SshTarget>,
    container_id: String,
    shell: String,
    cols: u32,
    rows: u32,
) {
    if let Some(target) = ssh_target {
        let pty = match services.ssh.open_pty(&target, cols, rows).await {
            Ok(p) => p,
            Err(err) => {
                let mut socket = socket;
                let _ = socket
                    .send(Message::Text(format!("SSH error: {err}").into()))
                    .await;
                let _ = socket.close().await;
                return;
            }
        };

        let (Ok(quoted_cid), Ok(quoted_shell)) =
            (shell_quote(&container_id), shell_quote(&shell))
        else {
            let mut socket = socket;
            let _ = socket.send(Message::Text("Invalid container arguments".into())).await;
            let _ = pty.close().await;
            let _ = socket.close().await;
            return;
        };
        let init_cmd = format!("exec docker exec -it -w / {quoted_cid} {quoted_shell}\n");
        if let Err(err) = pty.write(init_cmd.as_bytes()).await {
            let mut socket = socket;
            let _ = socket
                .send(Message::Text(format!("SSH write error: {err}").into()))
                .await;
            let _ = pty.close().await;
            let _ = socket.close().await;
            return;
        }

        bridge_ssh_pty(socket, pty).await;
        return;
    }

    let mut child = match Command::new("docker")
        .args(["exec", "-i", "-w", "/", &container_id, &shell])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            let mut socket = socket;
            let _ = socket
                .send(Message::Text(format!("Docker exec error: {err}").into()))
                .await;
            let _ = socket.close().await;
            return;
        }
    };

    let (mut ws_sender, mut ws_receiver) = socket.split();
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    let mut out_buf = vec![0u8; IO_BUF_BYTES];
    let mut err_buf = vec![0u8; IO_BUF_BYTES];

    loop {
        tokio::select! {
            res = async {
                match stdout.as_mut() {
                    Some(s) => s.read(&mut out_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&out_buf[..n]).into_owned();
                        if ws_sender.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            res = async {
                match stderr.as_mut() {
                    Some(s) => s.read(&mut err_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(0) => stderr = None,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&err_buf[..n]).into_owned();
                        if ws_sender.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => stderr = None,
                }
            }
            incoming = ws_receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if parse_resize_message(&text).is_some() {
                            continue;
                        }
                        if let Some(ref mut w) = stdin {
                            if w.write_all(text.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Some(ref mut w) = stdin {
                            if w.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if ws_sender.send(Message::Pong(p)).await.is_err() {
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
    let _ = ws_sender.close().await;
}

/// `GET /terminal?serverId=...&cols=80&rows=30`
///
/// Opens an interactive SSH PTY session using `dogploy_runtime::SshPtyHandle::split()`.
pub async fn terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let auth = match require_org_ctx_ws(&state, &headers).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let Some(server_id) = params
        .get("serverId")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return ws_error(StatusCode::BAD_REQUEST, "serverId not provided");
    };

    let (cols, rows) = parse_terminal_size(
        params.get("cols").map(String::as_str),
        params.get("rows").map(String::as_str),
    );

    if let Err(resp) =
        ensure_terminal_access_ws(&state.services, &auth.org_id, &auth.perms, server_id).await
    {
        return resp;
    }

    if server_id == "local" {
        return ws_error(
            StatusCode::BAD_REQUEST,
            "Local SSH terminal requires configured local SSH key",
        );
    }

    let target = match load_ws_ssh_target(&state.services, &auth.org_id, server_id).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let services = Arc::clone(&state.services);
    ws.on_upgrade(move |socket| handle_ssh_terminal(socket, services, target, cols, rows))
}

async fn handle_ssh_terminal(
    socket: WebSocket,
    services: Arc<AppServices>,
    target: SshTarget,
    cols: u32,
    rows: u32,
) {
    let pty = match services.ssh.open_pty(&target, cols, rows).await {
        Ok(p) => p,
        Err(err) => {
            let mut socket = socket;
            let _ = socket
                .send(Message::Text(format!("SSH connection error: {err}").into()))
                .await;
            let _ = socket.close().await;
            return;
        }
    };

    bridge_ssh_pty(socket, pty).await;
}

/// Concurrently bridges a WebSocket and an `SshPtyHandle` using `.split()`,
/// aborting the peer task and closing the SSH channel cleanly when either side closes.
async fn bridge_ssh_pty(socket: WebSocket, pty: SshPtyHandle) {
    let (mut pty_reader, pty_writer) = pty.split();
    let pty_writer = Arc::new(pty_writer);
    let (mut ws_sender, mut ws_receiver) = socket.split();

    let writer_close = Arc::clone(&pty_writer);

    let mut read_task = tokio::spawn(async move {
        while let Some(chunk) = pty_reader.read().await {
            let bytes = match chunk {
                StreamChunk::Stdout(b) | StreamChunk::Stderr(b) => b,
            };
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if ws_sender.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
        let _ = ws_sender.close().await;
    });

    let mut write_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_receiver.next().await {
            match msg {
                Message::Text(text) => {
                    if let Some((cols, rows)) = parse_resize_message(&text) {
                        let _ = pty_writer.resize(cols, rows).await;
                        continue;
                    }
                    if pty_writer.write(text.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Message::Binary(bytes) => {
                    if pty_writer.write(&bytes).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = &mut read_task => {
            write_task.abort();
        }
        _ = &mut write_task => {
            read_task.abort();
        }
    }

    let _ = writer_close.close().await;
}
