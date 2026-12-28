//! Port of upstream `swarm` tRPC router (5 procedures).
//!
//! Security invariants:
//! - Enforces `docker:read` RBAC + `can_access_server` on every procedure.
//! - Cross-org or nonexistent `serverId` lookups fail closed with `NOT_FOUND`.
//! - `nodeId`, `appName` entries, and `containerId` inputs are strictly validated
//!   against leading `-` and shell metacharacters, and remote args use `shell_quote`.
//! - Never fabricates fake node lists, services, or stats: honest Docker errors are returned.
//! - Zero database transactions are held across Docker or SSH calls.

use std::sync::Arc;

use dogploy_trpc::{TrpcContext, TrpcError, TrpcRouter};
use serde::Deserialize;
use serde_json::Value;

use crate::api::cluster::{
    load_authorized_server_target, parse_json_lines, run_local_docker_swarm,
    run_remote_docker_swarm, sq, validate_safe_docker_id, AuthorizedServerTarget,
};
use crate::api::context::{parse_input, require_org_ctx, require_permission, AppServices};

const CONTAINER_STATS_FORMAT: &str = r#"{"BlockIO":"{{.BlockIO}}","CPUPerc":"{{.CPUPerc}}","Container":"{{.Container}}","ID":"{{.ID}}","MemPerc":"{{.MemPerc}}","MemUsage":"{{.MemUsage}}","Name":"{{.Name}}","NetIO":"{{.NetIO}}"}"#;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeInfoInput {
    node_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppInfosInput {
    app_name: Vec<String>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ContainerStatsInput {
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    container_id: Option<String>,
}

async fn authorize_swarm(
    services: &AppServices,
    ctx: &TrpcContext,
    server_id: Option<&str>,
) -> Result<Option<AuthorizedServerTarget>, TrpcError> {
    let (_session, _org_id, perms) = require_org_ctx(services, ctx).await?;
    require_permission(&perms, "docker", "read")?;
    load_authorized_server_target(services, &perms, server_id).await
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. swarm.getNodes
    {
        let svc = Arc::clone(&services);
        router.register_query("swarm.getNodes", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input)?;
                let target = authorize_swarm(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let stdout = match target.as_ref() {
                    Some(t) => {
                        run_remote_docker_swarm(
                            &svc,
                            &t.ssh_target,
                            "docker node ls --format '{{json .}}'",
                        )
                        .await?
                    }
                    None => {
                        run_local_docker_swarm(&["node", "ls", "--format", "{{json .}}"]).await?
                    }
                };

                Ok(Value::Array(parse_json_lines(&stdout)?))
            }
        });
    }

    // 2. swarm.getNodeInfo
    {
        let svc = Arc::clone(&services);
        router.register_query("swarm.getNodeInfo", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: NodeInfoInput = parse_input(input)?;
                validate_safe_docker_id(&parsed.node_id, "nodeId")?;

                let target = authorize_swarm(&svc, &ctx, parsed.server_id.as_deref()).await?;
                let node_q = sq(&parsed.node_id, "nodeId")?;

                let stdout = match target.as_ref() {
                    Some(t) => {
                        run_remote_docker_swarm(
                            &svc,
                            &t.ssh_target,
                            &format!("docker node inspect {node_q} --format '{{{{json .}}}}'"),
                        )
                        .await?
                    }
                    None => {
                        run_local_docker_swarm(&[
                            "node",
                            "inspect",
                            &parsed.node_id,
                            "--format",
                            "{{json .}}",
                        ])
                        .await?
                    }
                };

                let trimmed = stdout.trim();
                if trimmed.is_empty() {
                    return Err(TrpcError::new(
                        dogploy_trpc::TrpcErrorCode::NotFound,
                        "Node not found",
                    ));
                }

                serde_json::from_str::<Value>(trimmed).map_err(|err| {
                    TrpcError::new(
                        dogploy_trpc::TrpcErrorCode::InternalServerError,
                        format!("Failed to parse Docker node info: {err}"),
                    )
                })
            }
        });
    }

    // 3. swarm.getNodeApps
    {
        let svc = Arc::clone(&services);
        router.register_query("swarm.getNodeApps", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input)?;
                let target = authorize_swarm(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let stdout = match target.as_ref() {
                    Some(t) => {
                        run_remote_docker_swarm(
                            &svc,
                            &t.ssh_target,
                            "docker service ls --format '{{json .}}'",
                        )
                        .await?
                    }
                    None => {
                        run_local_docker_swarm(&["service", "ls", "--format", "{{json .}}"]).await?
                    }
                };

                let apps: Vec<Value> = parse_json_lines(&stdout)?
                    .into_iter()
                    .filter(|svc_val| {
                        svc_val
                            .get("Name")
                            .and_then(Value::as_str)
                            .map(|name| !name.starts_with("dokploy-"))
                            .unwrap_or(true)
                    })
                    .collect();

                Ok(Value::Array(apps))
            }
        });
    }

    // 4. swarm.getAppInfos
    {
        let svc = Arc::clone(&services);
        router.register_query("swarm.getAppInfos", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: AppInfosInput = parse_input(input)?;
                for name in &parsed.app_name {
                    validate_safe_docker_id(name, "appName")?;
                }

                let target = authorize_swarm(&svc, &ctx, parsed.server_id.as_deref()).await?;

                if parsed.app_name.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let stdout = match target.as_ref() {
                    Some(t) => {
                        let mut quoted = Vec::with_capacity(parsed.app_name.len());
                        for name in &parsed.app_name {
                            quoted.push(sq(name, "appName")?);
                        }
                        let cmd = format!(
                            "docker service ps {} --format '{{{{json .}}}}' --no-trunc",
                            quoted.join(" ")
                        );
                        run_remote_docker_swarm(&svc, &t.ssh_target, &cmd).await?
                    }
                    None => {
                        let mut args: Vec<&str> = Vec::with_capacity(parsed.app_name.len() + 5);
                        args.push("service");
                        args.push("ps");
                        for name in &parsed.app_name {
                            args.push(name.as_str());
                        }
                        args.extend(["--format", "{{json .}}", "--no-trunc"]);
                        run_local_docker_swarm(&args).await?
                    }
                };

                Ok(Value::Array(parse_json_lines(&stdout)?))
            }
        });
    }

    // 5. swarm.getContainerStats
    {
        let svc = Arc::clone(&services);
        router.register_query("swarm.getContainerStats", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ContainerStatsInput = parse_input(input)?;
                if let Some(ref cid) = parsed.container_id {
                    validate_safe_docker_id(cid, "containerId")?;
                }

                let target = authorize_swarm(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let stdout = match target.as_ref() {
                    Some(t) => {
                        let cid_part = match parsed.container_id.as_deref() {
                            Some(cid) => format!(" {}", sq(cid, "containerId")?),
                            None => String::new(),
                        };
                        let fmt_q = sq(CONTAINER_STATS_FORMAT, "format")?;
                        let cmd = format!("docker stats --no-stream --format {fmt_q}{cid_part}");
                        run_remote_docker_swarm(&svc, &t.ssh_target, &cmd).await?
                    }
                    None => {
                        let mut args = vec!["stats", "--no-stream", "--format", CONTAINER_STATS_FORMAT];
                        if let Some(cid) = parsed.container_id.as_deref() {
                            args.push(cid);
                        }
                        run_local_docker_swarm(&args).await?
                    }
                };

                Ok(Value::Array(parse_json_lines(&stdout)?))
            }
        });
    }
}
