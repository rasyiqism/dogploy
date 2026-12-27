//! Port of upstream `network` tRPC router — 9 procedures total:
//! `all`, `one`, `create`, `remove`, `inspect`, `import`, `recreate`, `resync`, `networksToSync`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use dogploy_runtime::SshTarget;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, AppServices,
};
use crate::api::docker_resources::{
    authorize_docker, quote_arg, run_local_docker, run_remote_cmd, sanitize_error_message,
};

const RESERVED_NETWORKS: &[&str] = &[
    "bridge",
    "host",
    "none",
    "ingress",
    "docker_gwbridge",
    "dokploy-network",
];

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkIdInput {
    network_id: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct IpamConfigInput {
    #[serde(default)]
    subnet: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    ip_range: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct IpamInput {
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    config: Option<Vec<IpamConfigInput>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateNetworkInput {
    name: String,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    internal: Option<bool>,
    #[serde(default)]
    attachable: Option<bool>,
    #[serde(rename = "enableIPv4", default)]
    enable_ipv4: Option<bool>,
    #[serde(rename = "enableIPv6", default)]
    enable_ipv6: Option<bool>,
    #[serde(default)]
    mtu: Option<i32>,
    #[serde(default)]
    ipam: Option<IpamInput>,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportNetworksInput {
    #[serde(default)]
    server_id: Option<String>,
    names: Vec<String>,
}

struct NetworkRow {
    network_id: String,
    name: String,
    docker_id: Option<String>,
    driver: String,
    internal: bool,
    attachable: bool,
    enable_ipv4: bool,
    enable_ipv6: bool,
    mtu: Option<i32>,
    ipam: Value,
    created_at: String,
    organization_id: String,
    server_id: Option<String>,
}

impl NetworkRow {
    fn from_sql(row: &sqlx::postgres::PgRow) -> Self {
        Self {
            network_id: row.get("networkId"),
            name: row.get("name"),
            docker_id: row.get("dockerId"),
            driver: row.get("driver"),
            internal: row.get("internal"),
            attachable: row.get("attachable"),
            enable_ipv4: row.get("enableIPv4"),
            enable_ipv6: row.get("enableIPv6"),
            mtu: row.get("mtu"),
            ipam: row.get::<Option<Value>, _>("ipam").unwrap_or_else(|| json!({})),
            created_at: row.get("createdAt"),
            organization_id: row.get("organizationId"),
            server_id: row.get("serverId"),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "networkId": self.network_id,
            "name": self.name,
            "dockerId": self.docker_id,
            "driver": self.driver,
            "internal": self.internal,
            "attachable": self.attachable,
            "enableIPv4": self.enable_ipv4,
            "enableIPv6": self.enable_ipv6,
            "mtu": self.mtu,
            "ipam": self.ipam,
            "createdAt": self.created_at,
            "organizationId": self.organization_id,
            "serverId": self.server_id,
        })
    }
}

struct DockerNetworkInfo {
    id: Option<String>,
    name: String,
    driver: String,
    internal: bool,
    attachable: bool,
    ingress: bool,
    enable_ipv4: bool,
    enable_ipv6: bool,
    mtu: Option<i32>,
    ipam_driver: Option<String>,
    ipam_config: Vec<(Option<String>, Option<String>, Option<String>)>,
}

impl DockerNetworkInfo {
    fn from_value(v: &Value) -> Option<Self> {
        let name = v.get("Name").and_then(Value::as_str)?.to_owned();
        let driver = v
            .get("Driver")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mtu = v
            .get("Options")
            .and_then(|o| o.get("com.docker.network.driver.mtu"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<i32>().ok());
        let ipam_driver = v
            .get("IPAM")
            .and_then(|i| i.get("Driver"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let ipam_config = v
            .get("IPAM")
            .and_then(|i| i.get("Config"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|c| {
                        (
                            c.get("Subnet").and_then(Value::as_str).map(str::to_owned),
                            c.get("Gateway").and_then(Value::as_str).map(str::to_owned),
                            c.get("IPRange").and_then(Value::as_str).map(str::to_owned),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        Some(Self {
            id: v.get("Id").and_then(Value::as_str).map(str::to_owned),
            name,
            driver,
            internal: v.get("Internal").and_then(Value::as_bool).unwrap_or(false),
            attachable: v.get("Attachable").and_then(Value::as_bool).unwrap_or(false),
            ingress: v.get("Ingress").and_then(Value::as_bool).unwrap_or(false),
            enable_ipv4: v.get("EnableIPv4").and_then(Value::as_bool).unwrap_or(true),
            enable_ipv6: v.get("EnableIPv6").and_then(Value::as_bool).unwrap_or(false),
            mtu,
            ipam_driver,
            ipam_config,
        })
    }

    fn is_importable(&self) -> bool {
        !RESERVED_NETWORKS.contains(&self.name.as_str())
            && !self.ingress
            && (self.driver == "bridge" || self.driver == "overlay")
    }

    fn ipam_json(&self) -> Value {
        let config: Vec<Value> = self
            .ipam_config
            .iter()
            .map(|(subnet, gateway, ip_range)| {
                let mut obj = serde_json::Map::new();
                if let Some(s) = subnet {
                    obj.insert("subnet".to_owned(), Value::String(s.clone()));
                }
                if let Some(g) = gateway {
                    obj.insert("gateway".to_owned(), Value::String(g.clone()));
                }
                if let Some(r) = ip_range {
                    obj.insert("ipRange".to_owned(), Value::String(r.clone()));
                }
                Value::Object(obj)
            })
            .collect();
        let mut ipam = serde_json::Map::new();
        if let Some(d) = &self.ipam_driver {
            ipam.insert("driver".to_owned(), Value::String(d.clone()));
        }
        ipam.insert("config".to_owned(), Value::Array(config));
        Value::Object(ipam)
    }

    fn subnets(&self) -> Vec<String> {
        self.ipam_config
            .iter()
            .filter_map(|(subnet, _, _)| subnet.clone())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
}

fn validate_network_name(name: &str) -> Result<(), TrpcError> {
    if name.is_empty() || name.len() > 128 || name.starts_with('-') {
        return Err(TrpcError::bad_request("Invalid network name"));
    }
    if name.contains('\0')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request("Invalid network name"));
    }
    Ok(())
}

fn validate_network_id_token(id: &str) -> Result<(), TrpcError> {
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('-')
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(TrpcError::bad_request("Invalid Docker network ID"));
    }
    Ok(())
}

fn validate_driver(driver: &str) -> Result<(), TrpcError> {
    if driver != "bridge" && driver != "overlay" {
        return Err(TrpcError::bad_request(
            "Invalid network driver; must be 'bridge' or 'overlay'",
        ));
    }
    Ok(())
}

fn validate_ipam_driver(driver: &str) -> Result<(), TrpcError> {
    if driver.is_empty()
        || driver.len() > 64
        || driver.starts_with('-')
        || driver.contains('\0')
        || !driver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request("Invalid IPAM driver"));
    }
    Ok(())
}

fn validate_ip_addr(value: &str, label: &str) -> Result<(), TrpcError> {
    if value.is_empty()
        || value.len() > 64
        || value.starts_with('-')
        || value.contains('\0')
        || value.parse::<IpAddr>().is_err()
    {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    }
    Ok(())
}

fn validate_cidr(value: &str, label: &str) -> Result<(), TrpcError> {
    if value.is_empty() || value.len() > 64 || value.starts_with('-') || value.contains('\0') {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    }
    let Some((ip_part, prefix_part)) = value.split_once('/') else {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    };
    let Ok(ip) = ip_part.parse::<IpAddr>() else {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    };
    let Ok(prefix) = prefix_part.parse::<u8>() else {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    };
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(TrpcError::bad_request(format!("Invalid {label}")));
    }
    Ok(())
}

fn validate_mtu(mtu: i32) -> Result<(), TrpcError> {
    if !(68..=65535).contains(&mtu) {
        return Err(TrpcError::bad_request(
            "MTU must be between 68 and 65535",
        ));
    }
    Ok(())
}

fn validate_ipam(ipam: &Option<IpamInput>) -> Result<Value, TrpcError> {
    let Some(ipam) = ipam else {
        return Ok(json!({}));
    };
    let mut obj = serde_json::Map::new();
    if let Some(driver) = ipam.driver.as_deref().filter(|d| !d.is_empty()) {
        validate_ipam_driver(driver)?;
        obj.insert("driver".to_owned(), Value::String(driver.to_owned()));
    }
    if let Some(configs) = &ipam.config {
        let mut out_configs = Vec::with_capacity(configs.len());
        for entry in configs {
            let subnet = entry.subnet.as_deref().filter(|s| !s.is_empty());
            let gateway = entry.gateway.as_deref().filter(|s| !s.is_empty());
            let ip_range = entry.ip_range.as_deref().filter(|s| !s.is_empty());
            if subnet.is_none() && (gateway.is_some() || ip_range.is_some()) {
                return Err(TrpcError::bad_request(
                    "Gateway and IP range require a subnet",
                ));
            }
            let mut c = serde_json::Map::new();
            if let Some(s) = subnet {
                validate_cidr(s, "subnet")?;
                c.insert("subnet".to_owned(), Value::String(s.to_owned()));
            }
            if let Some(g) = gateway {
                validate_ip_addr(g, "gateway")?;
                c.insert("gateway".to_owned(), Value::String(g.to_owned()));
            }
            if let Some(r) = ip_range {
                validate_cidr(r, "ipRange")?;
                c.insert("ipRange".to_owned(), Value::String(r.to_owned()));
            }
            if !c.is_empty() {
                out_configs.push(Value::Object(c));
            }
        }
        obj.insert("config".to_owned(), Value::Array(out_configs));
    }
    Ok(Value::Object(obj))
}

async fn find_network_by_id(services: &AppServices, network_id: &str) -> Result<NetworkRow, TrpcError> {
    if network_id.is_empty() {
        return Err(TrpcError::bad_request("networkId is required"));
    }
    let row = sqlx::query(
        r#"
        SELECT
            "networkId",
            "name",
            "dockerId",
            "driver"::text AS "driver",
            "internal",
            "attachable",
            "enableIPv4",
            "enableIPv6",
            "mtu",
            "ipam",
            "createdAt",
            "organizationId",
            "serverId"
        FROM "network"
        WHERE "networkId" = $1
        LIMIT 1
        "#,
    )
    .bind(network_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
    };
    Ok(NetworkRow::from_sql(&row))
}

async fn find_networks_by_server(
    services: &AppServices,
    organization_id: &str,
    server_id: Option<&str>,
) -> Result<Vec<NetworkRow>, TrpcError> {
    let rows = match server_id {
        Some(sid) => {
            sqlx::query(
                r#"
                SELECT
                    "networkId",
                    "name",
                    "dockerId",
                    "driver"::text AS "driver",
                    "internal",
                    "attachable",
                    "enableIPv4",
                    "enableIPv6",
                    "mtu",
                    "ipam",
                    "createdAt",
                    "organizationId",
                    "serverId"
                FROM "network"
                WHERE "organizationId" = $1 AND "serverId" = $2
                ORDER BY "createdAt" DESC
                "#,
            )
            .bind(organization_id)
            .bind(sid)
            .fetch_all(&services.pool)
            .await
            .map_err(map_db_err)?
        }
        None => {
            sqlx::query(
                r#"
                SELECT
                    "networkId",
                    "name",
                    "dockerId",
                    "driver"::text AS "driver",
                    "internal",
                    "attachable",
                    "enableIPv4",
                    "enableIPv6",
                    "mtu",
                    "ipam",
                    "createdAt",
                    "organizationId",
                    "serverId"
                FROM "network"
                WHERE "organizationId" = $1 AND "serverId" IS NULL
                ORDER BY "createdAt" DESC
                "#,
            )
            .bind(organization_id)
            .fetch_all(&services.pool)
            .await
            .map_err(map_db_err)?
        }
    };
    Ok(rows.iter().map(NetworkRow::from_sql).collect())
}

fn is_fixed_docker_token(arg: &str) -> bool {
    matches!(
        arg,
        "network"
            | "ls"
            | "inspect"
            | "create"
            | "rm"
            | "--format"
            | "--driver"
            | "--internal"
            | "--attachable"
            | "--ipv4=false"
            | "--ipv6"
            | "--opt"
            | "--ipam-driver"
            | "--subnet"
            | "--gateway"
            | "--ip-range"
    )
}

async fn run_docker_args(
    services: &AppServices,
    target: Option<&SshTarget>,
    args: &[String],
) -> Result<(String, String), TrpcError> {
    match target {
        Some(t) => {
            let mut quoted = Vec::with_capacity(args.len() + 1);
            quoted.push("docker".to_owned());
            for arg in args {
                if is_fixed_docker_token(arg) {
                    quoted.push(arg.clone());
                } else {
                    quoted.push(quote_arg(arg, "docker argument")?);
                }
            }
            let cmd = quoted.join(" ");
            run_remote_cmd(services, t, &cmd).await
        }
        None => {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_local_docker(&refs, None).await
        }
    }
}

async fn list_docker_networks(
    services: &AppServices,
    target: Option<&SshTarget>,
) -> Result<Vec<DockerNetworkInfo>, TrpcError> {
    let (stdout, _) = run_docker_args(
        services,
        target,
        &[
            "network".to_owned(),
            "ls".to_owned(),
            "--format".to_owned(),
            "{{.ID}}".to_owned(),
        ],
    )
    .await
    .map_err(|err| TrpcError::bad_request(sanitize_error_message(&err.message)))?;

    let mut ids = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_network_id_token(trimmed)?;
        ids.push(trimmed.to_owned());
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut inspect_args = Vec::with_capacity(ids.len() + 2);
    inspect_args.push("network".to_owned());
    inspect_args.push("inspect".to_owned());
    inspect_args.extend(ids);

    let (inspect_out, _) = run_docker_args(services, target, &inspect_args)
        .await
        .map_err(|err| TrpcError::bad_request(sanitize_error_message(&err.message)))?;

    let parsed: Vec<Value> = serde_json::from_str(inspect_out.trim())
        .map_err(|_| TrpcError::bad_request("Failed to parse Docker network list"))?;
    Ok(parsed
        .iter()
        .filter_map(DockerNetworkInfo::from_value)
        .collect())
}

async fn inspect_docker_network_raw(
    services: &AppServices,
    target: Option<&SshTarget>,
    name: &str,
) -> Result<Value, TrpcError> {
    validate_network_name(name)?;
    let (stdout, _) = run_docker_args(
        services,
        target,
        &["network".to_owned(), "inspect".to_owned(), name.to_owned()],
    )
    .await
    .map_err(|err| TrpcError::bad_request(sanitize_error_message(&err.message)))?;

    let parsed: Value = serde_json::from_str(stdout.trim())
        .map_err(|_| TrpcError::bad_request("Failed to parse Docker network inspect output"))?;
    if let Some(first) = parsed.as_array().and_then(|arr| arr.first()) {
        return Ok(first.clone());
    }
    if parsed.is_object() {
        return Ok(parsed);
    }
    Err(TrpcError::bad_request("Docker network inspect returned empty result"))
}

struct CreateDockerSpec<'a> {
    name: &'a str,
    driver: &'a str,
    internal: bool,
    attachable: bool,
    enable_ipv4: bool,
    enable_ipv6: bool,
    mtu: Option<i32>,
    ipam: &'a Value,
}

async fn create_docker_network(
    services: &AppServices,
    target: Option<&SshTarget>,
    spec: &CreateDockerSpec<'_>,
) -> Result<Option<String>, TrpcError> {
    validate_network_name(spec.name)?;
    validate_driver(spec.driver)?;
    if let Some(mtu) = spec.mtu {
        validate_mtu(mtu)?;
    }

    let mut args = vec![
        "network".to_owned(),
        "create".to_owned(),
        "--driver".to_owned(),
        spec.driver.to_owned(),
    ];
    if spec.internal {
        args.push("--internal".to_owned());
    }
    if spec.attachable {
        args.push("--attachable".to_owned());
    }
    if !spec.enable_ipv4 {
        args.push("--ipv4=false".to_owned());
    }
    if spec.enable_ipv6 {
        args.push("--ipv6".to_owned());
    }
    if let Some(mtu) = spec.mtu {
        args.push("--opt".to_owned());
        args.push(format!("com.docker.network.driver.mtu={mtu}"));
    }
    if let Some(ipam_driver) = spec.ipam.get("driver").and_then(Value::as_str) {
        if !ipam_driver.is_empty() {
            validate_ipam_driver(ipam_driver)?;
            args.push("--ipam-driver".to_owned());
            args.push(ipam_driver.to_owned());
        }
    }
    if let Some(configs) = spec.ipam.get("config").and_then(Value::as_array) {
        for c in configs {
            if let Some(subnet) = c.get("subnet").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                validate_cidr(subnet, "subnet")?;
                args.push("--subnet".to_owned());
                args.push(subnet.to_owned());
            }
            if let Some(gateway) = c.get("gateway").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                validate_ip_addr(gateway, "gateway")?;
                args.push("--gateway".to_owned());
                args.push(gateway.to_owned());
            }
            if let Some(ip_range) = c.get("ipRange").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                validate_cidr(ip_range, "ipRange")?;
                args.push("--ip-range".to_owned());
                args.push(ip_range.to_owned());
            }
        }
    }
    args.push(spec.name.to_owned());

    let (stdout, _) = run_docker_args(services, target, &args)
        .await
        .map_err(|err| TrpcError::bad_request(sanitize_error_message(&err.message)))?;

    let docker_id = stdout.lines().next().map(str::trim).filter(|s| !s.is_empty());
    Ok(docker_id.map(str::to_owned))
}

async fn remove_docker_network(
    services: &AppServices,
    target: Option<&SshTarget>,
    name: &str,
) -> Result<(), TrpcError> {
    validate_network_name(name)?;
    match run_docker_args(
        services,
        target,
        &["network".to_owned(), "rm".to_owned(), name.to_owned()],
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(err) => {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("no such network") || lower.contains("not found") {
                return Ok(());
            }
            Err(TrpcError::bad_request(sanitize_error_message(&err.message)))
        }
    }
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. network.all
    {
        let svc = Arc::clone(&services);
        router.register_query("network.all", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let server_id = normalize_server_id(parsed.server_id.as_deref());
                let rows = find_networks_by_server(&svc, &org_id, server_id).await?;
                Ok(Value::Array(rows.iter().map(NetworkRow::to_json).collect()))
            }
        });
    }

    // 2. network.one
    {
        let svc = Arc::clone(&services);
        router.register_query("network.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: NetworkIdInput = parse_input(input)?;
                let row = find_network_by_id(&svc, &parsed.network_id).await?;
                if row.organization_id != org_id {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                }
                Ok(row.to_json())
            }
        });
    }

    // 3. network.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("network.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: CreateNetworkInput = parse_input(input)?;
                let (_session, perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;

                let name = parsed.name.trim().to_owned();
                validate_network_name(&name)?;
                let driver = parsed.driver.unwrap_or_else(|| "bridge".to_owned());
                validate_driver(&driver)?;
                let internal = parsed.internal.unwrap_or(false);
                let attachable = parsed.attachable.unwrap_or(false);
                let enable_ipv4 = parsed.enable_ipv4.unwrap_or(true);
                let enable_ipv6 = parsed.enable_ipv6.unwrap_or(false);
                if !enable_ipv4 && !enable_ipv6 {
                    return Err(TrpcError::bad_request("IPv4 or IPv6 must be enabled"));
                }
                if let Some(mtu) = parsed.mtu {
                    validate_mtu(mtu)?;
                }
                let ipam = validate_ipam(&parsed.ipam)?;
                let server_id = normalize_server_id(parsed.server_id.as_deref()).map(str::to_owned);

                // Run Docker/SSH command outside any DB transaction.
                let docker_id = create_docker_network(
                    &svc,
                    target.as_ref(),
                    &CreateDockerSpec {
                        name: &name,
                        driver: &driver,
                        internal,
                        attachable,
                        enable_ipv4,
                        enable_ipv6,
                        mtu: parsed.mtu,
                        ipam: &ipam,
                    },
                )
                .await?;

                let network_id = generate_id();
                let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
                let row = sqlx::query(
                    r#"
                    INSERT INTO "network" (
                        "networkId",
                        "name",
                        "dockerId",
                        "driver",
                        "internal",
                        "attachable",
                        "enableIPv4",
                        "enableIPv6",
                        "mtu",
                        "ipam",
                        "createdAt",
                        "organizationId",
                        "serverId"
                    )
                    VALUES ($1, $2, $3, $4::"networkDriver", $5, $6, $7, $8, $9, $10, $11, $12, $13)
                    RETURNING
                        "networkId",
                        "name",
                        "dockerId",
                        "driver"::text AS "driver",
                        "internal",
                        "attachable",
                        "enableIPv4",
                        "enableIPv6",
                        "mtu",
                        "ipam",
                        "createdAt",
                        "organizationId",
                        "serverId"
                    "#,
                )
                .bind(&network_id)
                .bind(&name)
                .bind(&docker_id)
                .bind(&driver)
                .bind(internal)
                .bind(attachable)
                .bind(enable_ipv4)
                .bind(enable_ipv6)
                .bind(parsed.mtu)
                .bind(&ipam)
                .bind(&created_at)
                .bind(&perms.organization_id)
                .bind(&server_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(NetworkRow::from_sql(&row).to_json())
            }
        });
    }

    // 4. network.networksToSync
    {
        let svc = Arc::clone(&services);
        router.register_query("network.networksToSync", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let (_session, perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                let server_id = normalize_server_id(parsed.server_id.as_deref());

                let docker_networks = list_docker_networks(&svc, target.as_ref()).await?;
                let existing =
                    find_networks_by_server(&svc, &perms.organization_id, server_id).await?;
                let existing_names: HashSet<&str> =
                    existing.iter().map(|r| r.name.as_str()).collect();
                let docker_by_name: HashMap<&str, &DockerNetworkInfo> = docker_networks
                    .iter()
                    .map(|d| (d.name.as_str(), d))
                    .collect();

                let importable: Vec<Value> = docker_networks
                    .iter()
                    .filter(|d| d.is_importable() && !existing_names.contains(d.name.as_str()))
                    .map(|d| {
                        json!({
                            "name": d.name,
                            "driver": d.driver,
                            "internal": d.internal,
                            "attachable": d.attachable,
                            "subnets": d.subnets(),
                        })
                    })
                    .collect();

                let missing: Vec<Value> = existing
                    .iter()
                    .filter(|row| !docker_by_name.contains_key(row.name.as_str()))
                    .map(|row| {
                        json!({
                            "networkId": row.network_id,
                            "name": row.name,
                        })
                    })
                    .collect();

                let changed: Vec<Value> = existing
                    .iter()
                    .filter_map(|row| {
                        let stored_docker_id = row.docker_id.as_deref()?;
                        let docker_net = docker_by_name.get(row.name.as_str())?;
                        let current_id = docker_net.id.as_deref()?;
                        if current_id == stored_docker_id {
                            return None;
                        }
                        Some(json!({
                            "networkId": row.network_id,
                            "name": row.name,
                            "driver": docker_net.driver,
                            "internal": docker_net.internal,
                            "attachable": docker_net.attachable,
                        }))
                    })
                    .collect();

                Ok(json!({
                    "importable": importable,
                    "missing": missing,
                    "changed": changed,
                }))
            }
        });
    }

    // 5. network.import
    {
        let svc = Arc::clone(&services);
        router.register_mutation("network.import", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ImportNetworksInput = parse_input(input)?;
                let (_session, perms, target) =
                    authorize_docker(&svc, &ctx, parsed.server_id.as_deref()).await?;
                if parsed.names.is_empty() {
                    return Err(TrpcError::bad_request("At least one network name is required"));
                }
                for name in &parsed.names {
                    validate_network_name(name)?;
                }

                let server_id = normalize_server_id(parsed.server_id.as_deref());
                let existing =
                    find_networks_by_server(&svc, &perms.organization_id, server_id).await?;
                let mut existing_names: HashSet<String> =
                    existing.into_iter().map(|r| r.name).collect();

                let mut imported = Vec::new();
                let mut errors = Vec::new();

                for name in parsed.names {
                    if existing_names.contains(&name) {
                        errors.push(json!({ "name": name, "error": "Already imported" }));
                        continue;
                    }
                    let raw = match inspect_docker_network_raw(&svc, target.as_ref(), &name).await {
                        Ok(v) => v,
                        Err(err) => {
                            errors.push(json!({
                                "name": name,
                                "error": sanitize_error_message(&err.message),
                            }));
                            continue;
                        }
                    };
                    let Some(info) = DockerNetworkInfo::from_value(&raw) else {
                        errors.push(json!({ "name": name, "error": "Failed to inspect network" }));
                        continue;
                    };
                    if !info.is_importable() {
                        errors.push(json!({
                            "name": name,
                            "error": "Network is reserved or not supported",
                        }));
                        continue;
                    }

                    let network_id = generate_id();
                    let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
                    sqlx::query(
                        r#"
                        INSERT INTO "network" (
                            "networkId",
                            "name",
                            "dockerId",
                            "driver",
                            "internal",
                            "attachable",
                            "enableIPv4",
                            "enableIPv6",
                            "mtu",
                            "ipam",
                            "createdAt",
                            "organizationId",
                            "serverId"
                        )
                        VALUES ($1, $2, $3, $4::"networkDriver", $5, $6, $7, $8, $9, $10, $11, $12, $13)
                        "#,
                    )
                    .bind(&network_id)
                    .bind(&info.name)
                    .bind(&info.id)
                    .bind(&info.driver)
                    .bind(info.internal)
                    .bind(info.attachable)
                    .bind(info.enable_ipv4)
                    .bind(info.enable_ipv6)
                    .bind(info.mtu)
                    .bind(info.ipam_json())
                    .bind(&created_at)
                    .bind(&perms.organization_id)
                    .bind(server_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                    existing_names.insert(name.clone());
                    imported.push(name);
                }

                Ok(json!({
                    "imported": imported,
                    "errors": errors,
                }))
            }
        });
    }

    // 6. network.inspect
    {
        let svc = Arc::clone(&services);
        router.register_query("network.inspect", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: NetworkIdInput = parse_input(input)?;
                let (_session, perms, _) = authorize_docker(&svc, &ctx, None).await?;
                let row = find_network_by_id(&svc, &parsed.network_id).await?;
                if row.organization_id != perms.organization_id {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                }
                let (_s, _p, target) =
                    authorize_docker(&svc, &ctx, row.server_id.as_deref()).await?;
                inspect_docker_network_raw(&svc, target.as_ref(), &row.name).await
            }
        });
    }

    // 7. network.recreate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("network.recreate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: NetworkIdInput = parse_input(input)?;
                let (_session, perms, _) = authorize_docker(&svc, &ctx, None).await?;
                let row = find_network_by_id(&svc, &parsed.network_id).await?;
                if row.organization_id != perms.organization_id {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                }
                let (_s, _p, target) =
                    authorize_docker(&svc, &ctx, row.server_id.as_deref()).await?;

                let docker_id = create_docker_network(
                    &svc,
                    target.as_ref(),
                    &CreateDockerSpec {
                        name: &row.name,
                        driver: &row.driver,
                        internal: row.internal,
                        attachable: row.attachable,
                        enable_ipv4: row.enable_ipv4,
                        enable_ipv6: row.enable_ipv6,
                        mtu: row.mtu,
                        ipam: &row.ipam,
                    },
                )
                .await?;

                let updated = sqlx::query(
                    r#"
                    UPDATE "network"
                    SET "dockerId" = $1
                    WHERE "networkId" = $2 AND "organizationId" = $3
                    RETURNING
                        "networkId",
                        "name",
                        "dockerId",
                        "driver"::text AS "driver",
                        "internal",
                        "attachable",
                        "enableIPv4",
                        "enableIPv6",
                        "mtu",
                        "ipam",
                        "createdAt",
                        "organizationId",
                        "serverId"
                    "#,
                )
                .bind(&docker_id)
                .bind(&row.network_id)
                .bind(&perms.organization_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(updated) = updated else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                };
                Ok(NetworkRow::from_sql(&updated).to_json())
            }
        });
    }

    // 8. network.resync
    {
        let svc = Arc::clone(&services);
        router.register_mutation("network.resync", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: NetworkIdInput = parse_input(input)?;
                let (_session, perms, _) = authorize_docker(&svc, &ctx, None).await?;
                let row = find_network_by_id(&svc, &parsed.network_id).await?;
                if row.organization_id != perms.organization_id {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                }
                let (_s, _p, target) =
                    authorize_docker(&svc, &ctx, row.server_id.as_deref()).await?;

                let raw = inspect_docker_network_raw(&svc, target.as_ref(), &row.name).await?;
                let Some(info) = DockerNetworkInfo::from_value(&raw) else {
                    return Err(TrpcError::bad_request("Failed to inspect Docker network"));
                };
                validate_driver(&info.driver)?;

                let updated = sqlx::query(
                    r#"
                    UPDATE "network"
                    SET
                        "name" = $1,
                        "dockerId" = $2,
                        "driver" = $3::"networkDriver",
                        "internal" = $4,
                        "attachable" = $5,
                        "enableIPv4" = $6,
                        "enableIPv6" = $7,
                        "mtu" = $8,
                        "ipam" = $9
                    WHERE "networkId" = $10 AND "organizationId" = $11
                    RETURNING
                        "networkId",
                        "name",
                        "dockerId",
                        "driver"::text AS "driver",
                        "internal",
                        "attachable",
                        "enableIPv4",
                        "enableIPv6",
                        "mtu",
                        "ipam",
                        "createdAt",
                        "organizationId",
                        "serverId"
                    "#,
                )
                .bind(&info.name)
                .bind(&info.id)
                .bind(&info.driver)
                .bind(info.internal)
                .bind(info.attachable)
                .bind(info.enable_ipv4)
                .bind(info.enable_ipv6)
                .bind(info.mtu)
                .bind(info.ipam_json())
                .bind(&row.network_id)
                .bind(&perms.organization_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(updated) = updated else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                };
                Ok(NetworkRow::from_sql(&updated).to_json())
            }
        });
    }

    // 9. network.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("network.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: NetworkIdInput = parse_input(input)?;
                let (_session, perms, _) = authorize_docker(&svc, &ctx, None).await?;
                let row = find_network_by_id(&svc, &parsed.network_id).await?;
                if row.organization_id != perms.organization_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Not authorized to delete this network",
                    ));
                }
                let (_s, _p, target) =
                    authorize_docker(&svc, &ctx, row.server_id.as_deref()).await?;

                remove_docker_network(&svc, target.as_ref(), &row.name).await?;

                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "network"
                    WHERE "networkId" = $1 AND "organizationId" = $2
                    RETURNING
                        "networkId",
                        "name",
                        "dockerId",
                        "driver"::text AS "driver",
                        "internal",
                        "attachable",
                        "enableIPv4",
                        "enableIPv6",
                        "mtu",
                        "ipam",
                        "createdAt",
                        "organizationId",
                        "serverId"
                    "#,
                )
                .bind(&row.network_id)
                .bind(&perms.organization_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(deleted) = deleted else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Network not found"));
                };
                Ok(NetworkRow::from_sql(&deleted).to_json())
            }
        });
    }
}
