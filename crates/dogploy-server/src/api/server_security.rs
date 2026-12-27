//! Port of upstream `serverSecurity` tRPC router — 12 procedures:
//! `activity`, `banIp`, `configureFail2ban`, `disconnectSession`, `exposedPorts`,
//! `fail2banStatus`, `pendingUpdates`, `removeAuthorizedKey`, `setFail2banEnabled`,
//! `sshSecurity`, `unbanIp`, `updateSshSettings`.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD};
use base64::Engine as _;
use dogploy_auth::{can_access_server, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};

const SUDO_PREAMBLE: &str = r#"SUDO=""; if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -n"; fi"#;
const FAIL2BAN_CONFIG_PATH: &str = "/etc/fail2ban/jail.d/dokploy.local";
const FAIL2BAN_DAEMON_CONFIG_PATH: &str = "/etc/fail2ban/fail2ban.d/dokploy.local";
const FAIL2BAN_MANUAL_JAIL: &str = "dokploy-manual";
const SSHD_DROPIN_PATH: &str = "/etc/ssh/sshd_config.d/00-dokploy.conf";
const SSHD_DROPIN_BACKUP_PATH: &str = "/etc/ssh/sshd_config.d/.00-dokploy.conf.prev";
const SSHD_MAIN_BACKUP_PATH: &str = "/etc/ssh/sshd_config.dokploy.bak";
const SSH_REVERT_DELAY_SECONDS: u64 = 60;
const SSH_PENDING_MARKER_PATH: &str = "/run/dokploy-ssh-pending";
const SSH_CONFIRM_ATTEMPTS: u32 = 5;

const DEFAULT_BANTIME: i64 = 3600;
const DEFAULT_FINDTIME: i64 = 600;
const DEFAULT_MAXRETRY: i64 = 5;

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerInput {
    server_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigureFail2banInput {
    server_id: String,
    bantime: i64,
    findtime: i64,
    maxretry: i64,
    ignoreip: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetFail2banEnabledInput {
    server_id: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BanIpInput {
    server_id: String,
    ip: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnbanIpInput {
    server_id: String,
    jail: String,
    ip: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSshSettingsInput {
    server_id: String,
    password_authentication: bool,
    permit_root_login: String,
    max_auth_tries: i64,
    #[serde(default)]
    port: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveAuthorizedKeyInput {
    server_id: String,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisconnectSessionInput {
    server_id: String,
    terminal: String,
    #[serde(default)]
    ban_ip: Option<String>,
}

// ---------------------------------------------------------------------------
// Internal server record & authorization
// ---------------------------------------------------------------------------

struct AuthorizedServer {
    target: SshTarget,
    public_key: Option<String>,
}

async fn load_authorized_server(
    services: &AppServices,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<AuthorizedServer, TrpcError> {
    if server_id.is_empty() {
        return Err(TrpcError::bad_request("serverId is required"));
    }

    let row = sqlx::query(
        r#"
        SELECT
            s."serverId",
            s."organizationId",
            s."ipAddress",
            s."port",
            s."username",
            s."sshKeyId",
            k."privateKey" AS private_key,
            k."publicKey" AS public_key
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };

    let server_org_id: String = row.get("organizationId");
    if server_org_id != perms.organization_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }

    let ssh_key_id: Option<String> = row.get("sshKeyId");
    let encrypted_key: Option<String> = row.get("private_key");
    if ssh_key_id.is_none() || encrypted_key.as_deref().is_none_or(str::is_empty) {
        return Err(TrpcError::new(
            TrpcErrorCode::PreconditionFailed,
            "This server has no SSH key configured",
        ));
    }

    let private_key_pem = services
        .cipher
        .decrypt(encrypted_key.as_deref().unwrap_or_default())
        .map_err(|_| TrpcError::bad_request("Failed to decrypt server SSH key"))?;

    let port_i32: i32 = row.get("port");
    let port =
        u16::try_from(port_i32).map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;

    Ok(AuthorizedServer {
        target: SshTarget {
            server_id: row.get("serverId"),
            host: row.get("ipAddress"),
            port,
            username: row.get("username"),
            private_key_pem,
            host_key_fingerprint: None,
        },
        public_key: row.get("public_key"),
    })
}

// ---------------------------------------------------------------------------
// Strict validators & quoting helpers
// ---------------------------------------------------------------------------

fn quote_arg(value: &str, label: &str) -> Result<String, TrpcError> {
    shell_quote(value).map_err(|_| TrpcError::bad_request(format!("Invalid {label}")))
}

fn validate_ip(raw: &str) -> Result<IpAddr, TrpcError> {
    raw.parse::<IpAddr>()
        .map_err(|_| TrpcError::bad_request("Invalid IP address"))
}

fn is_valid_ip_or_cidr(raw: &str) -> bool {
    if raw.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((addr_str, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    match addr_str.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix <= 32,
        Ok(IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn validate_jail(raw: &str) -> Result<(), TrpcError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(TrpcError::bad_request("Invalid jail name"));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return Err(TrpcError::bad_request("Invalid jail name"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid jail name"));
    }
    Ok(())
}

fn validate_terminal(raw: &str) -> Result<(), TrpcError> {
    let rest = if let Some(r) = raw.strip_prefix("pts/") {
        r
    } else if let Some(r) = raw.strip_prefix("tty") {
        r
    } else {
        return Err(TrpcError::bad_request("Invalid terminal"));
    };
    if rest.is_empty() || rest.len() > 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TrpcError::bad_request("Invalid terminal"));
    }
    Ok(())
}

fn validate_fingerprint(raw: &str) -> Result<(), TrpcError> {
    let Some(b64) = raw.strip_prefix("SHA256:") else {
        return Err(TrpcError::bad_request("Invalid key fingerprint"));
    };
    if b64.len() != 43
        || !b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(TrpcError::bad_request("Invalid key fingerprint"));
    }
    Ok(())
}

fn fingerprint_from_openssh_public_key(public_key: &str) -> Option<String> {
    let blob_b64 = public_key.split_whitespace().nth(1)?;
    let blob = BASE64.decode(blob_b64).ok()?;
    let digest = Sha256::digest(&blob);
    Some(format!("SHA256:{}", BASE64_NO_PAD.encode(digest)))
}

fn sanitize_err_message(msg: &str) -> String {
    if msg.contains("enc:v1:") || msg.contains("PRIVATE KEY") {
        return "Remote command failed".to_owned();
    }
    msg.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("Remote command failed")
        .to_owned()
}

async fn run_remote(
    services: &AppServices,
    target: &SshTarget,
    script: &str,
) -> Result<String, TrpcError> {
    let full = format!("{SUDO_PREAMBLE}\n{script}");
    let output = services
        .ssh
        .exec(target, &full)
        .await
        .map_err(|err| TrpcError::bad_request(sanitize_err_message(&err.to_string())))?;
    if output.exit_code != 0 {
        let msg = if !output.stderr.trim().is_empty() {
            sanitize_err_message(&output.stderr)
        } else {
            format!("Remote command failed (exit {})", output.exit_code)
        };
        return Err(TrpcError::bad_request(msg));
    }
    Ok(output.stdout)
}

async fn get_panel_ips(services: &AppServices) -> Result<Vec<String>, TrpcError> {
    let ips: Vec<Option<String>> =
        sqlx::query_scalar(r#"SELECT "serverIp" FROM "webServerSettings""#)
            .fetch_all(&services.pool)
            .await
            .map_err(map_db_err)?;
    Ok(ips
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && is_valid_ip_or_cidr(s))
        .collect())
}

// ---------------------------------------------------------------------------
// Output parsers
// ---------------------------------------------------------------------------

fn split_sections(output: &str) -> HashMap<String, Vec<String>> {
    let mut sections: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;
    for line in output.lines() {
        if let Some(name) = line.strip_prefix("<<") {
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                sections.entry(name.to_owned()).or_default();
                current = Some(name.to_owned());
                continue;
            }
        }
        if let Some(ref key) = current {
            if !line.trim().is_empty() {
                sections.entry(key.clone()).or_default().push(line.to_owned());
            }
        }
    }
    sections
}

fn parse_kv(lines: Option<&Vec<String>>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(lines) = lines {
        for line in lines {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }
    map
}

fn parse_fail2ban_config(lines: &[String]) -> Option<Value> {
    if lines.is_empty() {
        return None;
    }
    let mut bantime = DEFAULT_BANTIME;
    let mut findtime = DEFAULT_FINDTIME;
    let mut maxretry = DEFAULT_MAXRETRY;
    let mut ignoreip: Vec<String> = Vec::new();
    let mut section = String::new();

    for line in lines {
        let trimmed = line.trim();
        if let Some(hdr) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = hdr.to_owned();
            continue;
        }
        if section != "DEFAULT" {
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        match key {
            "bantime" => {
                if let Ok(n) = val.parse::<i64>() {
                    bantime = n;
                }
            }
            "findtime" => {
                if let Ok(n) = val.parse::<i64>() {
                    findtime = n;
                }
            }
            "maxretry" => {
                if let Ok(n) = val.parse::<i64>() {
                    maxretry = n;
                }
            }
            "ignoreip" => {
                ignoreip = val
                    .split_whitespace()
                    .filter(|ip| *ip != "127.0.0.1/8" && *ip != "::1")
                    .map(str::to_owned)
                    .collect();
            }
            _ => {}
        }
    }

    Some(json!({
        "bantime": bantime,
        "findtime": findtime,
        "maxretry": maxretry,
        "ignoreip": ignoreip,
    }))
}

fn parse_ban_with_time(line: &str) -> Option<(String, String, Option<String>, bool)> {
    // Format: "<ip> YYYY-MM-DD HH:MM:SS + <duration> = <expires>"
    let (ip, rest) = line.split_once(' ')?;
    let (banned_part, after_plus) = rest.split_once(" + ")?;
    let (duration_str, expires_str) = after_plus.split_once(" = ")?;
    let banned_at = banned_part.trim();
    if banned_at.len() < 19 {
        return None;
    }
    let permanent = duration_str.trim() == "-1";
    let expires_at = if permanent {
        None
    } else {
        Some(expires_str.trim().to_owned())
    };
    Some((ip.to_owned(), banned_at.to_owned(), expires_at, permanent))
}

fn known_port_info(proto: &str, port: u16) -> (Option<&'static str>, &'static str, u8) {
    match (proto, port) {
        ("tcp", 22) => (Some("SSH"), "info", 3),
        ("tcp", 80) => (Some("HTTP (Traefik)"), "info", 3),
        ("tcp", 443) => (Some("HTTPS (Traefik)"), "info", 3),
        ("udp", 443) => (Some("HTTP/3 (Traefik)"), "info", 3),
        ("tcp", 2375) => (Some("Docker API (unencrypted)"), "critical", 0),
        ("tcp", 2376) => (Some("Docker API (TLS)"), "high", 1),
        ("tcp", 2377) => (Some("Docker Swarm management"), "high", 1),
        ("tcp", 7946) | ("udp", 7946) => {
            (Some("Docker Swarm node communication"), "high", 1)
        }
        ("udp", 4789) => (Some("Docker Swarm overlay network (VXLAN)"), "high", 1),
        ("tcp", 8080) => (Some("Traefik dashboard"), "high", 1),
        ("tcp", 5432) => (Some("PostgreSQL"), "high", 1),
        ("tcp", 3306) => (Some("MySQL / MariaDB"), "high", 1),
        ("tcp", 27017) => (Some("MongoDB"), "high", 1),
        ("tcp", 6379) => (Some("Redis"), "high", 1),
        ("tcp", 4500) => (Some("Dokploy monitoring"), "info", 3),
        _ => (None, "medium", 2),
    }
}

fn parse_docker_ports(lines: Option<&Vec<String>>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(lines) = lines else { return map };
    for line in lines {
        let Some((name, ports)) = line.split_once('\t') else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        for chunk in ports.split(',') {
            let Some((_, right)) = chunk.split_once("->") else {
                continue;
            };
            let proto = if right.contains("/udp") {
                "udp"
            } else if right.contains("/tcp") {
                "tcp"
            } else {
                continue;
            };
            let before_arrow = chunk.split("->").next().unwrap_or_default();
            let Some((_, port_str)) = before_arrow.rsplit_once(':') else {
                continue;
            };
            if let Ok(port) = port_str.trim().parse::<u16>() {
                map.insert(format!("{proto}/{port}"), name.to_owned());
            }
        }
    }
    map
}

fn is_loopback(host: &str) -> bool {
    host.starts_with("127.") || host == "::1" || host == "localhost"
}

fn extract_ss_process(tail: &str) -> Option<String> {
    let idx = tail.find("users:((\"")?;
    let rest = &tail[idx + 9..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

// ---------------------------------------------------------------------------
// Router registration (12 procedures)
// ---------------------------------------------------------------------------

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. serverSecurity.fail2banStatus
    {
        let svc = Arc::clone(&services);
        router.register_query("serverSecurity.fail2banStatus", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = format!(
                    r#"
installed=false; command -v fail2ban-client >/dev/null 2>&1 && installed=true
active=false; $SUDO systemctl is-active --quiet fail2ban 2>/dev/null && active=true
echo "<<status"
echo "installed=$installed"
echo "active=$active"
echo "<<jails"
if [ "$active" = true ]; then
	jails=$($SUDO fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ' ' | tr ',' ' ')
	for jail in $jails; do
		out=$($SUDO fail2ban-client status "$jail" 2>/dev/null)
		failed=$(echo "$out" | sed -n 's/.*Currently failed:[[:space:]]*//p')
		total=$(echo "$out" | sed -n 's/.*Total banned:[[:space:]]*//p')
		banned=$(echo "$out" | sed -n 's/.*Banned IP list:[[:space:]]*//p')
		echo "$jail|$failed|$total|$banned"
	done
fi
echo "<<bans"
if [ "$active" = true ]; then
	for jail in $jails; do
		$SUDO fail2ban-client get "$jail" banip --with-time 2>/dev/null | while IFS= read -r line; do
			[ -n "$line" ] && echo "$jail|$line"
		done
	done
fi
echo "<<config"
if [ -f {FAIL2BAN_CONFIG_PATH} ]; then $SUDO cat {FAIL2BAN_CONFIG_PATH}; fi
"#
                );

                let output = run_remote(&svc, &server.target, &script).await?;
                let sections = split_sections(&output);
                let status = parse_kv(sections.get("status"));

                let mut bans: BTreeMap<String, Value> = BTreeMap::new();
                let mut jails: Vec<Value> = Vec::new();

                if let Some(jail_lines) = sections.get("jails") {
                    for line in jail_lines {
                        let mut parts = line.splitn(4, '|');
                        let name = parts.next().unwrap_or_default().to_owned();
                        let failed = parts
                            .next()
                            .and_then(|s| s.trim().parse::<i64>().ok())
                            .unwrap_or(0);
                        let total = parts
                            .next()
                            .and_then(|s| s.trim().parse::<i64>().ok())
                            .unwrap_or(0);
                        let banned_str = parts.next().unwrap_or_default();
                        let banned_ips: Vec<&str> = banned_str.split_whitespace().collect();
                        for ip in &banned_ips {
                            bans.insert(
                                format!("{name}|{ip}"),
                                json!({
                                    "ip": ip,
                                    "jail": name,
                                    "bannedAt": Value::Null,
                                    "expiresAt": Value::Null,
                                    "permanent": false,
                                }),
                            );
                        }
                        jails.push(json!({
                            "name": name,
                            "currentlyFailed": failed,
                            "currentlyBanned": banned_ips.len(),
                            "totalBanned": total,
                        }));
                    }
                }

                if let Some(ban_lines) = sections.get("bans") {
                    for line in ban_lines {
                        if let Some((jail, rest)) = line.split_once('|') {
                            if let Some((ip, banned_at, expires_at, permanent)) =
                                parse_ban_with_time(rest)
                            {
                                bans.insert(
                                    format!("{jail}|{ip}"),
                                    json!({
                                        "ip": ip,
                                        "jail": jail,
                                        "bannedAt": banned_at,
                                        "expiresAt": expires_at,
                                        "permanent": permanent,
                                    }),
                                );
                            }
                        }
                    }
                }

                let parsed_config = sections
                    .get("config")
                    .and_then(|lines| parse_fail2ban_config(lines));
                let managed = parsed_config.is_some();
                let config = parsed_config.unwrap_or_else(|| {
                    json!({
                        "bantime": DEFAULT_BANTIME,
                        "findtime": DEFAULT_FINDTIME,
                        "maxretry": DEFAULT_MAXRETRY,
                        "ignoreip": [],
                    })
                });
                let panel_ips = get_panel_ips(&svc).await?;

                Ok(json!({
                    "installed": status.get("installed").map(String::as_str) == Some("true"),
                    "active": status.get("active").map(String::as_str) == Some("true"),
                    "managedByDokploy": managed,
                    "config": config,
                    "jails": jails,
                    "bans": bans.into_values().collect::<Vec<_>>(),
                    "panelIps": panel_ips,
                }))
            }
        });
    }

    // 2. serverSecurity.configureFail2ban
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.configureFail2ban", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: ConfigureFail2banInput = parse_input(input)?;

                if !(parsed.bantime == -1 || (60..=31_536_000).contains(&parsed.bantime)) {
                    return Err(TrpcError::bad_request(
                        "bantime must be -1 or between 60 and 31536000",
                    ));
                }
                if !(60..=86_400).contains(&parsed.findtime) {
                    return Err(TrpcError::bad_request(
                        "findtime must be between 60 and 86400",
                    ));
                }
                if !(1..=100).contains(&parsed.maxretry) {
                    return Err(TrpcError::bad_request(
                        "maxretry must be between 1 and 100",
                    ));
                }
                if parsed.ignoreip.len() > 50 {
                    return Err(TrpcError::bad_request("Too many ignoreip entries (max 50)"));
                }
                for entry in &parsed.ignoreip {
                    if !is_valid_ip_or_cidr(entry) {
                        return Err(TrpcError::bad_request("Invalid ignoreip entry"));
                    }
                }

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                let panel_ips = get_panel_ips(&svc).await?;

                let mut ignoreip = vec!["127.0.0.1/8".to_owned(), "::1".to_owned()];
                for ip in panel_ips.into_iter().chain(parsed.ignoreip) {
                    if is_valid_ip_or_cidr(&ip) && !ignoreip.contains(&ip) {
                        ignoreip.push(ip);
                    }
                }

                let jail_config = format!(
                    "# Managed by Dokploy\n[DEFAULT]\nbantime = {}\nfindtime = {}\nmaxretry = {}\nignoreip = {}\nbanaction = __BANACTION__\nbanaction_allports = __BANACTION_ALLPORTS__\n\n[sshd]\nenabled = true\nport = __SSH_PORT__\n\n# Holds IPs banned by hand from Dokploy: never matches logs, bans on every port until unbanned\n[{FAIL2BAN_MANUAL_JAIL}]\nenabled = true\nfilter =\nbackend = polling\nlogpath = /dev/null\nbanaction = %(banaction_allports)s\nbantime = -1\n",
                    parsed.bantime,
                    parsed.findtime,
                    parsed.maxretry,
                    ignoreip.join(" "),
                );
                let daemon_config = "# Managed by Dokploy\n[Definition]\ndbpurgeage = 3650d\n";
                let jail_b64 = BASE64.encode(jail_config.as_bytes());
                let daemon_b64 = BASE64.encode(daemon_config.as_bytes());
                let jail_b64_q = quote_arg(&jail_b64, "config")?;
                let daemon_b64_q = quote_arg(&daemon_b64, "daemon config")?;

                let script = format!(
                    r#"
set -e
if ! command -v fail2ban-client >/dev/null 2>&1; then
	OS_TYPE=$(grep -w "ID" /etc/os-release | cut -d "=" -f 2 | tr -d '"')
	case "$OS_TYPE" in
	ubuntu | debian | raspbian | pop | linuxmint | zorin)
		export DEBIAN_FRONTEND=noninteractive
		$SUDO apt-get update -y >/dev/null
		$SUDO apt-get install -y fail2ban python3-systemd >/dev/null
		;;
	centos | fedora | rhel | ol | rocky | almalinux | amzn)
		$SUDO dnf install -y epel-release >/dev/null 2>&1 || true
		$SUDO dnf install -y fail2ban >/dev/null
		;;
	arch | archarm)
		$SUDO pacman -Sy --noconfirm --needed fail2ban >/dev/null
		;;
	sles | opensuse-leap | opensuse-tumbleweed)
		$SUDO zypper install -y fail2ban >/dev/null
		;;
	*)
		echo "Fail2ban installation is not supported on $OS_TYPE" >&2
		exit 1
		;;
	esac
fi
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
SSH_PORT=$($SUDO "$SSHD" -T 2>/dev/null | awk '/^port /{{print $2; exit}}')
if command -v nft >/dev/null 2>&1; then
	BANACTION="nftables"; BANACTION_ALLPORTS="nftables[type=allports]"
elif command -v iptables >/dev/null 2>&1; then
	BANACTION="iptables-multiport"; BANACTION_ALLPORTS="iptables-allports"
else
	echo "Neither nftables nor iptables is installed, Fail2ban can't block IPs" >&2
	exit 1
fi
$SUDO mkdir -p /etc/fail2ban/jail.d
echo {jail_b64_q} | base64 -d | sed -e "s/__SSH_PORT__/${{SSH_PORT:-22}}/" -e "s/__BANACTION_ALLPORTS__/$BANACTION_ALLPORTS/" -e "s/__BANACTION__/$BANACTION/" | $SUDO tee {FAIL2BAN_CONFIG_PATH} >/dev/null
$SUDO mkdir -p /etc/fail2ban/fail2ban.d
echo {daemon_b64_q} | base64 -d | $SUDO tee {FAIL2BAN_DAEMON_CONFIG_PATH} >/dev/null
if [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ]; then
	printf '[sshd]\nbackend = systemd\n' | $SUDO tee /etc/fail2ban/jail.d/dokploy-backend.local >/dev/null
else
	$SUDO rm -f /etc/fail2ban/jail.d/dokploy-backend.local
fi
$SUDO systemctl enable fail2ban >/dev/null 2>&1 || true
$SUDO systemctl restart fail2ban
"#
                );

                run_remote(&svc, &server.target, &script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 3. serverSecurity.setFail2banEnabled
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.setFail2banEnabled", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: SetFail2banEnabledInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = if parsed.enabled {
                    "$SUDO systemctl enable --now fail2ban"
                } else {
                    "$SUDO systemctl disable --now fail2ban"
                };
                run_remote(&svc, &server.target, script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 4. serverSecurity.banIp
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.banIp", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: BanIpInput = parse_input(input)?;
                let ip = validate_ip(&parsed.ip)?;
                let ip_str = ip.to_string();

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                let panel_ips = get_panel_ips(&svc).await?;
                if panel_ips.iter().any(|p| p == &ip_str) {
                    return Err(TrpcError::bad_request(
                        "This is the IP of the Dokploy panel. Banning it would cut Dokploy off from the server",
                    ));
                }

                let ip_q = quote_arg(&ip_str, "IP address")?;
                let jail_q = quote_arg(FAIL2BAN_MANUAL_JAIL, "jail")?;
                let script = format!(
                    r#"
if ! $SUDO fail2ban-client status {jail_q} >/dev/null 2>&1; then
	echo "Save the Fail2ban configuration from Dokploy before banning IPs manually" >&2
	exit 1
fi
$SUDO fail2ban-client set {jail_q} banip {ip_q} >/dev/null
"#
                );
                run_remote(&svc, &server.target, &script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 5. serverSecurity.unbanIp
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.unbanIp", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: UnbanIpInput = parse_input(input)?;
                validate_jail(&parsed.jail)?;
                let ip = validate_ip(&parsed.ip)?;
                let ip_str = ip.to_string();

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                let jail_q = quote_arg(&parsed.jail, "jail")?;
                let ip_q = quote_arg(&ip_str, "IP address")?;
                let script = format!("$SUDO fail2ban-client set {jail_q} unbanip {ip_q}");
                run_remote(&svc, &server.target, &script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 6. serverSecurity.exposedPorts
    {
        let svc = Arc::clone(&services);
        router.register_query("serverSecurity.exposedPorts", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = r#"
echo "<<ss"
$SUDO ss -H -tulpn 2>/dev/null || true
echo "<<containers"
$SUDO docker ps --format '{{.Names}}	{{.Ports}}' 2>/dev/null || true
echo "<<services"
$SUDO docker service ls --format '{{.Name}}	{{.Ports}}' 2>/dev/null || true
echo "<<ufw"
if command -v ufw >/dev/null 2>&1; then
	echo "installed=true"
	$SUDO ufw status verbose 2>/dev/null | grep -q "^Status: active" && echo "active=true" || echo "active=false"
	echo "defaultIncoming=$($SUDO ufw status verbose 2>/dev/null | awk '/^Default:/ { print $2; exit }')"
else
	echo "installed=false"
fi
"#;
                let output = run_remote(&svc, &server.target, script).await?;
                let sections = split_sections(&output);
                let mut docker_ports = parse_docker_ports(sections.get("services"));
                docker_ports.extend(parse_docker_ports(sections.get("containers")));

                struct PortEntry {
                    protocol: String,
                    port: u16,
                    addresses: Vec<String>,
                    process: Option<String>,
                    docker_name: Option<String>,
                    label: Option<&'static str>,
                    risk: &'static str,
                    order: u8,
                }
                let mut ports: BTreeMap<String, PortEntry> = BTreeMap::new();

                if let Some(ss_lines) = sections.get("ss") {
                    for line in ss_lines {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() < 5 {
                            continue;
                        }
                        let proto = cols[0];
                        if proto != "tcp" && proto != "udp" {
                            continue;
                        }
                        let local = cols[4];
                        let Some((raw_host, port_str)) = local.rsplit_once(':') else {
                            continue;
                        };
                        let host = raw_host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .split('%')
                            .next()
                            .unwrap_or_default();
                        let Ok(port) = port_str.parse::<u16>() else {
                            continue;
                        };
                        if is_loopback(host) {
                            continue;
                        }
                        let key = format!("{proto}/{port}");
                        if let Some(entry) = ports.get_mut(&key) {
                            if !entry.addresses.iter().any(|a| a == host) {
                                entry.addresses.push(host.to_owned());
                            }
                            continue;
                        }
                        let process = if cols.len() > 6 {
                            extract_ss_process(&cols[6..].join(" "))
                        } else {
                            None
                        };
                        let (label, risk, order) = known_port_info(proto, port);
                        ports.insert(
                            key.clone(),
                            PortEntry {
                                protocol: proto.to_owned(),
                                port,
                                addresses: vec![host.to_owned()],
                                process,
                                docker_name: docker_ports.get(&key).cloned(),
                                label,
                                risk,
                                order,
                            },
                        );
                    }
                }

                let mut list: Vec<PortEntry> = ports.into_values().collect();
                list.sort_by_key(|p| (p.order, p.port));
                let ports_json: Vec<Value> = list
                    .into_iter()
                    .map(|p| {
                        json!({
                            "protocol": p.protocol,
                            "port": p.port,
                            "addresses": p.addresses,
                            "process": p.process,
                            "dockerName": p.docker_name,
                            "label": p.label,
                            "risk": p.risk,
                        })
                    })
                    .collect();

                let ufw = parse_kv(sections.get("ufw"));
                Ok(json!({
                    "ports": ports_json,
                    "ufw": {
                        "installed": ufw.get("installed").map(String::as_str) == Some("true"),
                        "active": ufw.get("active").map(String::as_str) == Some("true"),
                        "defaultIncoming": ufw.get("defaultIncoming").filter(|s| !s.is_empty()),
                    }
                }))
            }
        });
    }

    // 7. serverSecurity.sshSecurity
    {
        let svc = Arc::clone(&services);
        router.register_query("serverSecurity.sshSecurity", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = format!(
                    r#"
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
echo "<<sshd"
$SUDO "$SSHD" -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries) ' || true
echo "<<dropin"
[ -f {SSHD_DROPIN_PATH} ] && echo "present=true" || echo "present=false"
echo "<<keys"
f="$HOME/.ssh/authorized_keys"
if [ -f "$f" ]; then
	i=0
	while IFS= read -r line || [ -n "$line" ]; do
		i=$((i+1))
		case "$line" in '' | '#'*) continue ;; esac
		fp=$(printf '%s\n' "$line" | ssh-keygen -lf /dev/stdin 2>/dev/null) || continue
		printf '%s|%s\n' "$i" "$fp"
	done < "$f"
fi
"#
                );
                let output = run_remote(&svc, &server.target, &script).await?;
                let sections = split_sections(&output);

                let mut effective: HashMap<String, String> = HashMap::new();
                if let Some(lines) = sections.get("sshd") {
                    for line in lines {
                        let mut parts = line.split_whitespace();
                        if let Some(k) = parts.next() {
                            effective.insert(
                                k.to_ascii_lowercase(),
                                parts.collect::<Vec<_>>().join(" "),
                            );
                        }
                    }
                }

                let dokploy_fp = server
                    .public_key
                    .as_deref()
                    .and_then(fingerprint_from_openssh_public_key);

                let mut authorized_keys: Vec<Value> = Vec::new();
                if let Some(key_lines) = sections.get("keys") {
                    for line in key_lines {
                        let Some((num_str, details)) = line.split_once('|') else {
                            continue;
                        };
                        let Ok(line_num) = num_str.trim().parse::<i64>() else {
                            continue;
                        };
                        let details = details.trim();
                        let mut tokens = details.splitn(3, ' ');
                        let Some(bits_str) = tokens.next() else {
                            continue;
                        };
                        let Ok(bits) = bits_str.parse::<i64>() else {
                            continue;
                        };
                        let Some(fp) = tokens.next() else {
                            continue;
                        };
                        let rest = tokens.next().unwrap_or_default().trim();
                        let (comment, key_type) = match rest.rfind(" (") {
                            Some(pos) if rest.ends_with(')') => {
                                let c = rest[..pos].trim();
                                let t = &rest[pos + 2..rest.len() - 1];
                                (if c == "no comment" { "" } else { c }, t)
                            }
                            _ => ("", ""),
                        };
                        let used = dokploy_fp.as_deref() == Some(fp);
                        authorized_keys.push(json!({
                            "line": line_num,
                            "bits": bits,
                            "fingerprint": fp,
                            "comment": comment,
                            "type": key_type,
                            "usedByDokploy": used,
                        }));
                    }
                }

                let permit = match effective
                    .get("permitrootlogin")
                    .map(String::as_str)
                    .unwrap_or("")
                {
                    "yes" => "yes",
                    "no" => "no",
                    _ => "prohibit-password",
                };
                let port = effective
                    .get("port")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(server.target.port);
                let max_auth_tries = effective
                    .get("maxauthtries")
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(6);
                let managed = sections
                    .get("dropin")
                    .and_then(|v| v.first())
                    .map(String::as_str)
                    == Some("present=true");

                Ok(json!({
                    "username": server.target.username,
                    "port": port,
                    "settings": {
                        "passwordAuthentication": effective.get("passwordauthentication").map(String::as_str) == Some("yes"),
                        "permitRootLogin": permit,
                        "maxAuthTries": max_auth_tries,
                    },
                    "pubkeyAuthentication": effective.get("pubkeyauthentication").map(String::as_str) != Some("no"),
                    "managedByDokploy": managed,
                    "authorizedKeys": authorized_keys,
                }))
            }
        });
    }

    // 8. serverSecurity.updateSshSettings
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.updateSshSettings", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: UpdateSshSettingsInput = parse_input(input)?;

                if !matches!(
                    parsed.permit_root_login.as_str(),
                    "yes" | "prohibit-password" | "no"
                ) {
                    return Err(TrpcError::bad_request("Invalid permitRootLogin value"));
                }
                if !(1..=10).contains(&parsed.max_auth_tries) {
                    return Err(TrpcError::bad_request(
                        "maxAuthTries must be between 1 and 10",
                    ));
                }
                if let Some(p) = parsed.port {
                    if !(1..=65535).contains(&p) {
                        return Err(TrpcError::bad_request("port must be between 1 and 65535"));
                    }
                }

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                if server.target.username == "root" && parsed.permit_root_login == "no" {
                    return Err(TrpcError::bad_request(
                        "Dokploy connects to this server as root. Use 'prohibit-password' instead of disabling root login, or connect with a sudo user first",
                    ));
                }

                let pw_auth = if parsed.password_authentication {
                    "yes"
                } else {
                    "no"
                };
                let port_line = parsed
                    .port
                    .map(|p| format!("Port {p}\n"))
                    .unwrap_or_default();
                let dropin = format!(
                    "# Managed by Dokploy\n{port_line}PasswordAuthentication {pw_auth}\nChallengeResponseAuthentication {pw_auth}\nPermitRootLogin {}\nMaxAuthTries {}\n",
                    parsed.permit_root_login, parsed.max_auth_tries
                );

                let mut token_bytes = [0u8; 8];
                rand::thread_rng().fill(&mut token_bytes);
                let token = hex::encode(token_bytes);
                let confirm_file = format!("/tmp/dokploy-ssh-confirm-{token}");
                let revert_script_path = format!("/tmp/dokploy-ssh-revert-{token}.sh");

                let restore = format!(
                    "if [ -f {SSHD_DROPIN_BACKUP_PATH} ]; then mv {SSHD_DROPIN_BACKUP_PATH} {SSHD_DROPIN_PATH}; else rm -f {SSHD_DROPIN_PATH}; fi; if [ -f {SSHD_MAIN_BACKUP_PATH} ]; then mv {SSHD_MAIN_BACKUP_PATH} /etc/ssh/sshd_config; fi"
                );
                let revert_script = format!(
                    "sleep {SSH_REVERT_DELAY_SECONDS}\nif [ -f {confirm_file} ]; then rm -f {confirm_file} {revert_script_path}; exit 0; fi\nif [ \"$(cat {SSH_PENDING_MARKER_PATH} 2>/dev/null)\" = \"{token}\" ]; then\n{restore}\nsystemctl reload ssh 2>/dev/null || systemctl reload sshd\nrm -f {SSH_PENDING_MARKER_PATH}\nfi\nrm -f {revert_script_path}\n"
                );

                let expected_permit = if parsed.permit_root_login == "prohibit-password" {
                    "prohibit-password|without-password"
                } else {
                    parsed.permit_root_login.as_str()
                };

                let dropin_b64_q = quote_arg(&BASE64.encode(dropin.as_bytes()), "dropin")?;
                let revert_b64_q =
                    quote_arg(&BASE64.encode(revert_script.as_bytes()), "revert script")?;
                let token_q = quote_arg(&token, "token")?;
                let expected_permit_q = quote_arg(
                    &format!("permitrootlogin ({expected_permit})"),
                    "permitRootLogin",
                )?;

                let script = format!(
                    r#"
set -e
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
if [ -n "$($SUDO find {SSH_PENDING_MARKER_PATH} -mmin -3 2>/dev/null)" ]; then
	echo "Another SSH change is still waiting for confirmation, try again in a minute" >&2
	exit 1
fi
echo {token_q} | $SUDO tee {SSH_PENDING_MARKER_PATH} >/dev/null
fail() {{
	$SUDO sh -c '{restore}'
	$SUDO rm -f {SSH_PENDING_MARKER_PATH}
	echo "$1" >&2
	exit 1
}}
$SUDO mkdir -p /etc/ssh/sshd_config.d
$SUDO rm -f {SSHD_MAIN_BACKUP_PATH}
FIRST_DIRECTIVE=$($SUDO grep -vE '^[[:space:]]*(#|$)' /etc/ssh/sshd_config | head -n 1)
if ! printf '%s\n' "$FIRST_DIRECTIVE" | grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf'; then
	$SUDO cp /etc/ssh/sshd_config {SSHD_MAIN_BACKUP_PATH}
	$SUDO sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
fi
if [ -f {SSHD_DROPIN_PATH} ]; then $SUDO cp {SSHD_DROPIN_PATH} {SSHD_DROPIN_BACKUP_PATH}; else $SUDO rm -f {SSHD_DROPIN_BACKUP_PATH}; fi
echo {dropin_b64_q} | base64 -d | $SUDO tee {SSHD_DROPIN_PATH} >/dev/null
$SUDO "$SSHD" -t || fail "Invalid SSH configuration, changes were reverted"
EFFECTIVE=$($SUDO "$SSHD" -T 2>/dev/null)
printf '%s\n' "$EFFECTIVE" | grep -qx "passwordauthentication {pw_auth}" \
	&& printf '%s\n' "$EFFECTIVE" | grep -qxE {expected_permit_q} \
	&& printf '%s\n' "$EFFECTIVE" | grep -qx "maxauthtries {}" \
	|| fail "Another SSH configuration file overrides these settings, changes were reverted"
echo {revert_b64_q} | base64 -d | $SUDO tee {revert_script_path} >/dev/null
$SUDO nohup sh {revert_script_path} </dev/null >/dev/null 2>&1 &
kill -0 $! 2>/dev/null || fail "Could not schedule the automatic rollback, changes were reverted"
$SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd
"#,
                    parsed.max_auth_tries
                );

                run_remote(&svc, &server.target, &script).await?;

                let confirm_q = quote_arg(&confirm_file, "confirm file")?;
                let confirm_script = format!(
                    "$SUDO touch {confirm_q} && $SUDO rm -f {SSHD_MAIN_BACKUP_PATH} {SSHD_DROPIN_BACKUP_PATH} {SSH_PENDING_MARKER_PATH}"
                );
                for _attempt in 1..=SSH_CONFIRM_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if run_remote(&svc, &server.target, &confirm_script)
                        .await
                        .is_ok()
                    {
                        return Ok(Value::Bool(true));
                    }
                }
                Err(TrpcError::bad_request(format!(
                    "Dokploy could not reconnect after applying the SSH settings. They will be reverted automatically within {SSH_REVERT_DELAY_SECONDS} seconds"
                )))
            }
        });
    }

    // 9. serverSecurity.removeAuthorizedKey
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.removeAuthorizedKey", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: RemoveAuthorizedKeyInput = parse_input(input)?;
                validate_fingerprint(&parsed.fingerprint)?;

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                if server
                    .public_key
                    .as_deref()
                    .and_then(fingerprint_from_openssh_public_key)
                    .as_deref()
                    == Some(parsed.fingerprint.as_str())
                {
                    return Err(TrpcError::bad_request(
                        "This is the key Dokploy uses to connect to the server and can't be removed",
                    ));
                }

                let target_q = quote_arg(&parsed.fingerprint, "fingerprint")?;
                let script = format!(
                    r#"
set -e
f="$HOME/.ssh/authorized_keys"
target={target_q}
if command -v flock >/dev/null 2>&1; then
	exec 9>"$f.dokploy.lock"
	flock -w 30 9 || {{ echo "Another key removal is in progress, try again" >&2; exit 1; }}
fi
tmp=$(mktemp)
removed=0
while IFS= read -r line || [ -n "$line" ]; do
	case "$line" in '' | '#'*) printf '%s\n' "$line" >> "$tmp"; continue ;; esac
	fp=$(printf '%s\n' "$line" | ssh-keygen -lf /dev/stdin 2>/dev/null | awk '{{print $2}}')
	if [ "$fp" = "$target" ]; then removed=$((removed+1)); continue; fi
	printf '%s\n' "$line" >> "$tmp"
done < "$f"
if [ "$removed" -eq 0 ]; then rm -f "$tmp"; echo "Key not found" >&2; exit 1; fi
cp "$f" "$f.dokploy.bak"
cat "$tmp" > "$f"
rm -f "$tmp"
"#
                );
                run_remote(&svc, &server.target, &script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 10. serverSecurity.pendingUpdates
    {
        let svc = Arc::clone(&services);
        router.register_query("serverSecurity.pendingUpdates", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = r#"
APT_OK=true
APT_OUT=""
if command -v apt-get >/dev/null 2>&1; then
	APT_OUT=$(apt list --upgradable 2>/dev/null) || APT_OK=false
fi
echo "<<status"
command -v apt-get >/dev/null 2>&1 && echo "supported=true" || echo "supported=false"
[ -f /var/run/reboot-required ] && echo "rebootRequired=true" || echo "rebootRequired=false"
echo "checkSucceeded=$APT_OK"
echo "listsUpdatedAt=$(find /var/lib/apt/lists -maxdepth 1 -type f -name '*Packages*' -printf '%T@\n' 2>/dev/null | sort -n | tail -n 1 | cut -d. -f1)"
echo "<<pending"
printf '%s\n' "$APT_OUT" | grep -- "-security" | cut -d/ -f1 || true
echo "<<reboot"
cat /var/run/reboot-required.pkgs 2>/dev/null | sort -u || true
"#;
                let output = run_remote(&svc, &server.target, script).await?;
                let sections = split_sections(&output);
                let status = parse_kv(sections.get("status"));
                let lists_updated_at = status
                    .get("listsUpdatedAt")
                    .filter(|s| !s.is_empty())
                    .and_then(|s| s.parse::<i64>().ok())
                    .map(|s| s * 1000);

                Ok(json!({
                    "supported": status.get("supported").map(String::as_str) == Some("true"),
                    "rebootRequired": status.get("rebootRequired").map(String::as_str) == Some("true"),
                    "checkSucceeded": status.get("checkSucceeded").map(String::as_str) == Some("true"),
                    "listsUpdatedAt": lists_updated_at,
                    "pendingSecurityUpdates": sections.get("pending").cloned().unwrap_or_default(),
                    "rebootRequiredBy": sections.get("reboot").cloned().unwrap_or_default(),
                }))
            }
        });
    }

    // 11. serverSecurity.disconnectSession
    {
        let svc = Arc::clone(&services);
        router.register_mutation("serverSecurity.disconnectSession", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: DisconnectSessionInput = parse_input(input)?;
                validate_terminal(&parsed.terminal)?;

                let ban_ip = match parsed.ban_ip.as_deref() {
                    Some(raw) => Some(validate_ip(raw)?.to_string()),
                    None => None,
                };

                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;
                if let Some(ip_str) = ban_ip {
                    let panel_ips = get_panel_ips(&svc).await?;
                    if panel_ips.iter().any(|p| p == &ip_str) {
                        return Err(TrpcError::bad_request(
                            "This is the IP of the Dokploy panel. Banning it would cut Dokploy off from the server",
                        ));
                    }
                    let ip_q = quote_arg(&ip_str, "IP address")?;
                    let jail_q = quote_arg(FAIL2BAN_MANUAL_JAIL, "jail")?;
                    let ban_script = format!(
                        r#"
if ! $SUDO fail2ban-client status {jail_q} >/dev/null 2>&1; then
	echo "Save the Fail2ban configuration from Dokploy before banning IPs manually" >&2
	exit 1
fi
$SUDO fail2ban-client set {jail_q} banip {ip_q} >/dev/null
"#
                    );
                    run_remote(&svc, &server.target, &ban_script).await?;
                }

                let term_q = quote_arg(&parsed.terminal, "terminal")?;
                let kill_script = format!(
                    r#"
if ! $SUDO pkill -KILL -t {term_q}; then
	echo "No active session found on {term_q}" >&2
	exit 1
fi
"#
                );
                run_remote(&svc, &server.target, &kill_script).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 12. serverSecurity.activity
    {
        let svc = Arc::clone(&services);
        router.register_query("serverSecurity.activity", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerInput = parse_input(input)?;
                let server = load_authorized_server(&svc, &perms, &parsed.server_id).await?;

                let script = r#"
echo "<<sessions"
who 2>/dev/null || true
echo "<<logins"
last -i -w -n 20 2>/dev/null | grep -vE '^(reboot|wtmp|$)' || true
echo "<<failed"
LOGS=""
SOURCE=none
if command -v journalctl >/dev/null 2>&1 && [ -n "$($SUDO journalctl _COMM=sshd _COMM=sshd-session -n 1 -q --no-pager 2>/dev/null)" ]; then
	SOURCE=journal
	LOGS=$($SUDO journalctl _COMM=sshd _COMM=sshd-session --since "24 hours ago" --no-pager -o cat 2>/dev/null || true)
elif [ -f /var/log/auth.log ]; then
	SOURCE=file
	LOGS=$($SUDO tail -n 50000 /var/log/auth.log)
elif [ -f /var/log/secure ]; then
	SOURCE=file
	LOGS=$($SUDO tail -n 50000 /var/log/secure)
fi
COUNTS=$(printf '%s\n' "$LOGS" | grep -E "Failed password|Invalid user|Connection closed by invalid user|authentication failure" \
	| grep -oE "from [0-9a-fA-F:.]+" | awk '{print $2}' | sort | uniq -c | sort -rn || true)
printf '%s\n' "$COUNTS" | head -5000
echo "<<failedSummary"
printf '%s\n' "$COUNTS" | awk 'NF { total += $1; ips++ } END { print total + 0, ips + 0 }'
echo "<<failedSource"
echo "$SOURCE"
"#;
                let output = run_remote(&svc, &server.target, script).await?;
                let sections = split_sections(&output);

                let active_sessions: Vec<Value> = sections
                    .get("sessions")
                    .map(|lines| {
                        lines
                            .iter()
                            .map(|line| {
                                let cols: Vec<&str> = line.split_whitespace().collect();
                                let from = line
                                    .rfind('(')
                                    .and_then(|start| {
                                        line[start + 1..].find(')').map(|end| {
                                            line[start + 1..start + 1 + end].to_owned()
                                        })
                                    });
                                let since_raw = if cols.len() > 2 {
                                    cols[2..].join(" ")
                                } else {
                                    String::new()
                                };
                                let since = match since_raw.rfind(" (") {
                                    Some(i) if since_raw.ends_with(')') => {
                                        since_raw[..i].trim().to_owned()
                                    }
                                    _ => since_raw,
                                };
                                json!({
                                    "user": cols.first().copied().unwrap_or_default(),
                                    "terminal": cols.get(1).copied().unwrap_or_default(),
                                    "since": since,
                                    "from": from,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let recent_logins: Vec<Value> = sections
                    .get("logins")
                    .map(|lines| {
                        lines
                            .iter()
                            .map(|line| {
                                let cols: Vec<&str> = line.split_whitespace().collect();
                                json!({
                                    "user": cols.first().copied().unwrap_or_default(),
                                    "terminal": cols.get(1).copied().unwrap_or_default(),
                                    "from": cols.get(2).copied().unwrap_or_default(),
                                    "when": if cols.len() > 3 { cols[3..].join(" ") } else { String::new() },
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let failed_logins: Vec<Value> = sections
                    .get("failed")
                    .map(|lines| {
                        lines
                            .iter()
                            .filter_map(|line| {
                                let mut cols = line.split_whitespace();
                                let count = cols.next()?.parse::<i64>().unwrap_or(0);
                                let ip = cols.next()?;
                                if ip.parse::<IpAddr>().is_err() {
                                    return None;
                                }
                                Some(json!({ "ip": ip, "attempts": count }))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let summary = sections
                    .get("failedSummary")
                    .and_then(|v| v.first())
                    .map(String::as_str)
                    .unwrap_or("");
                let mut s_cols = summary.split_whitespace();
                let failed_total = s_cols
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let failed_unique = s_cols
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);

                let window = if sections
                    .get("failedSource")
                    .and_then(|v| v.first())
                    .map(String::as_str)
                    == Some("file")
                {
                    "logFile"
                } else {
                    "24h"
                };

                let panel_ips = get_panel_ips(&svc).await?;

                Ok(json!({
                    "activeSessions": active_sessions,
                    "recentLogins": recent_logins,
                    "failedLogins": failed_logins,
                    "failedLoginsTotal": failed_total,
                    "failedLoginsUniqueIps": failed_unique,
                    "failedLoginsWindow": window,
                    "panelIps": panel_ips,
                }))
            }
        });
    }
}
