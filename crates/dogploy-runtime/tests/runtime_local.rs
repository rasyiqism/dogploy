use std::path::PathBuf;
use std::process::Command;

use dogploy_runtime::{shell_join, shell_quote, BasePaths, DockerClient, RuntimeError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

fn eval_posix_printf(quoted: &str) -> String {
    let script = format!("printf '%s' {quoted}");
    let output = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("sh should execute");
    assert!(
        output.status.success(),
        "sh failed for script {script:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("stdout should be valid utf-8")
}

#[test]
fn test_shell_quote_handles_quotes_expansion_newlines_empty_and_rejects_nul() {
    assert_eq!(shell_quote("").unwrap(), "''");
    assert_eq!(shell_quote("plain").unwrap(), "'plain'");
    assert_eq!(shell_quote("a'b").unwrap(), "'a'\\''b'");
    assert_eq!(shell_quote("'").unwrap(), "''\\'''");

    let cases = [
        "",
        "plain",
        "hello world",
        "a'b'c",
        "'leading and trailing'",
        "$(echo pwned)",
        "`id`",
        "$HOME/${PATH}",
        "line1\nline2\nline3",
        "cmd; rm -rf / && echo oops | cat",
        "* ? [a-z] \\ \"double\"",
    ];

    for input in cases {
        let quoted = shell_quote(input).expect("valid shell arg should quote");
        assert!(
            quoted.starts_with('\'') && quoted.ends_with('\''),
            "expected single-quoted output for {input:?}, got {quoted:?}"
        );
        assert_eq!(
            eval_posix_printf(&quoted),
            input,
            "POSIX sh round-trip mismatch for {input:?} via {quoted:?}"
        );
    }

    assert!(matches!(
        shell_quote("\0"),
        Err(RuntimeError::InvalidShellArg)
    ));
    assert!(matches!(
        shell_quote("before\0after"),
        Err(RuntimeError::InvalidShellArg)
    ));
}

#[test]
fn test_shell_join_produces_safe_command() {
    assert_eq!(shell_join(&[]).unwrap(), "");
    assert_eq!(
        shell_join(&["echo", "hello world", "it's", "$(date)", ""]).unwrap(),
        "'echo' 'hello world' 'it'\\''s' '$(date)' ''"
    );
    assert!(matches!(
        shell_join(&["ok", "bad\0arg"]),
        Err(RuntimeError::InvalidShellArg)
    ));
}

#[test]
fn test_base_paths_matches_dokploy_layout() {
    let default = BasePaths::default();
    assert_eq!(default.base_path, PathBuf::from("/etc/dokploy"));
    assert_eq!(default.traefik_path(), PathBuf::from("/etc/dokploy/traefik"));
    assert_eq!(
        default.dynamic_traefik_path(),
        PathBuf::from("/etc/dokploy/traefik/dynamic")
    );
    assert_eq!(
        default.certificates_path(),
        PathBuf::from("/etc/dokploy/traefik/dynamic/certificates")
    );
    assert_eq!(
        default.applications_path(),
        PathBuf::from("/etc/dokploy/applications")
    );
    assert_eq!(default.compose_path(), PathBuf::from("/etc/dokploy/compose"));
    assert_eq!(default.ssh_path(), PathBuf::from("/etc/dokploy/ssh"));
    assert_eq!(default.logs_path(), PathBuf::from("/etc/dokploy/logs"));
    assert_eq!(
        default.schedules_path(),
        PathBuf::from("/etc/dokploy/schedules")
    );
    assert_eq!(
        default.volume_backups_path(),
        PathBuf::from("/etc/dokploy/volume-backups")
    );

    let custom = BasePaths::new("/tmp/dogploy-test/.docker");
    assert_eq!(
        custom.dynamic_traefik_path(),
        PathBuf::from("/tmp/dogploy-test/.docker/traefik/dynamic")
    );
    assert_eq!(
        custom.certificates_path(),
        PathBuf::from("/tmp/dogploy-test/.docker/traefik/dynamic/certificates")
    );
    assert_eq!(
        custom.volume_backups_path(),
        PathBuf::from("/tmp/dogploy-test/.docker/volume-backups")
    );
}

async fn spawn_mock_docker_socket(
    status_line: &'static str,
    body: &'static str,
) -> (PathBuf, tokio::task::JoinHandle<()>) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "dogploy-mock-docker-{}-{nanos}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind mock docker unix socket");

    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    (path, handle)
}

#[tokio::test]
async fn test_inspect_service_maps_404_to_none_and_propagates_503_500_403() {
    let cases = [
        (
            "404 Not Found",
            r#"{"message":"service missing not found"}"#,
            "404",
        ),
        (
            "503 Service Unavailable",
            r#"{"message":"This node is not a swarm manager."}"#,
            "503",
        ),
        (
            "500 Internal Server Error",
            r#"{"message":"boom"}"#,
            "500",
        ),
        ("403 Forbidden", r#"{"message":"denied"}"#, "403"),
    ];

    for (status_line, body, expected) in cases {
        let (sock_path, server) = spawn_mock_docker_socket(status_line, body).await;
        let client = DockerClient::connect_socket(sock_path.to_str().unwrap())
            .expect("connect to mock docker socket");
        let res = client.inspect_service("missing").await;
        let _ = server.await;
        let _ = std::fs::remove_file(&sock_path);

        match expected {
            "404" => assert!(matches!(res, Ok(None)), "expected Ok(None), got {res:?}"),
            "503" => assert!(
                matches!(res, Err(RuntimeError::SwarmUnavailable { .. })),
                "expected SwarmUnavailable, got {res:?}"
            ),
            "500" => assert!(
                matches!(res, Err(RuntimeError::DockerApi { status_code: 500, .. })),
                "expected DockerApi(500), got {res:?}"
            ),
            "403" => assert!(
                matches!(res, Err(RuntimeError::DockerApi { status_code: 403, .. })),
                "expected DockerApi(403), got {res:?}"
            ),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn test_docker_client_ping_and_inspect_missing_service_returns_none() {
    if !std::path::Path::new("/var/run/docker.sock").exists() {
        eprintln!("SKIPPED live Docker test: /var/run/docker.sock not found");
        return;
    }

    let client = match DockerClient::connect_local() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("SKIPPED live Docker test: connect_local failed: {err}");
            return;
        }
    };

    if let Err(err) = client.ping().await {
        eprintln!("SKIPPED live Docker test: ping failed: {err}");
        return;
    }
    eprintln!("LIVE Docker test: ping succeeded");

    let missing_name = "dogploy-nonexistent-service-check-000000";
    match client.inspect_service(missing_name).await {
        Ok(None) => {
            eprintln!("LIVE Docker test: inspect_service({missing_name}) returned Ok(None)");
        }
        Err(RuntimeError::SwarmUnavailable { message }) => {
            eprintln!(
                "LIVE Docker test: Swarm inactive on host; inspect_service returned SwarmUnavailable: {message}"
            );
        }
        other => panic!("unexpected inspect_service result against live Docker: {other:?}"),
    }
}
