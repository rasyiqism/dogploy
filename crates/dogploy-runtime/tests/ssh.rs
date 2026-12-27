use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dogploy_runtime::{
    generate_ed25519_keypair, generate_rsa_keypair, RuntimeError, SshPool, SshPoolConfig,
    SshTarget, StreamChunk,
};
use russh::keys::{decode_secret_key, HashAlg, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, RunningServerHandle, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodSet};
use tokio::net::TcpListener;
use tokio::sync::{watch, Barrier, Notify};

#[derive(Clone)]
struct TestSshServer {
    connections: Arc<AtomicUsize>,
    authorized_key: PublicKey,
    pty_requested: Arc<AtomicBool>,
    shell_requested: Arc<AtomicBool>,
    resized: Arc<AtomicBool>,
    exec_started_count: Arc<AtomicUsize>,
    exec_started: Arc<Notify>,
    exec_gate_rx: watch::Receiver<bool>,
    auth_barrier: Option<Arc<Barrier>>,
}

impl server::Server for TestSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.connections.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl server::Handler for TestSshServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if let Some(barrier) = &self.auth_barrier {
            if user == "race-user" {
                barrier.wait().await;
            }
        }
        if (user == "dogploy" || user == "race-user")
            && key.public_key.key_data() == self.authorized_key.key_data()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;

        match cmd.as_str() {
            "echo ok && uname -srm" => {
                session.data(channel, "ok\nLinux 6.12.0 x86_64\n".as_bytes().to_vec())?;
                session.exit_status_request(channel, 0)?;
            }
            "emit-both-and-fail" => {
                session.data(channel, b"out-line\n".to_vec())?;
                session.extended_data(channel, 1, b"err-line\n".to_vec())?;
                session.exit_status_request(channel, 42)?;
            }
            "emit-exit-signal" => {
                session.data(channel, b"partial\n".to_vec())?;
                session.exit_signal_request(
                    channel,
                    russh::Sig::TERM,
                    false,
                    "terminated",
                    "en",
                )?;
            }
            "sleep-slow" => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                session.data(channel, b"late\n".to_vec())?;
                session.exit_status_request(channel, 0)?;
            }
            "wait-for-gate" => {
                let handle = session.handle();
                let exec_started_count = Arc::clone(&self.exec_started_count);
                let exec_started = Arc::clone(&self.exec_started);
                let mut exec_gate_rx = self.exec_gate_rx.clone();
                tokio::spawn(async move {
                    exec_started_count.fetch_add(1, Ordering::SeqCst);
                    exec_started.notify_waiters();
                    let _ = exec_gate_rx.wait_for(|open| *open).await;
                    let _ = handle.data(channel, b"completed-after-gate\n".to_vec()).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            other => {
                let body = format!("{other}\n");
                session.data(channel, body.into_bytes())?;
                session.exit_status_request(channel, 0)?;
            }
        }

        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_requested.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_requested.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.resized.store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }
}

struct RunningTestServer {
    addr: SocketAddr,
    host_fp_openssh: String,
    host_fp_hex: String,
    connections: Arc<AtomicUsize>,
    pty_requested: Arc<AtomicBool>,
    shell_requested: Arc<AtomicBool>,
    resized: Arc<AtomicBool>,
    exec_started_count: Arc<AtomicUsize>,
    exec_started: Arc<Notify>,
    exec_gate_tx: watch::Sender<bool>,
    handle: RunningServerHandle,
    task: tokio::task::JoinHandle<()>,
}

impl RunningTestServer {
    async fn start(authorized_key: PublicKey) -> Self {
        Self::start_with_auth_barrier(authorized_key, None).await
    }

    async fn start_with_auth_barrier(
        authorized_key: PublicKey,
        auth_barrier: Option<Arc<Barrier>>,
    ) -> Self {
        let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
        let host_key = PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .expect("generate ephemeral host key");
        let fp = host_key.public_key().fingerprint(HashAlg::Sha256);
        let host_fp_openssh = fp.to_string();
        let host_fp_hex = fp
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let mut config = server::Config::default();
        config.keys = vec![host_key];
        config.methods = MethodSet::from([russh::MethodKind::PublicKey].as_slice());
        config.auth_rejection_time = Duration::from_millis(10);
        config.auth_rejection_time_initial = Some(Duration::from_millis(10));
        config.inactivity_timeout = Some(Duration::from_secs(30));
        let config = Arc::new(config);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback ssh server");
        let addr = listener.local_addr().expect("read local addr");

        let connections = Arc::new(AtomicUsize::new(0));
        let pty_requested = Arc::new(AtomicBool::new(false));
        let shell_requested = Arc::new(AtomicBool::new(false));
        let resized = Arc::new(AtomicBool::new(false));
        let exec_started_count = Arc::new(AtomicUsize::new(0));
        let exec_started = Arc::new(Notify::new());
        let (exec_gate_tx, exec_gate_rx) = watch::channel(false);

        let mut srv = TestSshServer {
            connections: Arc::clone(&connections),
            authorized_key,
            pty_requested: Arc::clone(&pty_requested),
            shell_requested: Arc::clone(&shell_requested),
            resized: Arc::clone(&resized),
            exec_started_count: Arc::clone(&exec_started_count),
            exec_started: Arc::clone(&exec_started),
            exec_gate_rx,
            auth_barrier,
        };

        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let running = srv.run_on_socket(config, &listener);
            let _ = handle_tx.send(running.handle());
            let _ = running.await;
        });
        let handle = handle_rx.await.expect("receive running server handle");

        Self {
            addr,
            host_fp_openssh,
            host_fp_hex,
            connections,
            pty_requested,
            shell_requested,
            resized,
            exec_started_count,
            exec_started,
            exec_gate_tx,
            handle,
            task,
        }
    }

    async fn shutdown(self) {
        self.handle.shutdown("test done".to_owned());
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

#[test]
fn test_ssh_target_debug_redacts_private_key() {
    let sentinel = "SUPER-SECRET-PRIVATE-KEY-MATERIAL-XYZ123";
    let target = SshTarget {
        server_id: "srv-1".to_owned(),
        host: "10.0.0.5".to_owned(),
        port: 22,
        username: "root".to_owned(),
        private_key_pem: format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{sentinel}\n-----END OPENSSH PRIVATE KEY-----\n"),
        host_key_fingerprint: Some("SHA256:abc".to_owned()),
    };

    let dbg = format!("{target:?}");
    assert!(dbg.contains("[REDACTED]"), "debug output missing [REDACTED]: {dbg}");
    assert!(!dbg.contains(sentinel), "debug output leaked private key: {dbg}");
    assert!(!dbg.contains("BEGIN OPENSSH"), "debug output leaked PEM header: {dbg}");
    assert!(dbg.contains("srv-1"));
    assert!(dbg.contains("10.0.0.5"));
}

#[test]
fn test_generate_ed25519_and_rsa_keypairs_roundtrip() {
    let (ed_priv, ed_pub) =
        generate_ed25519_keypair("dogploy-ed25519-test").expect("generate ed25519");
    assert!(ed_priv.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(ed_pub.starts_with("ssh-ed25519 "));
    assert!(ed_pub.ends_with("dogploy-ed25519-test"));

    let decoded_ed = decode_secret_key(&ed_priv, None).expect("decode ed25519 pem");
    let parsed_ed_pub = PublicKey::from_openssh(&ed_pub).expect("parse ed25519 pubkey");
    assert_eq!(decoded_ed.public_key().key_data(), parsed_ed_pub.key_data());
    assert_eq!(decoded_ed.algorithm(), ssh_key::Algorithm::Ed25519);

    let (rsa_priv, rsa_pub) =
        generate_rsa_keypair(2048, "dogploy-rsa-test").expect("generate rsa 2048");
    assert!(rsa_priv.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(rsa_pub.starts_with("ssh-rsa "));
    assert!(rsa_pub.ends_with("dogploy-rsa-test"));

    let decoded_rsa = decode_secret_key(&rsa_priv, None).expect("decode rsa pem");
    let parsed_rsa_pub = PublicKey::from_openssh(&rsa_pub).expect("parse rsa pubkey");
    assert_eq!(decoded_rsa.public_key().key_data(), parsed_rsa_pub.key_data());
    assert!(decoded_rsa.algorithm().is_rsa());

    let err = generate_rsa_keypair(1024, "too-small").expect_err("reject <2048-bit RSA");
    assert!(matches!(err, RuntimeError::SshKeyGen { .. }));
}

#[tokio::test]
async fn test_ssh_pool_exec_streaming_and_reuse_against_in_process_russh_server() {
    let (client_priv, client_pub_str) =
        generate_ed25519_keypair("pool-test").expect("generate client key");
    let client_pub = PublicKey::from_openssh(&client_pub_str).expect("parse client pubkey");
    let (other_priv, _) =
        generate_ed25519_keypair("other-test").expect("generate other key");

    let srv = RunningTestServer::start(client_pub).await;

    let pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 4,
    });

    let target = SshTarget {
        server_id: "srv-alpha".to_owned(),
        host: srv.addr.ip().to_string(),
        port: srv.addr.port(),
        username: "dogploy".to_owned(),
        private_key_pem: client_priv.clone(),
        host_key_fingerprint: Some(srv.host_fp_openssh.clone()),
    };

    // 1. First exec connects and authenticates.
    let out1 = pool.exec(&target, "echo hello").await.expect("first exec");
    assert_eq!(out1.exit_code, 0);
    assert_eq!(out1.stdout, "echo hello\n");
    assert!(out1.stderr.is_empty());
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // 2. Second exec reuses the pooled session.
    let out2 = pool.exec(&target, "echo world").await.expect("second exec");
    assert_eq!(out2.exit_code, 0);
    assert_eq!(out2.stdout, "echo world\n");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // 3. test_connection runs `echo ok && uname -srm` over the reused session.
    let info = pool.test_connection(&target).await.expect("test_connection");
    assert_eq!(info, "ok\nLinux 6.12.0 x86_64");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // 4. exec_streaming captures stdout, stderr, and non-zero exit status.
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let code = pool
        .exec_streaming(&target, "emit-both-and-fail", |chunk| match chunk {
            StreamChunk::Stdout(bytes) => stdout_buf.extend_from_slice(&bytes),
            StreamChunk::Stderr(bytes) => stderr_buf.extend_from_slice(&bytes),
        })
        .await
        .expect("exec_streaming");
    assert_eq!(code, 42);
    assert_eq!(stdout_buf, b"out-line\n");
    assert_eq!(stderr_buf, b"err-line\n");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // 5. Eviction forces a fresh connection on the next exec.
    pool.evict_server(&target.server_id).await;
    let out3 = pool.exec(&target, "after-evict").await.expect("exec after evict");
    assert_eq!(out3.exit_code, 0);
    assert_eq!(out3.stdout, "after-evict\n");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 2);

    // 6. Changing username for the same server_id does NOT blindly reuse the session.
    let wrong_user_target = SshTarget {
        username: "other-user".to_owned(),
        ..target.clone()
    };
    let err = pool
        .exec(&wrong_user_target, "whoami")
        .await
        .expect_err("wrong user must not reuse session");
    assert!(matches!(err, RuntimeError::SshAuthFailed { .. }));
    assert_eq!(srv.connections.load(Ordering::SeqCst), 3);

    // 7. Wrong key is rejected cleanly with SshAuthFailed.
    let wrong_key_target = SshTarget {
        private_key_pem: other_priv,
        ..target.clone()
    };
    let err = pool
        .exec(&wrong_key_target, "id")
        .await
        .expect_err("unauthorized key must fail auth");
    assert!(matches!(err, RuntimeError::SshAuthFailed { .. }));

    // 8. Pinned fingerprint mismatch is rejected (both on cached session and fresh pool).
    let wrong_fp_target = SshTarget {
        host_key_fingerprint: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
        ..target.clone()
    };
    let cached_err = pool
        .exec(&wrong_fp_target, "nope")
        .await
        .expect_err("cached session must reject mismatched fingerprint");
    assert!(matches!(cached_err, RuntimeError::SshHostKeyMismatch { .. }));

    let fresh_pool = SshPool::new(SshPoolConfig::default());
    let fresh_err = fresh_pool
        .exec(&wrong_fp_target, "nope")
        .await
        .expect_err("fresh connect must reject mismatched fingerprint");
    assert!(matches!(fresh_err, RuntimeError::SshHostKeyMismatch { .. }));

    // 9. Hex SHA-256 fingerprint format works, and unpinned (None) TOFU default works.
    let hex_target = SshTarget {
        host_key_fingerprint: Some(srv.host_fp_hex.clone()),
        ..target.clone()
    };
    let out_hex = fresh_pool
        .exec(&hex_target, "hex-ok")
        .await
        .expect("hex fingerprint match");
    assert_eq!(out_hex.stdout, "hex-ok\n");

    let unpinned_pool = SshPool::new(SshPoolConfig::default());
    let unpinned_target = SshTarget {
        host_key_fingerprint: None,
        ..target.clone()
    };
    let out_unpinned = unpinned_pool
        .exec(&unpinned_target, "unpinned-ok")
        .await
        .expect("unpinned TOFU connect");
    assert_eq!(out_unpinned.stdout, "unpinned-ok\n");

    // 10. open_pty supports interactive PTY, shell, write, read, resize, and close.
    let mut pty = pool
        .open_pty(&target, 120, 40)
        .await
        .expect("open_pty");
    assert!(srv.pty_requested.load(Ordering::SeqCst));
    assert!(srv.shell_requested.load(Ordering::SeqCst));
    pty.resize(80, 24).await.expect("pty resize");
    pty.write(b"ping-pty").await.expect("pty write");
    let chunk = tokio::time::timeout(Duration::from_secs(2), pty.read())
        .await
        .expect("pty read timeout")
        .expect("pty read chunk");
    assert_eq!(chunk, StreamChunk::Stdout(b"ping-pty".to_vec()));
    assert!(srv.resized.load(Ordering::SeqCst));
    pty.close().await.expect("pty close");

    // 11. Invalid private key returns SshKeyDecode without leaking PEM sentinel.
    let bad_sentinel = "NEVER-LEAK-THIS-BAD-PEM";
    let bad_key_target = SshTarget {
        private_key_pem: format!("not-a-valid-key-{bad_sentinel}"),
        ..target.clone()
    };
    let err = pool
        .exec(&bad_key_target, "noop")
        .await
        .expect_err("invalid key must error");
    assert!(matches!(err, RuntimeError::SshKeyDecode { .. }));
    assert!(!err.to_string().contains(bad_sentinel));

    // 12. Command timeout fires cleanly.
    let short_cmd_pool = SshPool::new(SshPoolConfig {
        command_timeout: Duration::from_millis(150),
        ..SshPoolConfig::default()
    });
    let err = short_cmd_pool
        .exec(&target, "sleep-slow")
        .await
        .expect_err("slow command must time out");
    assert!(matches!(err, RuntimeError::SshTimeout { .. }));

    // 13. Idle eviction drops expired sessions so next exec reconnects.
    let idle_pool = SshPool::new(SshPoolConfig {
        idle_ttl: Duration::from_millis(50),
        ..SshPoolConfig::default()
    });
    let before = srv.connections.load(Ordering::SeqCst);
    idle_pool.exec(&target, "warm").await.expect("warm idle pool");
    assert_eq!(srv.connections.load(Ordering::SeqCst), before + 1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    idle_pool.evict_idle().await;
    idle_pool.exec(&target, "rewarm").await.expect("rewarm idle pool");
    assert_eq!(srv.connections.load(Ordering::SeqCst), before + 2);

    srv.shutdown().await;
}

#[tokio::test]
async fn test_ssh_pool_max_sessions_evicts_oldest() {
    let (client_priv, client_pub_str) =
        generate_ed25519_keypair("max-sessions-test").expect("generate client key");
    let client_pub = PublicKey::from_openssh(&client_pub_str).expect("parse client pubkey");
    let srv = RunningTestServer::start(client_pub).await;

    let pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 1,
    });

    let t1 = SshTarget {
        server_id: "srv-1".to_owned(),
        host: srv.addr.ip().to_string(),
        port: srv.addr.port(),
        username: "dogploy".to_owned(),
        private_key_pem: client_priv.clone(),
        host_key_fingerprint: Some(srv.host_fp_openssh.clone()),
    };
    let t2 = SshTarget {
        server_id: "srv-2".to_owned(),
        ..t1.clone()
    };

    pool.exec(&t1, "one").await.expect("t1 first");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    pool.exec(&t2, "two").await.expect("t2 evicts t1");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 2);

    // t1 was evicted because max_sessions == 1, so running t1 again opens connection #3.
    pool.exec(&t1, "three").await.expect("t1 reconnects");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 3);

    srv.shutdown().await;
}

async fn wait_for_exec_count(counter: &AtomicUsize, notify: &Notify, expected: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = notify.notified();
            if counter.load(Ordering::SeqCst) >= expected {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("wait for gated exec start");
}

#[tokio::test]
async fn test_evict_idle_skips_active_exec_and_open_pty() {
    let (client_priv, client_pub_str) =
        generate_ed25519_keypair("idle-lease-test").expect("generate client key");
    let client_pub = PublicKey::from_openssh(&client_pub_str).expect("parse client pubkey");
    let srv = RunningTestServer::start(client_pub).await;

    let pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_millis(50),
        max_sessions: 4,
    });

    let target = SshTarget {
        server_id: "srv-idle-lease".to_owned(),
        host: srv.addr.ip().to_string(),
        port: srv.addr.port(),
        username: "dogploy".to_owned(),
        private_key_pem: client_priv,
        host_key_fingerprint: Some(srv.host_fp_openssh.clone()),
    };

    let exec_pool = pool.clone();
    let exec_target = target.clone();
    let exec_task = tokio::spawn(async move {
        let mut stdout = Vec::new();
        let code = exec_pool
            .exec_streaming(&exec_target, "wait-for-gate", |chunk| {
                if let StreamChunk::Stdout(bytes) = chunk {
                    stdout.extend_from_slice(&bytes);
                }
            })
            .await
            .expect("in-flight exec must survive evict_idle");
        (code, stdout)
    });

    wait_for_exec_count(&srv.exec_started_count, &srv.exec_started, 1).await;
    let mut pty = pool.open_pty(&target, 80, 24).await.expect("open pty");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // Wait past idle_ttl and run evict_idle(); both the PTY and exec share the leased session.
    tokio::time::sleep(Duration::from_millis(90)).await;
    pool.evict_idle().await;

    pty.write(b"still-alive").await.expect("pty write after evict_idle");
    let chunk = tokio::time::timeout(Duration::from_secs(2), pty.read())
        .await
        .expect("pty read timeout")
        .expect("pty must stay open after evict_idle");
    assert_eq!(chunk, StreamChunk::Stdout(b"still-alive".to_vec()));

    let _ = srv.exec_gate_tx.send(true);
    let (code, stdout) = exec_task.await.expect("join exec_task");
    assert_eq!(code, 0);
    assert_eq!(stdout, b"completed-after-gate\n");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 1);

    // Once both the exec and PTY release their leases, evict_idle() removes the expired session.
    drop(pty);
    tokio::time::sleep(Duration::from_millis(90)).await;
    pool.evict_idle().await;
    pool.exec(&target, "reconnect")
        .await
        .expect("reconnect after lease release");
    assert_eq!(srv.connections.load(Ordering::SeqCst), 2);

    srv.shutdown().await;
}

#[tokio::test]
async fn test_max_sessions_lru_and_concurrent_connect_preserve_active_leases() {
    let (client_priv, client_pub_str) =
        generate_ed25519_keypair("lease-pressure-test").expect("generate client key");
    let client_pub = PublicKey::from_openssh(&client_pub_str).expect("parse client pubkey");

    // Part A: max_sessions = 1 detaches leased sessions without disconnecting live exec or PTY.
    let srv_lru = RunningTestServer::start(client_pub.clone()).await;
    let lru_pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 1,
    });

    let t1 = SshTarget {
        server_id: "srv-lru-1".to_owned(),
        host: srv_lru.addr.ip().to_string(),
        port: srv_lru.addr.port(),
        username: "dogploy".to_owned(),
        private_key_pem: client_priv.clone(),
        host_key_fingerprint: Some(srv_lru.host_fp_openssh.clone()),
    };
    let t2 = SshTarget {
        server_id: "srv-lru-2".to_owned(),
        ..t1.clone()
    };

    let exec_pool = lru_pool.clone();
    let exec_t1 = t1.clone();
    let exec_task = tokio::spawn(async move {
        let mut stdout = Vec::new();
        let code = exec_pool
            .exec_streaming(&exec_t1, "wait-for-gate", |chunk| {
                if let StreamChunk::Stdout(bytes) = chunk {
                    stdout.extend_from_slice(&bytes);
                }
            })
            .await
            .expect("in-flight exec must survive max_sessions LRU pressure");
        (code, stdout)
    });

    wait_for_exec_count(&srv_lru.exec_started_count, &srv_lru.exec_started, 1).await;
    let mut pty = lru_pool.open_pty(&t1, 80, 24).await.expect("open pty on t1");
    assert_eq!(srv_lru.connections.load(Ordering::SeqCst), 1);

    // Connecting t2 pushes t1 out of the 1-slot map; t1 must be detached, not disconnected.
    let out_t2 = lru_pool.exec(&t2, "other-server").await.expect("t2 exec");
    assert_eq!(out_t2.stdout, "other-server\n");
    assert_eq!(srv_lru.connections.load(Ordering::SeqCst), 2);

    pty.write(b"pty-survives").await.expect("pty write after LRU detach");
    let chunk = tokio::time::timeout(Duration::from_secs(2), pty.read())
        .await
        .expect("pty read timeout")
        .expect("pty must survive LRU detach");
    assert_eq!(chunk, StreamChunk::Stdout(b"pty-survives".to_vec()));

    let _ = srv_lru.exec_gate_tx.send(true);
    let (code, stdout) = exec_task.await.expect("join lru exec_task");
    assert_eq!(code, 0);
    assert_eq!(stdout, b"completed-after-gate\n");
    drop(pty);
    srv_lru.shutdown().await;

    // Part B: concurrent cold-connect race on the same PoolKey detaches the winner without killing it.
    let barrier = Arc::new(Barrier::new(2));
    let srv_race = RunningTestServer::start_with_auth_barrier(client_pub, Some(barrier)).await;
    let race_pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 4,
    });
    let race_target = SshTarget {
        server_id: "srv-race".to_owned(),
        host: srv_race.addr.ip().to_string(),
        port: srv_race.addr.port(),
        username: "race-user".to_owned(),
        private_key_pem: client_priv,
        host_key_fingerprint: Some(srv_race.host_fp_openssh.clone()),
    };

    let p1 = race_pool.clone();
    let r1 = race_target.clone();
    let j1 = tokio::spawn(async move {
        let mut stdout = Vec::new();
        let code = p1
            .exec_streaming(&r1, "wait-for-gate", |chunk| {
                if let StreamChunk::Stdout(bytes) = chunk {
                    stdout.extend_from_slice(&bytes);
                }
            })
            .await
            .expect("concurrent cold connect #1 must survive replacement");
        (code, stdout)
    });

    let p2 = race_pool.clone();
    let r2 = race_target.clone();
    let j2 = tokio::spawn(async move {
        let mut stdout = Vec::new();
        let code = p2
            .exec_streaming(&r2, "wait-for-gate", |chunk| {
                if let StreamChunk::Stdout(bytes) = chunk {
                    stdout.extend_from_slice(&bytes);
                }
            })
            .await
            .expect("concurrent cold connect #2 must succeed");
        (code, stdout)
    });

    wait_for_exec_count(&srv_race.exec_started_count, &srv_race.exec_started, 2).await;
    assert_eq!(srv_race.connections.load(Ordering::SeqCst), 2);
    let _ = srv_race.exec_gate_tx.send(true);

    let (c1, s1) = j1.await.expect("join j1");
    let (c2, s2) = j2.await.expect("join j2");
    assert_eq!(c1, 0);
    assert_eq!(s1, b"completed-after-gate\n");
    assert_eq!(c2, 0);
    assert_eq!(s2, b"completed-after-gate\n");

    srv_race.shutdown().await;
}

#[tokio::test]
async fn test_pty_split_and_exec_exit_signal() {
    let (client_priv, client_pub_str) =
        generate_ed25519_keypair("split-signal-test").expect("generate client key");
    let client_pub = PublicKey::from_openssh(&client_pub_str).expect("parse client pubkey");
    let srv = RunningTestServer::start(client_pub).await;

    let pool = SshPool::new(SshPoolConfig {
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(30),
        max_sessions: 4,
    });

    let target = SshTarget {
        server_id: "srv-split".to_owned(),
        host: srv.addr.ip().to_string(),
        port: srv.addr.port(),
        username: "dogploy".to_owned(),
        private_key_pem: client_priv,
        host_key_fingerprint: Some(srv.host_fp_openssh.clone()),
    };

    // 1. exec_streaming surfaces ChannelMsg::ExitSignal signal name in RuntimeError.
    let mut stdout = Vec::new();
    let err = pool
        .exec_streaming(&target, "emit-exit-signal", |chunk| {
            if let StreamChunk::Stdout(bytes) = chunk {
                stdout.extend_from_slice(&bytes);
            }
        })
        .await
        .expect_err("exit signal must return error");
    assert_eq!(stdout, b"partial\n");
    let msg = err.to_string();
    assert!(
        msg.contains("TERM"),
        "expected signal name TERM in error message, got: {msg}"
    );

    // 2. SshPtyHandle::split allows concurrent read and write/resize/close.
    let pty = pool.open_pty(&target, 100, 30).await.expect("open pty");
    let (mut reader, writer) = pty.split();
    let read_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(2), reader.read())
            .await
            .expect("reader timeout")
    });
    writer.resize(120, 40).await.expect("writer resize");
    writer.write(b"split-echo").await.expect("writer write");
    let chunk = read_task.await.expect("join reader").expect("chunk");
    assert_eq!(chunk, StreamChunk::Stdout(b"split-echo".to_vec()));
    assert!(srv.resized.load(Ordering::SeqCst));
    writer.close().await.expect("writer close");

    srv.shutdown().await;
}
