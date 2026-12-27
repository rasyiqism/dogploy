//! Lazy in-memory async SSH session pool and OpenSSH Ed25519/RSA key generation.
//!
//! Security invariants:
//! - Private keys (`SshTarget::private_key_pem`) are decoded strictly in memory via
//!   `russh::keys::decode_secret_key` and are never written to `/tmp` or disk.
//! - `SshTarget` implements a manual `fmt::Debug` that redacts `private_key_pem`.
//! - Private key contents are never included in errors or `tracing` output.
//! - Host key verification:
//!   - When `SshTarget::host_key_fingerprint` is `Some(expected)`, the server's SHA-256
//!     host key fingerprint is verified using constant-time byte comparison (`subtle::ConstantTimeEq`).
//!     Both OpenSSH (`SHA256:<base64>`) and 64-character hex (with optional `sha256:` prefix or
//!     colon separators) formats are accepted. Any mismatch or unparseable pin is rejected.
//!   - Phase 1a default when `host_key_fingerprint` is `None`: unpinned / TOFU mode is used for
//!     compatibility with initial `/api/connect` provisioning flows where the remote server's
//!     host key fingerprint has not yet been captured. `russh` still enforces key equality on
//!     subsequent SSH rekeys (`check_server_key_rekey` default). Callers should persist and pin
//!     `host_key_fingerprint` as soon as a server is enrolled.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD};
use base64::Engine as _;
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{client, Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Sig};
use sha2::{Digest as _, Sha256};
use ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{getrandom::SysRng, LineEnding, PrivateKey};
use subtle::ConstantTimeEq as _;
use tokio::sync::Mutex;

use crate::RuntimeError;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_MAX_SESSIONS: usize = 64;
const DISCONNECT_GRACE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;

/// Connection target and credentials for a remote SSH host.
///
/// `fmt::Debug` redacts `private_key_pem` as `"[REDACTED]"`.
#[derive(Clone)]
pub struct SshTarget {
    pub server_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub private_key_pem: String,
    /// Optional pinned SHA-256 host key fingerprint (`SHA256:...` or hex).
    /// When `None`, Phase 1a uses unpinned/TOFU mode for initial `/api/connect` compatibility.
    pub host_key_fingerprint: Option<String>,
}

impl fmt::Debug for SshTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTarget")
            .field("server_id", &self.server_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("private_key_pem", &"[REDACTED]")
            .field("host_key_fingerprint", &self.host_key_fingerprint)
            .finish()
    }
}

/// Buffered output from a completed remote SSH command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
}

/// Incremental stdout/stderr chunk emitted by [`SshPool::exec_streaming`] or [`SshPtyHandle::read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamChunk {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

/// Pool sizing and timeout limits for [`SshPool`].
#[derive(Debug, Clone)]
pub struct SshPoolConfig {
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    pub idle_ttl: Duration,
    pub max_sessions: usize,
}

impl Default for SshPoolConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
            idle_ttl: DEFAULT_IDLE_TTL,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

/// Interactive SSH PTY shell channel handle (used by the Phase 1a-2 web terminal).
pub struct SshPtyHandle {
    channel: Channel<client::Msg>,
    pending: VecDeque<StreamChunk>,
    _lease: SessionLease,
}

impl SshPtyHandle {
    /// Sends raw bytes to the remote PTY stdin.
    pub async fn write(&self, data: &[u8]) -> Result<(), RuntimeError> {
        self.channel
            .data(Cursor::new(data))
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to write to PTY: {err}"),
            })
    }

    /// Reads the next stdout or stderr chunk, returning `None` once the channel closes.
    pub async fn read(&mut self) -> Option<StreamChunk> {
        if let Some(chunk) = self.pending.pop_front() {
            return Some(chunk);
        }
        while let Some(msg) = self.channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => return Some(StreamChunk::Stdout(data.to_vec())),
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    return Some(StreamChunk::Stderr(data.to_vec()))
                }
                ChannelMsg::Close => return None,
                _ => continue,
            }
        }
        None
    }

    /// Updates the remote PTY window dimensions.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), RuntimeError> {
        self.channel
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to resize PTY: {err}"),
            })
    }

    /// Signals EOF on the PTY input stream.
    pub async fn eof(&self) -> Result<(), RuntimeError> {
        self.channel
            .eof()
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to send EOF to PTY: {err}"),
            })
    }

    /// Closes the PTY channel.
    pub async fn close(&self) -> Result<(), RuntimeError> {
        self.channel
            .close()
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to close PTY: {err}"),
            })
    }

    /// Splits this PTY handle into independent reader and writer halves for concurrent I/O.
    pub fn split(self) -> (SshPtyReader, SshPtyWriter) {
        let (read_half, write_half) = self.channel.split();
        let lease = Arc::new(self._lease);
        (
            SshPtyReader {
                read_half,
                pending: self.pending,
                _lease: Arc::clone(&lease),
            },
            SshPtyWriter {
                write_half,
                _lease: lease,
            },
        )
    }
}

/// Read half of a split [`SshPtyHandle`].
pub struct SshPtyReader {
    read_half: ChannelReadHalf,
    pending: VecDeque<StreamChunk>,
    _lease: Arc<SessionLease>,
}

impl SshPtyReader {
    /// Reads the next stdout or stderr chunk, returning `None` once the channel closes.
    pub async fn read(&mut self) -> Option<StreamChunk> {
        if let Some(chunk) = self.pending.pop_front() {
            return Some(chunk);
        }
        while let Some(msg) = self.read_half.wait().await {
            match msg {
                ChannelMsg::Data { data } => return Some(StreamChunk::Stdout(data.to_vec())),
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    return Some(StreamChunk::Stderr(data.to_vec()))
                }
                ChannelMsg::Close => return None,
                _ => continue,
            }
        }
        None
    }
}

/// Write half of a split [`SshPtyHandle`].
pub struct SshPtyWriter {
    write_half: ChannelWriteHalf<client::Msg>,
    _lease: Arc<SessionLease>,
}

impl SshPtyWriter {
    /// Sends raw bytes to the remote PTY stdin.
    pub async fn write(&self, data: &[u8]) -> Result<(), RuntimeError> {
        self.write_half
            .data(Cursor::new(data))
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to write to PTY: {err}"),
            })
    }

    /// Updates the remote PTY window dimensions.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), RuntimeError> {
        self.write_half
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to resize PTY: {err}"),
            })
    }

    /// Signals EOF on the PTY input stream.
    pub async fn eof(&self) -> Result<(), RuntimeError> {
        self.write_half
            .eof()
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to send EOF to PTY: {err}"),
            })
    }

    /// Closes the PTY channel.
    pub async fn close(&self) -> Result<(), RuntimeError> {
        self.write_half
            .close()
            .await
            .map_err(|err| RuntimeError::Ssh {
                message: format!("failed to close PTY: {err}"),
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    server_id: String,
    host: String,
    port: u16,
    username: String,
    key_hash: [u8; 32],
}

impl PoolKey {
    fn from_target(target: &SshTarget) -> Self {
        let key_hash = Sha256::digest(target.private_key_pem.as_bytes()).into();
        Self {
            server_id: target.server_id.clone(),
            host: target.host.clone(),
            port: target.port,
            username: target.username.clone(),
            key_hash,
        }
    }
}

#[derive(Debug)]
enum ClientHandlerError {
    Russh(russh::Error),
    HostKeyMismatch {
        server_id: String,
        expected: String,
        actual: String,
    },
}

impl From<russh::Error> for ClientHandlerError {
    fn from(err: russh::Error) -> Self {
        Self::Russh(err)
    }
}

impl From<ClientHandlerError> for RuntimeError {
    fn from(err: ClientHandlerError) -> Self {
        match err {
            ClientHandlerError::Russh(e) => RuntimeError::Ssh {
                message: e.to_string(),
            },
            ClientHandlerError::HostKeyMismatch {
                server_id,
                expected,
                actual,
            } => RuntimeError::SshHostKeyMismatch {
                server_id,
                expected,
                actual,
            },
        }
    }
}

struct PoolClientHandler {
    server_id: String,
    host: String,
    port: u16,
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<StdMutex<Option<[u8; 32]>>>,
}

impl client::Handler for PoolClientHandler {
    type Error = ClientHandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256),
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256)
            }
        };
        let actual_bytes: [u8; 32] = fp
            .as_bytes()
            .try_into()
            .map_err(|_| ClientHandlerError::Russh(russh::Error::InvalidConfig(
                "unexpected SHA-256 fingerprint length".to_owned(),
            )))?;
        let actual_openssh = fp.to_string();

        if let Ok(mut slot) = self.observed_fingerprint.lock() {
            *slot = Some(actual_bytes);
        }

        if let Some(expected_raw) = &self.expected_fingerprint {
            verify_pinned_fingerprint(&self.server_id, expected_raw, &actual_bytes, &actual_openssh)
                .map_err(|err| match err {
                    RuntimeError::SshHostKeyMismatch {
                        server_id,
                        expected,
                        actual,
                    } => ClientHandlerError::HostKeyMismatch {
                        server_id,
                        expected,
                        actual,
                    },
                    other => ClientHandlerError::Russh(russh::Error::InvalidConfig(other.to_string())),
                })?;
            return Ok(true);
        }

        // Phase 1a default: when no host_key_fingerprint is pinned yet, allow TOFU connection
        // for initial `/api/connect` compatibility. `russh` still enforces key equality on
        // subsequent rekeys via the default `check_server_key_rekey`.
        tracing::debug!(
            server_id = %self.server_id,
            host = %self.host,
            port = self.port,
            fingerprint = %actual_openssh,
            "accepting unpinned SSH host key (Phase 1a TOFU default)"
        );
        Ok(true)
    }
}

struct SessionMeta {
    active_leases: AtomicUsize,
    last_used: StdMutex<Instant>,
}

impl SessionMeta {
    fn new(now: Instant) -> Self {
        Self {
            active_leases: AtomicUsize::new(0),
            last_used: StdMutex::new(now),
        }
    }

    fn is_leased(&self) -> bool {
        self.active_leases.load(Ordering::Acquire) > 0
    }

    fn last_used(&self) -> Instant {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
}

struct SessionLease {
    meta: Arc<SessionMeta>,
}

impl SessionLease {
    fn acquire(meta: Arc<SessionMeta>) -> Self {
        meta.active_leases.fetch_add(1, Ordering::AcqRel);
        meta.touch();
        Self { meta }
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        // Refresh last_used before releasing the lease so any observer that sees
        // active_leases == 0 also observes the updated idle timestamp.
        self.meta.touch();
        self.meta.active_leases.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PooledSession {
    generation: u64,
    handle: Arc<client::Handle<PoolClientHandler>>,
    server_fingerprint: [u8; 32],
    meta: Arc<SessionMeta>,
}

struct PoolInner {
    cfg: SshPoolConfig,
    next_generation: AtomicU64,
    sessions: Mutex<HashMap<PoolKey, PooledSession>>,
}

/// Lazy, bounded, idle-expiring in-memory SSH session pool.
#[derive(Clone)]
pub struct SshPool {
    inner: Arc<PoolInner>,
}

impl SshPool {
    pub fn new(cfg: SshPoolConfig) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                cfg,
                next_generation: AtomicU64::new(1),
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Executes a command over SSH, buffering stdout and stderr into [`CommandOutput`].
    pub async fn exec(&self, target: &SshTarget, command: &str) -> Result<CommandOutput, RuntimeError> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit_code = self
            .exec_streaming(target, command, |chunk| match chunk {
                StreamChunk::Stdout(bytes) => stdout.extend_from_slice(&bytes),
                StreamChunk::Stderr(bytes) => stderr.extend_from_slice(&bytes),
            })
            .await?;

        Ok(CommandOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    /// Executes a command over SSH while streaming `stdin` over the SSH channel
    /// (avoiding secrets in command lines or shell arguments), then sends EOF.
    pub async fn exec_with_stdin(
        &self,
        target: &SshTarget,
        command: &str,
        stdin: &[u8],
    ) -> Result<CommandOutput, RuntimeError> {
        let timeout = self.inner.cfg.command_timeout;
        let result = tokio::time::timeout(timeout, async {
            let (mut channel, _lease) = self.open_channel_with_retry(target).await?;
            channel
                .exec(true, command)
                .await
                .map_err(|err| RuntimeError::Ssh {
                    message: format!("failed to execute remote command: {err}"),
                })?;

            if !stdin.is_empty() {
                channel
                    .data(Cursor::new(stdin))
                    .await
                    .map_err(|err| RuntimeError::Ssh {
                        message: format!("failed to write remote stdin: {err}"),
                    })?;
            }
            channel.eof().await.map_err(|err| RuntimeError::Ssh {
                message: format!("failed to send EOF to remote stdin: {err}"),
            })?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code: Option<u32> = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                    ChannelMsg::Failure => {
                        return Err(RuntimeError::Ssh {
                            message: "SSH server rejected exec request".to_owned(),
                        });
                    }
                    ChannelMsg::Close => break,
                    _ => continue,
                }
            }

            let exit_code = exit_code.ok_or_else(|| RuntimeError::Ssh {
                message: "SSH channel closed without exit status".to_owned(),
            })?;
            Ok(CommandOutput {
                exit_code,
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            })
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(RuntimeError::SshTimeout {
                operation: "exec_with_stdin",
                timeout_ms: timeout_millis(timeout),
            }),
        }
    }

    /// Executes a command over SSH and streams stdout/stderr chunks to `on_chunk`.
    ///
    /// Returns the remote process exit code.
    pub async fn exec_streaming<F: FnMut(StreamChunk) + Send>(
        &self,
        target: &SshTarget,
        command: &str,
        mut on_chunk: F,
    ) -> Result<u32, RuntimeError> {
        let timeout = self.inner.cfg.command_timeout;
        let result = tokio::time::timeout(timeout, async {
            let (mut channel, _lease) = self.open_channel_with_retry(target).await?;
            channel
                .exec(true, command)
                .await
                .map_err(|err| RuntimeError::Ssh {
                    message: format!("failed to execute remote command: {err}"),
                })?;

            let mut exit_code: Option<u32> = None;
            let mut exit_signal: Option<Sig> = None;
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => on_chunk(StreamChunk::Stdout(data.to_vec())),
                    ChannelMsg::ExtendedData { data, ext: 1 } => {
                        on_chunk(StreamChunk::Stderr(data.to_vec()));
                    }
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                    ChannelMsg::ExitSignal { signal_name, .. } => {
                        exit_signal = Some(signal_name);
                    }
                    ChannelMsg::Failure => {
                        return Err(RuntimeError::Ssh {
                            message: "SSH server rejected exec request".to_owned(),
                        });
                    }
                    ChannelMsg::Close => break,
                    _ => continue,
                }
            }

            if let Some(code) = exit_code {
                return Ok(code);
            }
            if let Some(signal) = exit_signal {
                return Err(RuntimeError::Ssh {
                    message: format!("SSH command terminated by signal {signal:?}"),
                });
            }
            Err(RuntimeError::Ssh {
                message: "SSH channel closed without exit status".to_owned(),
            })
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(RuntimeError::SshTimeout {
                operation: "exec",
                timeout_ms: timeout_millis(timeout),
            }),
        }
    }

    /// Verifies SSH reachability and auth by running `echo ok && uname -srm`.
    pub async fn test_connection(&self, target: &SshTarget) -> Result<String, RuntimeError> {
        let output = self.exec(target, "echo ok && uname -srm").await?;
        if output.exit_code != 0 {
            let stderr = output.stderr.trim();
            return Err(RuntimeError::Ssh {
                message: format!(
                    "connection probe exited with code {}: {stderr}",
                    output.exit_code
                ),
            });
        }
        Ok(output.stdout.trim().to_owned())
    }

    /// Opens an interactive `xterm-256color` PTY shell channel on `target`.
    pub async fn open_pty(
        &self,
        target: &SshTarget,
        cols: u32,
        rows: u32,
    ) -> Result<SshPtyHandle, RuntimeError> {
        let timeout = self.inner.cfg.command_timeout;
        let result = tokio::time::timeout(timeout, async {
            let (mut channel, lease) = self.open_channel_with_retry(target).await?;
            let mut pending = VecDeque::new();
            channel
                .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
                .await
                .map_err(|err| RuntimeError::Ssh {
                    message: format!("failed to request PTY: {err}"),
                })?;
            wait_for_channel_reply(&mut channel, &mut pending, "PTY request").await?;
            channel
                .request_shell(true)
                .await
                .map_err(|err| RuntimeError::Ssh {
                    message: format!("failed to request shell: {err}"),
                })?;
            wait_for_channel_reply(&mut channel, &mut pending, "shell request").await?;
            Ok(SshPtyHandle {
                channel,
                pending,
                _lease: lease,
            })
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(RuntimeError::SshTimeout {
                operation: "open_pty",
                timeout_ms: timeout_millis(timeout),
            }),
        }
    }

    /// Disconnects and removes all closed or unleased idle-expired sessions from the pool.
    ///
    /// Sessions with active in-flight commands or open PTY handles are skipped so eviction
    /// never kills live channels.
    pub async fn evict_idle(&self) {
        let idle_ttl = self.inner.cfg.idle_ttl;
        let removed = {
            let mut sessions = self.inner.sessions.lock().await;
            let stale_keys: Vec<PoolKey> = sessions
                .iter()
                .filter(|(_, s)| {
                    s.handle.is_closed()
                        || (!s.meta.is_leased() && s.meta.last_used().elapsed() >= idle_ttl)
                })
                .map(|(k, _)| k.clone())
                .collect();
            stale_keys
                .into_iter()
                .filter_map(|k| {
                    let entry = sessions.remove(&k)?;
                    if entry.meta.is_leased() || entry.handle.is_closed() {
                        None
                    } else {
                        Some(entry.handle)
                    }
                })
                .collect::<Vec<_>>()
        };

        disconnect_all(removed).await;
    }

    /// Disconnects and removes every cached session belonging to `server_id`.
    pub async fn evict_server(&self, server_id: &str) {
        let removed = {
            let mut sessions = self.inner.sessions.lock().await;
            let matching_keys: Vec<PoolKey> = sessions
                .keys()
                .filter(|k| k.server_id == server_id)
                .cloned()
                .collect();
            matching_keys
                .into_iter()
                .filter_map(|k| sessions.remove(&k).map(|s| s.handle))
                .collect::<Vec<_>>()
        };

        disconnect_all(removed).await;
    }

    async fn open_channel_with_retry(
        &self,
        target: &SshTarget,
    ) -> Result<(Channel<client::Msg>, SessionLease), RuntimeError> {
        let key = PoolKey::from_target(target);
        let (handle, generation, was_reused, lease) = self.acquire_session(&key, target).await?;

        match handle.channel_open_session().await {
            Ok(channel) => Ok((channel, lease)),
            Err(err) if was_reused => {
                tracing::debug!(
                    server_id = %target.server_id,
                    host = %target.host,
                    port = target.port,
                    error = %err,
                    "reused SSH session failed to open channel; retrying once on fresh connection"
                );
                drop(lease);
                self.evict_exact(&key, generation).await;
                let (fresh_handle, _fresh_gen, fresh_lease) =
                    self.connect_and_store(&key, target).await?;
                let channel =
                    fresh_handle
                        .channel_open_session()
                        .await
                        .map_err(|retry_err| RuntimeError::Ssh {
                            message: format!(
                                "failed to open SSH session channel after reconnect: {retry_err}"
                            ),
                        })?;
                Ok((channel, fresh_lease))
            }
            Err(err) => Err(RuntimeError::Ssh {
                message: format!("failed to open SSH session channel: {err}"),
            }),
        }
    }

    async fn acquire_session(
        &self,
        key: &PoolKey,
        target: &SshTarget,
    ) -> Result<(Arc<client::Handle<PoolClientHandler>>, u64, bool, SessionLease), RuntimeError> {
        let stale_to_disconnect = {
            let mut sessions = self.inner.sessions.lock().await;
            if let Some(entry) = sessions.get(key) {
                let reusable = !entry.handle.is_closed()
                    && (entry.meta.is_leased()
                        || entry.meta.last_used().elapsed() < self.inner.cfg.idle_ttl);
                if reusable {
                    if let Some(expected_raw) = &target.host_key_fingerprint {
                        let actual_openssh = format_sha256_openssh(&entry.server_fingerprint);
                        verify_pinned_fingerprint(
                            &target.server_id,
                            expected_raw,
                            &entry.server_fingerprint,
                            &actual_openssh,
                        )?;
                    }
                    let lease = SessionLease::acquire(Arc::clone(&entry.meta));
                    return Ok((Arc::clone(&entry.handle), entry.generation, true, lease));
                }
                sessions
                    .remove(key)
                    .filter(|s| !s.meta.is_leased() && !s.handle.is_closed())
                    .map(|s| s.handle)
            } else {
                None
            }
        };

        if let Some(handle) = stale_to_disconnect {
            disconnect_one(handle).await;
        }

        let (handle, generation, lease) = self.connect_and_store(key, target).await?;
        Ok((handle, generation, false, lease))
    }

    async fn connect_and_store(
        &self,
        key: &PoolKey,
        target: &SshTarget,
    ) -> Result<(Arc<client::Handle<PoolClientHandler>>, u64, SessionLease), RuntimeError> {
        let (handle, server_fingerprint) = self.connect_and_auth(target).await?;
        let handle = Arc::new(handle);
        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
        let meta = Arc::new(SessionMeta::new(Instant::now()));
        let lease = SessionLease::acquire(Arc::clone(&meta));

        if self.inner.cfg.max_sessions == 0 {
            return Ok((handle, generation, lease));
        }

        let evicted = {
            let mut sessions = self.inner.sessions.lock().await;
            let mut to_close = Vec::new();

            // First prune closed and unleased idle-expired entries (never kill leased sessions).
            let stale_keys: Vec<PoolKey> = sessions
                .iter()
                .filter(|(_, s)| {
                    s.handle.is_closed()
                        || (!s.meta.is_leased()
                            && s.meta.last_used().elapsed() >= self.inner.cfg.idle_ttl)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in stale_keys {
                if let Some(s) = sessions.remove(&k) {
                    if !s.meta.is_leased() && !s.handle.is_closed() {
                        to_close.push(s.handle);
                    }
                }
            }

            // On concurrent cold-connect race, only disconnect the replaced session if unleased;
            // detach leased sessions so their in-flight channels finish naturally.
            if let Some(replaced) = sessions.remove(key) {
                if !replaced.meta.is_leased() && !replaced.handle.is_closed() {
                    to_close.push(replaced.handle);
                }
            }

            while sessions.len() >= self.inner.cfg.max_sessions {
                let oldest_unleased = sessions
                    .iter()
                    .filter(|(_, s)| !s.meta.is_leased())
                    .min_by_key(|(_, s)| s.meta.last_used())
                    .map(|(k, _)| k.clone());

                if let Some(evict_key) = oldest_unleased {
                    if let Some(oldest) = sessions.remove(&evict_key) {
                        if !oldest.handle.is_closed() {
                            to_close.push(oldest.handle);
                        }
                    }
                } else {
                    // All cached sessions are actively leased: detach the oldest from the map
                    // without sending SSH_MSG_DISCONNECT so in-flight work completes cleanly.
                    let oldest_leased = sessions
                        .iter()
                        .min_by_key(|(_, s)| s.meta.last_used())
                        .map(|(k, _)| k.clone());
                    let Some(detach_key) = oldest_leased else {
                        break;
                    };
                    sessions.remove(&detach_key);
                }
            }

            sessions.insert(
                key.clone(),
                PooledSession {
                    generation,
                    handle: Arc::clone(&handle),
                    server_fingerprint,
                    meta,
                },
            );

            to_close
        };

        disconnect_all(evicted).await;
        Ok((handle, generation, lease))
    }

    async fn connect_and_auth(
        &self,
        target: &SshTarget,
    ) -> Result<(client::Handle<PoolClientHandler>, [u8; 32]), RuntimeError> {
        // Decode private key strictly in memory — never write key material to disk.
        let private_key =
            decode_secret_key(&target.private_key_pem, None).map_err(|err| {
                RuntimeError::SshKeyDecode {
                    message: format!("failed to decode OpenSSH private key: {err}"),
                }
            })?;
        let private_key = Arc::new(private_key);

        let observed_fingerprint = Arc::new(StdMutex::new(None));
        let handler = PoolClientHandler {
            server_id: target.server_id.clone(),
            host: target.host.clone(),
            port: target.port,
            expected_fingerprint: target.host_key_fingerprint.clone(),
            observed_fingerprint: Arc::clone(&observed_fingerprint),
        };

        let mut client_cfg = client::Config::default();
        // Idle eviction is managed by SshPool::idle_ttl so long-running commands are not
        // terminated mid-stream by russh's inactivity timer.
        client_cfg.inactivity_timeout = None;
        client_cfg.keepalive_interval = Some(Duration::from_secs(30));
        client_cfg.keepalive_max = 3;
        let client_cfg = Arc::new(client_cfg);

        let timeout = self.inner.cfg.connect_timeout;
        let connect_result = tokio::time::timeout(timeout, async {
            let mut handle =
                client::connect(client_cfg, (target.host.as_str(), target.port), handler)
                    .await
                    .map_err(RuntimeError::from)?;

            let rsa_hash = if private_key.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|err| RuntimeError::Ssh {
                        message: format!("failed to negotiate RSA signature hash: {err}"),
                    })?
                    .flatten()
            } else {
                None
            };

            let key_with_hash = PrivateKeyWithHashAlg::new(private_key, rsa_hash);
            let auth_result = handle
                .authenticate_publickey(&target.username, key_with_hash)
                .await
                .map_err(|err| RuntimeError::Ssh {
                    message: format!("SSH public key authentication error: {err}"),
                })?;

            if !auth_result.success() {
                let _ = tokio::time::timeout(
                    DISCONNECT_GRACE_TIMEOUT,
                    handle.disconnect(Disconnect::ByApplication, "auth failed", ""),
                )
                .await;
                return Err(RuntimeError::SshAuthFailed {
                    host: target.host.clone(),
                    port: target.port,
                    username: target.username.clone(),
                });
            }

            let server_fingerprint = observed_fingerprint
                .lock()
                .ok()
                .and_then(|slot| *slot)
                .ok_or_else(|| RuntimeError::Ssh {
                    message: "missing server host key fingerprint after handshake".to_owned(),
                })?;

            Ok((handle, server_fingerprint))
        })
        .await;

        match connect_result {
            Ok(inner) => inner,
            Err(_) => Err(RuntimeError::SshTimeout {
                operation: "connect",
                timeout_ms: timeout_millis(timeout),
            }),
        }
    }

    async fn evict_exact(&self, key: &PoolKey, generation: u64) {
        let removed = {
            let mut sessions = self.inner.sessions.lock().await;
            if sessions.get(key).is_some_and(|s| s.generation == generation) {
                sessions
                    .remove(key)
                    .filter(|s| !s.meta.is_leased() && !s.handle.is_closed())
                    .map(|s| s.handle)
            } else {
                None
            }
        };
        if let Some(handle) = removed {
            disconnect_one(handle).await;
        }
    }
}

/// Generates an OpenSSH Ed25519 keypair in memory, returning `(private_openssh_pem, public_openssh)`.
pub fn generate_ed25519_keypair(comment: &str) -> Result<(String, String), RuntimeError> {
    let mut rng = UnwrapErr(SysRng);
    let keypair = Ed25519Keypair::random(&mut rng);
    encode_keypair(KeypairData::Ed25519(keypair), comment)
}

/// Generates an OpenSSH RSA keypair in memory, returning `(private_openssh_pem, public_openssh)`.
///
/// Rejects key sizes outside `2048..=8192` bits.
pub fn generate_rsa_keypair(bits: usize, comment: &str) -> Result<(String, String), RuntimeError> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(RuntimeError::SshKeyGen {
            message: format!(
                "unsupported RSA key size {bits}: must be between {MIN_RSA_BITS} and {MAX_RSA_BITS} bits"
            ),
        });
    }

    let mut rng = UnwrapErr(SysRng);
    let keypair = RsaKeypair::random(&mut rng, bits).map_err(|err| RuntimeError::SshKeyGen {
        message: format!("failed to generate RSA keypair: {err}"),
    })?;
    encode_keypair(KeypairData::Rsa(keypair), comment)
}

fn encode_keypair(keypair: KeypairData, comment: &str) -> Result<(String, String), RuntimeError> {
    let private_key =
        PrivateKey::new(keypair, comment).map_err(|err| RuntimeError::SshKeyGen {
            message: format!("failed to construct OpenSSH private key: {err}"),
        })?;
    let private_pem = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|err| RuntimeError::SshKeyGen {
            message: format!("failed to encode OpenSSH private key: {err}"),
        })?;
    let public_openssh = private_key
        .public_key()
        .to_openssh()
        .map_err(|err| RuntimeError::SshKeyGen {
            message: format!("failed to encode OpenSSH public key: {err}"),
        })?;

    Ok((private_pem.as_str().to_owned(), public_openssh))
}

fn verify_pinned_fingerprint(
    server_id: &str,
    expected_raw: &str,
    actual_bytes: &[u8; 32],
    actual_openssh: &str,
) -> Result<(), RuntimeError> {
    let expected_trimmed = expected_raw.trim();
    let expected_bytes = parse_sha256_fingerprint(expected_trimmed);
    let matches = expected_bytes
        .as_ref()
        .is_some_and(|exp| bool::from(exp.ct_eq(actual_bytes)));

    if matches {
        Ok(())
    } else {
        Err(RuntimeError::SshHostKeyMismatch {
            server_id: server_id.to_owned(),
            expected: expected_trimmed.to_owned(),
            actual: actual_openssh.to_owned(),
        })
    }
}

fn parse_sha256_fingerprint(raw: &str) -> Option<[u8; 32]> {
    if let Some(b64) = raw.strip_prefix("SHA256:") {
        if let Ok(decoded) = BASE64_NO_PAD
            .decode(b64)
            .or_else(|_| BASE64_STANDARD.decode(b64))
        {
            if let Ok(bytes) = decoded.try_into() {
                return Some(bytes);
            }
        }
    }

    let stripped = raw
        .strip_prefix("sha256:")
        .or_else(|| raw.strip_prefix("SHA256:"))
        .unwrap_or(raw)
        .replace(':', "");
    if stripped.len() != 64 {
        return None;
    }
    let decoded = hex::decode(&stripped).ok()?;
    decoded.try_into().ok()
}

fn format_sha256_openssh(bytes: &[u8; 32]) -> String {
    format!("SHA256:{}", BASE64_NO_PAD.encode(bytes))
}

fn timeout_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

async fn disconnect_one(handle: Arc<client::Handle<PoolClientHandler>>) {
    if !handle.is_closed() {
        let _ = tokio::time::timeout(
            DISCONNECT_GRACE_TIMEOUT,
            handle.disconnect(Disconnect::ByApplication, "evicted", ""),
        )
        .await;
    }
}

async fn wait_for_channel_reply(
    channel: &mut Channel<client::Msg>,
    pending: &mut VecDeque<StreamChunk>,
    operation: &str,
) -> Result<(), RuntimeError> {
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Success => return Ok(()),
            ChannelMsg::Failure => {
                return Err(RuntimeError::Ssh {
                    message: format!("SSH server rejected {operation}"),
                });
            }
            ChannelMsg::Data { data } => pending.push_back(StreamChunk::Stdout(data.to_vec())),
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                pending.push_back(StreamChunk::Stderr(data.to_vec()));
            }
            ChannelMsg::Close => {
                return Err(RuntimeError::Ssh {
                    message: format!("SSH channel closed while awaiting {operation} reply"),
                });
            }
            _ => continue,
        }
    }
    Err(RuntimeError::Ssh {
        message: format!("SSH channel closed while awaiting {operation} reply"),
    })
}

async fn disconnect_all(handles: Vec<Arc<client::Handle<PoolClientHandler>>>) {
    let mut set = tokio::task::JoinSet::new();
    for handle in handles {
        set.spawn(disconnect_one(handle));
    }
    while set.join_next().await.is_some() {}
}
