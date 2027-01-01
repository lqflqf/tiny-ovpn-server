//! Control socket (`/run/tovpn/ctl.sock`).
//!
//! The CLI sends one JSON request line and receives one JSON response line.
//! The requests use the external tag form, for example
//! `"status"`, `{"setting_changed": "dns.upstreams"}` or
//! `{"profile_add": {"name": "alice"}}`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::db::Profile;
use crate::dnsmasq::ServiceState;
use crate::openvpn::DcoState;

/// Maximum size of a request line.
const MAX_REQUEST: u64 = 64 * 1024;
/// Maximum time to receive the request line. The CLI sends it at once.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A request from the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
    ServerRestart,
    SettingChanged(String),
    ProfileAdd {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        expires_days: Option<i64>,
        #[serde(default)]
        note: Option<String>,
    },
    ProfileRenew {
        id: i64,
        #[serde(default)]
        expires_days: Option<i64>,
    },
    ProfileDeactivate {
        id: i64,
    },
    ProfileActivate {
        id: i64,
    },
    ProfileDelete {
        id: i64,
    },
    SessionList {
        #[serde(default)]
        profile: Option<i64>,
    },
    SessionKill {
        id: i64,
    },
}

/// Text for the log: the type of the request, and the ID or the setting key.
/// It does not contain the name or the note of a profile.
impl std::fmt::Display for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Request::Status => f.write_str("status"),
            Request::ServerRestart => f.write_str("server_restart"),
            Request::SettingChanged(key) => write!(f, "setting_changed {key}"),
            Request::ProfileAdd { .. } => f.write_str("profile_add"),
            Request::ProfileRenew { id, .. } => write!(f, "profile_renew {id}"),
            Request::ProfileDeactivate { id } => write!(f, "profile_deactivate {id}"),
            Request::ProfileActivate { id } => write!(f, "profile_activate {id}"),
            Request::ProfileDelete { id } => write!(f, "profile_delete {id}"),
            Request::SessionList { profile: Some(id) } => write!(f, "session_list {id}"),
            Request::SessionList { profile: None } => f.write_str("session_list"),
            Request::SessionKill { id } => write!(f, "session_kill {id}"),
        }
    }
}

/// Data of the response to [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    pub version: String,
    /// True if OpenVPN runs and the daemon has its management connection.
    pub openvpn_running: bool,
    pub dco: DcoState,
    pub dnsmasq: ServiceState,
    /// True if dnsmasq listens on the tunnel address of the server.
    pub dns_listening: bool,
    /// Number of open sessions.
    pub sessions: usize,
    /// Expiry of the server certificate that OpenVPN uses. If OpenVPN does
    /// not run, the expiry of the certificate in the DB.
    pub server_cert_not_after: i64,
    /// Expiry of a newer server certificate in the DB. It applies at the next
    /// OpenVPN start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_server_cert_not_after: Option<i64>,
    pub ca_not_after: i64,
    pub public_host: String,
    pub healthy: bool,
}

/// Data of the response to a profile change (renew, deactivate, activate, delete).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileChangeResult {
    pub profile: Profile,
    /// Number of sessions that the daemon sent a disconnect command to.
    pub disconnected: usize,
    /// Number of sessions that the daemon cannot send a disconnect command to.
    #[serde(default)]
    pub not_disconnected: usize,
}

/// A response to the CLI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(data: impl Serialize) -> Self {
        match serde_json::to_value(data) {
            Ok(v) => Self {
                ok: true,
                data: Some(v),
                error: None,
            },
            Err(e) => Self::err(format!("cannot encode the response: {e}")),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

/// A request with the channel for its response.
pub struct Incoming {
    pub request: Request,
    pub reply: oneshot::Sender<Response>,
}

/// The number of requests whose response is not on the socket yet.
#[derive(Debug, Clone, Default)]
pub struct OpenReplies(Arc<watch::Sender<usize>>);

impl OpenReplies {
    /// Count a request until the guard is dropped.
    fn open(&self) -> ReplyGuard {
        self.0.send_modify(|n| *n += 1);
        ReplyGuard(self.clone())
    }

    /// Wait until all responses are written. The tasks that write them stop
    /// with the runtime, so the daemon must wait before it stops.
    pub async fn wait_written(&self) {
        if self.0.subscribe().wait_for(|n| *n == 0).await.is_err() {
            tracing::debug!("the reply counter is closed");
        }
    }
}

struct ReplyGuard(OpenReplies);

impl Drop for ReplyGuard {
    fn drop(&mut self) {
        self.0.0.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// Bind the control socket. A stale socket file is deleted first.
pub fn listen(path: &Path) -> Result<UnixListener> {
    crate::fsutil::remove_if_exists(path)?;
    let listener =
        UnixListener::bind(path).with_context(|| format!("cannot bind {}", path.display()))?;
    // ohmyrust:allow BLOCKING_IN_ASYNC_FILE reason="listen is synchronous and runs one time at start-up"
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Accept connections and send each request to `tx`.
pub fn serve(listener: UnixListener, tx: mpsc::Sender<Incoming>) -> OpenReplies {
    serve_with(listener, tx, READ_TIMEOUT)
}

fn serve_with(
    listener: UnixListener,
    tx: mpsc::Sender<Incoming>,
    read_timeout: Duration,
) -> OpenReplies {
    let replies = OpenReplies::default();
    let open = replies.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let (tx, open) = (tx.clone(), open.clone());
                    tokio::spawn(async move {
                        if let Err(e) = handle(stream, tx, &open, read_timeout).await {
                            tracing::debug!("control connection error: {e:#}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("control socket accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
    replies
}

async fn handle(
    stream: UnixStream,
    tx: mpsc::Sender<Incoming>,
    replies: &OpenReplies,
    read_timeout: Duration,
) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_REQUEST));
    tokio::time::timeout(read_timeout, reader.read_line(&mut line))
        .await
        .context("the client did not send a request in time")??;
    let _open = replies.open();
    let response = match serde_json::from_str::<Request>(line.trim()) {
        Ok(request) => {
            let (reply, rx) = oneshot::channel();
            if tx.send(Incoming { request, reply }).await.is_err() {
                Response::err("the daemon is stopping")
            } else {
                rx.await
                    .unwrap_or_else(|_| Response::err("the daemon did not answer"))
            }
        }
        Err(e) => Response::err(format!("invalid request: {e}")),
    };
    let mut out = serde_json::to_vec(&response)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    write.shutdown().await?;
    Ok(())
}

/// Send a request to the daemon and wait for the response.
pub async fn request(path: &Path, req: &Request) -> Result<Response> {
    let stream = UnixStream::connect(path).await.with_context(|| {
        format!(
            "cannot connect to the daemon at {} (is `tovpn serve` running?)",
            path.display()
        )
    })?;
    let (read, mut write) = stream.into_split();
    let mut out = serde_json::to_vec(req)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await?;
    serde_json::from_str(line.trim()).context("invalid response from the daemon")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        assert_eq!(
            serde_json::to_string(&Request::Status).unwrap(),
            "\"status\""
        );
        let r: Request = serde_json::from_str(r#"{"setting_changed": "dns.upstreams"}"#).unwrap();
        assert_eq!(r, Request::SettingChanged("dns.upstreams".into()));
        let r: Request = serde_json::from_str(r#"{"profile_add": {"name": "alice"}}"#).unwrap();
        assert_eq!(
            r,
            Request::ProfileAdd {
                name: Some("alice".into()),
                expires_days: None,
                note: None
            }
        );
        let r: Request = serde_json::from_str(r#"{"profile_add": {}}"#).unwrap();
        assert_eq!(
            r,
            Request::ProfileAdd {
                name: None,
                expires_days: None,
                note: None
            }
        );
        let r: Request = serde_json::from_str(r#"{"profile_deactivate": {"id": 7}}"#).unwrap();
        assert_eq!(r, Request::ProfileDeactivate { id: 7 });
        let r: Request = serde_json::from_str(r#"{"profile_renew": {"id": 7}}"#).unwrap();
        assert_eq!(
            r,
            Request::ProfileRenew {
                id: 7,
                expires_days: None
            }
        );
    }

    #[test]
    fn log_text_has_no_profile_data() {
        let r = Request::ProfileAdd {
            name: Some("alice".into()),
            expires_days: None,
            note: Some("private".into()),
        };
        assert_eq!(r.to_string(), "profile_add");
    }

    #[tokio::test]
    async fn round_trip_over_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = listen(&path).unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        serve(listener, tx);
        tokio::spawn(async move {
            while let Some(inc) = rx.recv().await {
                let _ = inc.reply.send(Response::ok(format!("{:?}", inc.request)));
            }
        });
        let resp = request(&path, &Request::Status).await.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data.unwrap(), "Status");
    }

    /// The daemon closes a connection that sends no request.
    #[tokio::test]
    async fn idle_connection_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let (tx, _rx) = mpsc::channel(4);
        serve_with(listen(&path).unwrap(), tx, Duration::from_millis(100));
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut got))
            .await
            .expect("the daemon did not close the connection")
            .unwrap();
        assert!(got.is_empty());
    }
}
