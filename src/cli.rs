//! CLI commands for the settings (`tovpn config`) and the server operation
//! (`tovpn server`).
//!
//! The `config` commands read and write the `settings` table directly. After a
//! change, they tell the daemon through the control socket. If the daemon does
//! not run, the value stays in the DB and applies at the next start.
//!
//! Only the daemon makes the DB, so the CLI does not make a new DB.

use std::io;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use serde_json::Value;

use crate::control::{self, Request};
use crate::db;
use crate::paths::Paths;
use crate::settings::{self, SettingDef};

/// Maximum time to wait for an answer from the daemon.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Open the DB for a CLI command. The daemon must have made the DB.
pub fn open_db(paths: &Paths) -> Result<Connection> {
    crate::fsutil::set_umask(0o077);
    db::open_existing(&paths.db())
}

fn find(key: &str) -> Result<&'static SettingDef> {
    settings::find(key).ok_or_else(|| {
        let keys: Vec<&str> = settings::SETTINGS.iter().map(|d| d.key).collect();
        anyhow!(
            "unknown setting '{key}'. Known settings: {}",
            keys.join(", ")
        )
    })
}

/// Output of `config list`.
pub fn config_list(conn: &Connection) -> Result<String> {
    let rows = db::list_settings(conn)?;
    let show = |v: &str| {
        if v.is_empty() {
            "-".to_string()
        } else {
            v.to_string()
        }
    };
    let table: Vec<[String; 4]> = rows
        .iter()
        .map(|r| {
            [
                r.key.clone(),
                show(&r.value),
                show(&r.default_value),
                r.description.clone(),
            ]
        })
        .collect();
    let header = [
        "KEY".to_string(),
        "VALUE".to_string(),
        "DEFAULT".to_string(),
        "DESCRIPTION".to_string(),
    ];
    let mut width = [0usize; 3];
    for row in std::iter::once(&header).chain(&table) {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&header).chain(&table) {
        out.push_str(&format!(
            "{:w0$}  {:w1$}  {:w2$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            w0 = width[0],
            w1 = width[1],
            w2 = width[2],
        ));
    }
    Ok(out)
}

/// Value of one setting.
pub fn config_get(conn: &Connection, key: &str) -> Result<String> {
    find(key)?;
    db::get_setting(conn, key)
}

/// Check and store a value. Return the stored (normal form) value.
pub fn config_set(conn: &Connection, key: &str, value: &str) -> Result<String> {
    find(key)?;
    db::set_setting(conn, key, value)
}

/// Set a setting back to its default value. Return the default value.
pub fn config_reset(conn: &Connection, key: &str) -> Result<String> {
    find(key)?;
    db::reset_setting(conn, key)
}

/// Notes for the user after a change of `key` to `value`.
pub fn change_notes(key: &str, value: &str) -> Vec<String> {
    let port_note = |proto: &str| {
        vec![
            format!(
                "Note: the container always listens on {port}/{proto}. \
                 Change the {upper} port map in docker-compose.yml to \"{value}:{port}/{proto}\".",
                port = crate::LISTEN_PORT,
                upper = proto.to_uppercase(),
            ),
            "Note: export the profiles again. Exported profiles do not change.".to_string(),
        ]
    };
    match key {
        settings::UDP_PORT => port_note("udp"),
        settings::TCP_PORT => port_note("tcp"),
        settings::PUBLIC_HOST => {
            vec!["Note: export the profiles again. Exported profiles do not change.".to_string()]
        }
        _ => Vec::new(),
    }
}

/// Result of a request to the daemon.
#[derive(Debug, PartialEq)]
pub enum Reply {
    /// The daemon did the request. Contains the response data.
    Done(Value),
    /// The daemon does not run.
    DaemonDown,
}

/// Send a request to the daemon.
///
/// Return [`Reply::DaemonDown`] if the control socket is missing or nobody
/// listens on it. Return an error if the daemon cannot do the request.
pub async fn send(paths: &Paths, req: &Request) -> Result<Reply> {
    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, control::request(&paths.ctl_sock(), req))
        .await
    {
        Err(_) => {
            return Err(anyhow!(
                "the daemon did not answer in {} s",
                REQUEST_TIMEOUT.as_secs()
            ));
        }
        Ok(Err(e)) if daemon_down(&e) => return Ok(Reply::DaemonDown),
        Ok(r) => r?,
    };
    if resp.ok {
        Ok(Reply::Done(resp.data.unwrap_or(Value::Null)))
    } else {
        Err(anyhow!(
            "{}",
            resp.error
                .unwrap_or_else(|| "the daemon gave an error".to_string())
        ))
    }
}

fn daemon_down(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            )
        })
    })
}

/// Tell the daemon that a setting changed. Return a message for the user.
pub async fn notify_change(paths: &Paths, key: &str) -> Result<Option<&'static str>> {
    let reply = send(paths, &Request::SettingChanged(key.to_string())).await?;
    Ok(match (reply, key) {
        (Reply::DaemonDown, settings::DNS_UPSTREAMS | settings::LOG_LEVEL) => {
            Some("The daemon does not run. The value applies at the next start.")
        }
        (Reply::Done(_), settings::DNS_UPSTREAMS) => Some("dnsmasq uses the new DNS servers now."),
        (Reply::Done(_), settings::LOG_LEVEL) => Some("The daemon uses the new log level now."),
        _ => None,
    })
}

/// Tell the daemon to restart OpenVPN.
pub async fn server_restart(paths: &Paths) -> Result<()> {
    match send(paths, &Request::ServerRestart).await? {
        Reply::Done(_) => Ok(()),
        Reply::DaemonDown => Err(anyhow!("the daemon does not run")),
    }
}

/// Output of `server status`, and the health of the server.
pub struct Status {
    pub text: String,
    pub healthy: bool,
}

/// Get the server status from the daemon.
pub async fn server_status(paths: &Paths) -> Result<Status> {
    let data = match send(paths, &Request::Status).await? {
        Reply::Done(v) => Some(v),
        Reply::DaemonDown => None,
    };
    format_status(data.as_ref()).context("invalid status from the daemon")
}

/// Make the `server status` output. `None` means that the daemon does not run.
pub fn format_status(data: Option<&Value>) -> Result<Status> {
    let mut lines: Vec<(&str, String)> = Vec::new();
    let healthy = match data {
        None => {
            lines.push(("daemon", "not running".into()));
            false
        }
        Some(d) => {
            let text = |k: &str| -> Result<String> {
                d.get(k)
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .with_context(|| format!("field '{k}' is missing"))
            };
            let int = |k: &str| -> Result<i64> {
                d.get(k)
                    .and_then(Value::as_i64)
                    .with_context(|| format!("field '{k}' is missing"))
            };
            let dco = d.get("dco").context("field 'dco' is missing")?;
            let dco_active = dco.get("active").and_then(Value::as_bool).unwrap_or(false);
            let dco_reason = dco.get("reason").and_then(Value::as_str).unwrap_or("");
            let public_host = text("public_host")?;
            lines.push(("daemon", "running".into()));
            lines.push(("version", text("version")?));
            lines.push(("openvpn", text("openvpn")?));
            lines.push((
                "dco",
                format!(
                    "{} ({dco_reason})",
                    if dco_active { "active" } else { "inactive" }
                ),
            ));
            lines.push(("dnsmasq", text("dnsmasq")?));
            lines.push(("sessions", int("sessions")?.to_string()));
            lines.push((
                "public host",
                if public_host.is_empty() {
                    "not set (run `tovpn config set server.public_host HOST`)".into()
                } else {
                    public_host
                },
            ));
            lines.push((
                "server cert",
                format!("expires {}", format_time(int("server_cert_not_after")?)),
            ));
            lines.push((
                "CA cert",
                format!("expires {}", format_time(int("ca_not_after")?)),
            ));
            d.get("healthy").and_then(Value::as_bool).unwrap_or(false)
        }
    };
    lines.push((
        "health",
        if healthy { "healthy" } else { "not healthy" }.into(),
    ));
    let width = lines.iter().map(|(l, _)| l.len()).max().unwrap_or(0) + 1;
    let text = lines
        .iter()
        .map(|(label, value)| format!("{:width$} {value}\n", format!("{label}:")))
        .collect();
    Ok(Status { text, healthy })
}

/// Format a Unix time as `YYYY-MM-DD HH:MM UTC`.
fn format_time(ts: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(ts) {
        Ok(t) => format!("{} {:02}:{:02} UTC", t.date(), t.hour(), t.minute()),
        Err(_) => ts.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Response;
    use serde_json::json;
    use tokio::sync::mpsc;

    fn conn() -> Connection {
        db::open_in_memory().unwrap()
    }

    fn test_paths(dir: &std::path::Path) -> Paths {
        let paths = Paths::with_roots(dir.join("data"), dir);
        std::fs::create_dir_all(&paths.run_dir).unwrap();
        paths
    }

    #[test]
    fn invalid_values_are_rejected() {
        let c = conn();
        for (key, value, hint) in [
            (settings::UDP_PORT, "0", "1 to 65535"),
            (settings::TCP_PORT, "70000", "1 to 65535"),
            (settings::DNS_UPSTREAMS, "2001:4860:4860::8888", "IPv4"),
            (settings::DNS_UPSTREAMS, "", "at least one"),
            (settings::DNS_UPSTREAMS, " , ", "at least one"),
            (
                settings::LOG_LEVEL,
                "verbose",
                "error, warn, info, debug or trace",
            ),
            (settings::PUBLIC_HOST, "bad_host", "host name or an IPv4"),
        ] {
            let err = config_set(&c, key, value).unwrap_err().to_string();
            assert!(err.contains(hint), "{key}={value}: {err}");
            assert_eq!(
                config_get(&c, key).unwrap(),
                settings::find(key).unwrap().default
            );
        }
    }

    #[test]
    fn unknown_key_is_an_error() {
        let c = conn();
        for err in [
            config_get(&c, "server.max_clients").unwrap_err(),
            config_set(&c, "server.max_clients", "10").unwrap_err(),
            config_reset(&c, "server.max_clients").unwrap_err(),
        ] {
            let msg = err.to_string();
            assert!(
                msg.contains("unknown setting 'server.max_clients'"),
                "{msg}"
            );
            assert!(msg.contains(settings::DNS_UPSTREAMS), "{msg}");
        }
    }

    #[test]
    fn set_and_reset() {
        let c = conn();
        assert_eq!(
            config_set(&c, settings::DNS_UPSTREAMS, "9.9.9.9, 149.112.112.112").unwrap(),
            "9.9.9.9,149.112.112.112"
        );
        assert_eq!(
            config_get(&c, settings::DNS_UPSTREAMS).unwrap(),
            "9.9.9.9,149.112.112.112"
        );
        assert_eq!(
            config_reset(&c, settings::DNS_UPSTREAMS).unwrap(),
            "1.1.1.1,1.0.0.1"
        );
        assert_eq!(
            config_get(&c, settings::DNS_UPSTREAMS).unwrap(),
            "1.1.1.1,1.0.0.1"
        );
    }

    #[test]
    fn list_shows_value_default_and_description() {
        let c = conn();
        config_set(&c, settings::UDP_PORT, "51820").unwrap();
        let text = config_list(&c).unwrap();
        let line = text
            .lines()
            .find(|l| l.starts_with(settings::UDP_PORT))
            .unwrap();
        assert!(line.contains("51820") && line.contains("1194") && line.contains("Public UDP"));
        assert!(text.starts_with("KEY"));
        assert_eq!(text.lines().count(), settings::SETTINGS.len() + 1);
    }

    #[test]
    fn cli_does_not_make_the_db() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let err = open_db(&paths).unwrap_err().to_string();
        assert!(err.contains("Start the server first"), "{err}");
        assert!(!paths.db().exists());
    }

    #[test]
    fn port_map_note() {
        let udp = change_notes(settings::UDP_PORT, "51820").join("\n");
        assert!(udp.contains("\"51820:1194/udp\""), "{udp}");
        assert!(udp.contains("export the profiles again"), "{udp}");
        let tcp = change_notes(settings::TCP_PORT, "8443").join("\n");
        assert!(tcp.contains("\"8443:1194/tcp\""), "{tcp}");
        assert!(
            change_notes(settings::PUBLIC_HOST, "vpn.example.com")
                .join("\n")
                .contains("export the profiles again")
        );
        assert!(change_notes(settings::LOG_LEVEL, "debug").is_empty());
        assert!(change_notes(settings::DNS_UPSTREAMS, "9.9.9.9").is_empty());
    }

    #[tokio::test]
    async fn daemon_down_when_socket_is_missing_or_stale() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        assert_eq!(
            send(&paths, &Request::Status).await.unwrap(),
            Reply::DaemonDown
        );
        drop(std::os::unix::net::UnixListener::bind(paths.ctl_sock()).unwrap());
        assert_eq!(
            send(&paths, &Request::Status).await.unwrap(),
            Reply::DaemonDown
        );
        assert_eq!(
            notify_change(&paths, settings::LOG_LEVEL).await.unwrap(),
            Some("The daemon does not run. The value applies at the next start.")
        );
        assert_eq!(
            notify_change(&paths, settings::UDP_PORT).await.unwrap(),
            None
        );
        assert!(server_restart(&paths).await.is_err());
        let status = server_status(&paths).await.unwrap();
        assert!(!status.healthy);
        assert!(status.text.contains("not running"));
    }

    #[tokio::test]
    async fn daemon_answers() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let (tx, mut rx) = mpsc::channel(4);
        control::serve(control::listen(&paths.ctl_sock()).unwrap(), tx);
        tokio::spawn(async move {
            while let Some(inc) = rx.recv().await {
                let resp = match inc.request {
                    Request::SettingChanged(k) if k == settings::DNS_UPSTREAMS => {
                        Response::err("s6-svc -h failed")
                    }
                    Request::SettingChanged(k) => Response::ok(json!({ "key": k })),
                    _ => Response::ok(json!({ "restarting": true })),
                };
                let _ = inc.reply.send(resp);
            }
        });
        assert_eq!(
            notify_change(&paths, settings::LOG_LEVEL).await.unwrap(),
            Some("The daemon uses the new log level now.")
        );
        let err = notify_change(&paths, settings::DNS_UPSTREAMS)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("s6-svc -h failed"));
        server_restart(&paths).await.unwrap();
    }

    fn status_data(openvpn: &str, healthy: bool) -> Value {
        json!({
            "version": "2.7.10-r1",
            "openvpn": openvpn,
            "dco": {"active": false, "reason": "kernel module ovpn is missing on the host"},
            "dnsmasq": "up",
            "sessions": 2,
            "server_cert_not_after": 1_798_761_600,
            "ca_not_after": 2_082_758_400,
            "public_host": "",
            "healthy": healthy,
        })
    }

    #[test]
    fn status_output() {
        let s = format_status(Some(&status_data("running", true))).unwrap();
        assert!(s.healthy);
        for part in [
            "daemon:      running",
            "openvpn:     running",
            "dco:         inactive (kernel module ovpn is missing on the host)",
            "dnsmasq:     up",
            "sessions:    2",
            "public host: not set",
            "server cert: expires 2027-01-01 00:00 UTC",
            "CA cert:     expires 2036-01-01 00:00 UTC",
            "health:      healthy",
        ] {
            assert!(s.text.contains(part), "missing '{part}' in:\n{}", s.text);
        }

        let s = format_status(Some(&status_data("stopped", false))).unwrap();
        assert!(!s.healthy);
        assert!(s.text.contains("health:      not healthy"));

        let s = format_status(None).unwrap();
        assert!(!s.healthy);
        assert_eq!(s.text, "daemon: not running\nhealth: not healthy\n");

        assert!(format_status(Some(&json!({}))).is_err());
    }
}
