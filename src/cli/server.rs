//! The `tovpn server` commands.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};

use super::format::{format_time, labeled};
use super::{Reply, open_db, send};
use crate::control::{Request, StatusInfo};
use crate::db;
use crate::paths::Paths;

/// Tell the daemon to restart OpenVPN.
pub async fn server_restart(paths: &Paths) -> Result<()> {
    match send(paths, &Request::ServerRestart).await? {
        Reply::Done(_) => Ok(()),
        Reply::DaemonDown => Err(anyhow!("the daemon does not run")),
    }
}

/// Write a backup of the DB to `file`. Without `file`, write it to the data
/// directory, with the time in the name. Return the output text.
pub fn server_backup(paths: &Paths, file: Option<PathBuf>, now: i64) -> Result<String> {
    let file = match file {
        Some(f) => f,
        None => paths.data_dir.join(backup_name(now)?),
    };
    db::backup(&open_db(paths)?, &file)?;
    Ok(format!(
        "Backup written to {}\n\
         It contains all private keys. Move it to a safe place on a different disk.\n",
        file.display()
    ))
}

fn backup_name(now: i64) -> Result<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(now)?;
    Ok(format!(
        "tovpn-backup-{}-{:02}{:02}{:02}.db",
        t.date(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

/// Output of `server status`, and the health of the server.
pub struct Status {
    pub text: String,
    pub healthy: bool,
}

/// Get the server status from the daemon.
pub async fn server_status(paths: &Paths) -> Result<Status> {
    let info = match send(paths, &Request::Status).await? {
        Reply::Done(v) => Some(
            serde_json::from_value::<StatusInfo>(v).context("invalid status from the daemon")?,
        ),
        Reply::DaemonDown => None,
    };
    Ok(format_status(info.as_ref()))
}

/// Make the `server status` output. `None` means that the daemon does not run.
pub fn format_status(info: Option<&StatusInfo>) -> Status {
    let mut lines: Vec<(&str, String)> = Vec::new();
    let healthy = match info {
        None => {
            lines.push(("daemon", "not running".into()));
            false
        }
        Some(s) => {
            lines.push(("daemon", "running".into()));
            lines.push(("version", s.version.clone()));
            lines.push((
                "openvpn",
                if s.openvpn_running {
                    "running"
                } else {
                    "stopped"
                }
                .into(),
            ));
            lines.push((
                "dco",
                format!(
                    "{} ({})",
                    if s.dco.active { "active" } else { "inactive" },
                    s.dco.reason
                ),
            ));
            lines.push(("dnsmasq", s.dnsmasq.to_string()));
            lines.push((
                "tunnel dns",
                if s.dns_listening {
                    "listening"
                } else {
                    "not listening"
                }
                .into(),
            ));
            lines.push(("sessions", s.sessions.to_string()));
            lines.push((
                "public host",
                if s.public_host.is_empty() {
                    "not set (run `tovpn config set server.public_host HOST`)".into()
                } else {
                    s.public_host.clone()
                },
            ));
            lines.push((
                "server cert",
                format!("expires {}", format_time(s.server_cert_not_after)),
            ));
            if let Some(next) = s.next_server_cert_not_after {
                lines.push((
                    "next server cert",
                    format!(
                        "expires {}; it applies at the next OpenVPN start",
                        format_time(next)
                    ),
                ));
            }
            lines.push((
                "CA cert",
                format!("expires {}", format_time(s.ca_not_after)),
            ));
            s.healthy
        }
    };
    lines.push((
        "health",
        if healthy { "healthy" } else { "not healthy" }.into(),
    ));
    Status {
        text: labeled(&lines),
        healthy,
    }
}
