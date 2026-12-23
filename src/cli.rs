//! CLI commands for the settings (`tovpn config`), the server operation
//! (`tovpn server`), the profiles (`tovpn profile`) and the sessions
//! (`tovpn session`).
//!
//! The `config` commands read and write the `settings` table directly. After a
//! change, they tell the daemon through the control socket. If the daemon does
//! not run, the value stays in the DB and applies at the next start.
//!
//! `profile list`, `profile show` and `profile export` read the DB directly.
//! All other profile and session commands send a request to the daemon.
//!
//! `server backup` also reads the DB directly.
//!
//! Only the daemon makes the DB, so the CLI does not make a new DB.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::control::{self, ProfileChangeResult, Request, StatusInfo};
use crate::db::{self, Profile, Session};
use crate::paths::Paths;
use crate::profiles;
use crate::render::{self, ClientConf, Protocol};
use crate::settings::{self, Apply, SettingDef};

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
    let show = |v: String| if v.is_empty() { "-".to_string() } else { v };
    let mut rows = vec![
        ["KEY", "VALUE", "DEFAULT", "DESCRIPTION"]
            .map(String::from)
            .to_vec(),
    ];
    for r in db::list_settings(conn)? {
        rows.push(vec![
            r.key,
            show(r.value),
            show(r.default_value),
            r.description,
        ]);
    }
    Ok(table(&rows))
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
    let Some(def) = settings::find(key) else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    let proto = match key {
        settings::UDP_PORT => Some("udp"),
        settings::TCP_PORT => Some("tcp"),
        _ => None,
    };
    if let Some(proto) = proto {
        notes.push(format!(
            "Note: the container always listens on {port}/{proto}. \
             Change the {upper} port map in docker-compose.yml to \"{value}:{port}/{proto}\".",
            port = crate::LISTEN_PORT,
            upper = proto.to_uppercase(),
        ));
    }
    match def.apply {
        Apply::Now { .. } => {}
        Apply::NextExport => notes
            .push("Note: export the profiles again. Exported profiles do not change.".to_string()),
        Apply::NextStart => notes.push(
            "Note: the value applies at the next OpenVPN start. To apply it now, run: \
             tovpn server restart (all sessions are disconnected)."
                .to_string(),
        ),
        Apply::NewConnections => notes.push(
            "Note: the value applies to new connections. Connected sessions keep the old value. \
             Exported profiles do not change."
                .to_string(),
        ),
    }
    notes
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
    let Some(Apply::Now { done }) = settings::find(key).map(|d| d.apply) else {
        return Ok(None);
    };
    Ok(Some(match reply {
        Reply::DaemonDown => "The daemon does not run. The value applies at the next start.",
        Reply::Done(_) => done,
    }))
}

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

/// Make `label: value` lines with the values in one column.
fn labeled(lines: &[(&str, String)]) -> String {
    let width = lines.iter().map(|(l, _)| l.len()).max().unwrap_or(0) + 1;
    lines
        .iter()
        .map(|(label, value)| format!("{:width$} {value}\n", format!("{label}:")))
        .collect()
}

/// Send a request that needs the daemon. Return the response data.
async fn daemon_request(paths: &Paths, req: &Request) -> Result<Value> {
    match send(paths, req).await? {
        Reply::Done(v) => Ok(v),
        Reply::DaemonDown => Err(anyhow!("the daemon does not run. Start the server first")),
    }
}

/// Parse `--expires`: a number of days, with an optional `d` suffix (`365d`).
pub fn parse_days(value: &str) -> Result<i64, String> {
    days_from_str(value).map_err(|e| match e {
        DaysError::NotANumber => format!("'{value}' is not a number of days, for example 365d"),
        DaysError::OutOfRange => {
            format!("the lifetime must be from 1 to {} days", profiles::MAX_DAYS)
        }
    })
}

/// Error of [`days_from_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaysError {
    NotANumber,
    OutOfRange,
}

/// Parse a number of days with an optional `d` suffix. The result is from 1
/// to [`profiles::MAX_DAYS`].
fn days_from_str(value: &str) -> Result<i64, DaysError> {
    let digits = value.strip_suffix('d').unwrap_or(value);
    let days: i64 = digits.parse().map_err(|_| DaysError::NotANumber)?;
    if !profiles::days_in_range(days) {
        return Err(DaysError::OutOfRange);
    }
    Ok(days)
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// Make a table. All columns except the last are padded.
fn table(rows: &[Vec<String>]) -> String {
    let cols = rows.first().map_or(0, Vec::len);
    let mut width = vec![0usize; cols];
    for row in rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            if i + 1 == row.len() {
                line.push_str(cell);
            } else {
                line.push_str(&format!("{cell:w$}  ", w = width[i]));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn expiry(p: &Profile, now: i64) -> String {
    let date = crate::format_date(p.expires_at);
    if p.expires_at <= now {
        format!("{date} (expired)")
    } else {
        date
    }
}

/// Add a profile through the daemon. Return the output text.
pub async fn profile_add(
    paths: &Paths,
    name: Option<&str>,
    expires_days: Option<i64>,
    note: Option<&str>,
) -> Result<String> {
    let data = daemon_request(
        paths,
        &Request::ProfileAdd {
            name: name.map(str::to_string),
            expires_days,
            note: note.map(str::to_string),
        },
    )
    .await?;
    let p: Profile = serde_json::from_value(data).context("invalid response from the daemon")?;
    Ok(format!(
        "Profile {id} ({name}) added. It expires on {date}.\n\
         Export it with: tovpn profile export {id} -o {name}.ovpn\n",
        id = p.id,
        name = p.name,
        date = crate::format_date(p.expires_at),
    ))
}

/// Output of `profile list`.
pub fn profile_list(conn: &Connection, now: i64) -> Result<String> {
    let profiles = db::profile_list(conn)?;
    if profiles.is_empty() {
        return Ok("No profiles. Add one with: tovpn profile add <name>\n".into());
    }
    let counts = db::sessions_open_count(conn)?;
    let mut rows = vec![
        ["ID", "NAME", "STATUS", "EXPIRES", "SESSIONS", "NOTE"]
            .map(String::from)
            .to_vec(),
    ];
    for p in profiles {
        let expires = expiry(&p, now);
        rows.push(vec![
            p.id.to_string(),
            p.name,
            p.status.to_string(),
            expires,
            counts.get(&p.id).copied().unwrap_or(0).to_string(),
            p.note.unwrap_or_else(|| "-".into()),
        ]);
    }
    Ok(table(&rows))
}

/// Output of `profile show`.
pub fn profile_show(conn: &Connection, id: i64, now: i64) -> Result<String> {
    let p = profiles::get(conn, id)?;
    let sessions = db::sessions_open_count(conn)?
        .get(&p.id)
        .copied()
        .unwrap_or(0);
    let expires = expiry(&p, now);
    let mut lines = vec![
        ("id", p.id.to_string()),
        ("name", p.name),
        ("status", p.status.to_string()),
    ];
    if let Some(at) = p.deactivated_at {
        lines.push(("deactivated", crate::format_date(at)));
    }
    lines.extend([
        ("created", crate::format_date(p.created_at)),
        ("expires", expires),
        ("sessions", sessions.to_string()),
        ("note", p.note.unwrap_or_else(|| "-".into())),
    ]);
    Ok(labeled(&lines))
}

/// Make the `.ovpn` file of a profile for one protocol. Return the profile
/// and the file contents.
pub fn profile_export(
    conn: &Connection,
    id: i64,
    protocol: Protocol,
) -> Result<(Profile, Zeroizing<String>)> {
    let p = profiles::get(conn, id)?;
    let host = db::get_setting(conn, settings::PUBLIC_HOST)?;
    if host.is_empty() {
        bail!(
            "{} is not set. Set it with: tovpn config set {} HOST",
            settings::PUBLIC_HOST,
            settings::PUBLIC_HOST
        );
    }
    let port_key = match protocol {
        Protocol::Udp => settings::UDP_PORT,
        Protocol::Tcp => settings::TCP_PORT,
    };
    let port: u16 = db::get_setting(conn, port_key)?
        .parse()
        .with_context(|| format!("invalid value of {port_key}"))?;
    let keys = db::cert_active_keys(conn, id)?
        .with_context(|| format!("profile {id} has no active certificate"))?;
    let pki = db::pki_require(conn)?;
    let conf = render::client_conf(&ClientConf {
        profile_id: p.id,
        profile_name: &p.name,
        host: &host,
        protocol,
        port,
        ca_cert: &pki.ca_cert,
        cert: &keys.cert.cert,
        key: &keys.key,
        tls_crypt_v2_key: &keys.tls_crypt_v2_key,
    });
    Ok((p, conf))
}

/// A profile change through the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileChange {
    /// Renew with a lifetime in days (default 3650).
    Renew {
        expires_days: Option<i64>,
    },
    Deactivate,
    Activate,
    Delete,
}

/// Run `renew`, `deactivate`, `activate` or `delete`. Return the output text.
pub async fn profile_change(paths: &Paths, change: ProfileChange, id: i64) -> Result<String> {
    let req = match change {
        ProfileChange::Renew { expires_days } => Request::ProfileRenew { id, expires_days },
        ProfileChange::Deactivate => Request::ProfileDeactivate { id },
        ProfileChange::Activate => Request::ProfileActivate { id },
        ProfileChange::Delete => Request::ProfileDelete { id },
    };
    format_change(change, daemon_request(paths, &req).await?)
}

fn format_change(change: ProfileChange, data: Value) -> Result<String> {
    let r: ProfileChangeResult =
        serde_json::from_value(data).context("invalid response from the daemon")?;
    let p = &r.profile;
    let who = format!("Profile {} ({})", p.id, p.name);
    let disconnected = format!(
        "The daemon sent a disconnect command to {}.",
        plural(r.disconnected, "session")
    );
    let mut text = match change {
        ProfileChange::Renew { .. } => format!(
            "{who} renewed. It expires on {}. {disconnected}\n\
             Export the profile again and import it on all devices: the old file cannot connect now.\n",
            crate::format_date(p.expires_at)
        ),
        ProfileChange::Deactivate => format!(
            "{who} deactivated. {disconnected}\n\
             The profile cannot connect until you run: tovpn profile activate {}\n",
            p.id
        ),
        ProfileChange::Activate => {
            format!("{who} activated. The same .ovpn file can connect again.\n")
        }
        ProfileChange::Delete => format!("{who} deleted.\n"),
    };
    if r.not_disconnected > 0 {
        text.push_str(&format!(
            "Warning: the daemon cannot send a disconnect command to {}. \
             Run `tovpn server restart` to disconnect all sessions.\n",
            plural(r.not_disconnected, "session")
        ));
    }
    Ok(text)
}

/// Output of `session list`.
pub async fn session_list(paths: &Paths, profile: Option<i64>) -> Result<String> {
    let data = daemon_request(paths, &Request::SessionList { profile }).await?;
    let sessions: Vec<Session> =
        serde_json::from_value(data).context("invalid response from the daemon")?;
    Ok(format_sessions(&sessions))
}

fn format_sessions(sessions: &[Session]) -> String {
    if sessions.is_empty() {
        return "No active sessions.\n".into();
    }
    let mut rows = vec![
        [
            "ID",
            "PROFILE",
            "NAME",
            "REAL ADDRESS",
            "VPN IP",
            "IN",
            "OUT",
            "CONNECTED",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let dash = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
    for s in sessions {
        rows.push(vec![
            s.id.to_string(),
            s.profile_id.to_string(),
            s.profile_name.clone(),
            dash(&s.real_addr),
            dash(&s.vpn_ip),
            format_bytes(s.bytes_in),
            format_bytes(s.bytes_out),
            format_time(s.connected_at),
        ]);
    }
    table(&rows)
}

/// Format a byte count with a binary unit (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
fn format_bytes(n: i64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "the value is shown with one decimal, so the lost precision is not visible"
    )]
    let mut v = n as f64 / 1024.0;
    let mut unit = UNITS[0];
    for u in &UNITS[1..] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = u;
    }
    format!("{v:.1} {unit}")
}

/// Kick a session through the daemon. Return the output text.
pub async fn session_kill(paths: &Paths, id: i64) -> Result<String> {
    daemon_request(paths, &Request::SessionKill { id }).await?;
    Ok(format!(
        "The daemon sent a disconnect command to session {id}. The client connects again in a few seconds.\n\
         To stop a profile, use: tovpn profile deactivate <id>\n"
    ))
}

/// Format a Unix time as `YYYY-MM-DD HH:MM UTC`.
fn format_time(ts: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(ts) {
        Ok(t) => format!("{} {:02}:{:02} UTC", t.date(), t.hour(), t.minute()),
        Err(_) => ts.to_string(),
    }
}

#[cfg(test)]
mod tests;
