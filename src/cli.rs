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
//! Only the daemon makes the DB, so the CLI does not make a new DB.

use std::io;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::control::{self, Request};
use crate::db::{self, Profile, Session};
use crate::paths::Paths;
use crate::profiles;
use crate::render::{self, ClientConf, Protocol};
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
        .into_iter()
        .map(|r| [r.key, show(&r.value), show(&r.default_value), r.description])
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
        settings::DATA_CIPHER => vec![
            "Note: the value applies to new connections. Connected sessions keep their cipher. \
             Exported profiles do not change."
                .to_string(),
        ],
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

fn plural(n: u64, word: &str) -> String {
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
    name: &str,
    expires_days: Option<i64>,
    note: Option<&str>,
) -> Result<String> {
    let data = daemon_request(
        paths,
        &Request::ProfileAdd {
            name: name.to_string(),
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
            p.status,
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
        ("status", p.status),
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
    let width = lines.iter().map(|(l, _)| l.len()).max().unwrap_or(0) + 1;
    Ok(lines
        .iter()
        .map(|(label, value)| format!("{:width$} {value}\n", format!("{label}:")))
        .collect())
}

/// Make the `.ovpn` file of a profile with one `<connection>` block for each
/// protocol, in order. Return the profile and the file contents.
pub fn profile_export(
    conn: &Connection,
    id: i64,
    protocols: &[Protocol],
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
    let port = |key: &str| -> Result<u16> {
        db::get_setting(conn, key)?
            .parse()
            .with_context(|| format!("invalid value of {key}"))
    };
    let udp_port = port(settings::UDP_PORT)?;
    let tcp_port = port(settings::TCP_PORT)?;
    let keys = db::cert_active_keys(conn, id)?
        .with_context(|| format!("profile {id} has no active certificate"))?;
    let pki = db::pki_get(conn)?.context("the PKI is not initialized")?;
    let conf = render::client_conf(&ClientConf {
        profile_id: p.id,
        profile_name: &p.name,
        host: &host,
        udp_port,
        tcp_port,
        protocols,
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
    Renew,
    Deactivate,
    Activate,
    Delete,
}

/// Run `renew`, `deactivate`, `activate` or `delete`. Return the output text.
pub async fn profile_change(paths: &Paths, change: ProfileChange, id: i64) -> Result<String> {
    let req = match change {
        ProfileChange::Renew => Request::ProfileRenew { id },
        ProfileChange::Deactivate => Request::ProfileDeactivate { id },
        ProfileChange::Activate => Request::ProfileActivate { id },
        ProfileChange::Delete => Request::ProfileDelete { id },
    };
    format_change(change, &daemon_request(paths, &req).await?)
}

fn format_change(change: ProfileChange, data: &Value) -> Result<String> {
    let p: Profile = serde_json::from_value(
        data.get("profile")
            .cloned()
            .context("field 'profile' is missing")?,
    )
    .context("invalid response from the daemon")?;
    let n = data
        .get("disconnected")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let who = format!("Profile {} ({})", p.id, p.name);
    let disconnected = format!("{} disconnected.", plural(n, "session"));
    Ok(match change {
        ProfileChange::Renew => format!(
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
    })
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
        "Session {id} is disconnected. The client connects again in a few seconds.\n\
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

#[cfg(kani)]
mod verification {
    use super::*;
    use crate::kani_util::{any_decimal, any_str};

    /// No panic. A result is in `1..=MAX_DAYS`.
    #[kani::proof]
    #[kani::unwind(7)]
    fn days_from_str_range() {
        let bytes: [u8; 5] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let r = days_from_str(s);
        if let Ok(days) = r {
            assert!(days >= 1 && days <= profiles::MAX_DAYS);
        }
        kani::cover!(r == Ok(profiles::MAX_DAYS));
        kani::cover!(r == Err(DaysError::OutOfRange));
        kani::cover!(r == Err(DaysError::NotANumber));
    }

    /// Each value in `1..=MAX_DAYS` is accepted, with and without `d`.
    /// The text has 4 digits, so a short value has leading zeros.
    #[kani::proof]
    #[kani::unwind(6)]
    fn days_from_str_accepts_range() {
        let (value, mut text) = any_decimal::<4>();
        let days = value as i64;
        kani::assume((1..=profiles::MAX_DAYS).contains(&days));
        if kani::any() {
            text.push('d');
        }
        assert_eq!(days_from_str(&text), Ok(days));
        kani::cover!(days == profiles::MAX_DAYS);
    }
}
