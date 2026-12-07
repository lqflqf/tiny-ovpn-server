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
use crate::render::{self, ClientConf};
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

/// Send a request that needs the daemon. Return the response data.
async fn daemon_request(paths: &Paths, req: &Request) -> Result<Value> {
    match send(paths, req).await? {
        Reply::Done(v) => Ok(v),
        Reply::DaemonDown => Err(anyhow!("the daemon does not run. Start the server first")),
    }
}

/// Parse `--expires`: a number of days, with an optional `d` suffix (`365d`).
pub fn parse_days(value: &str) -> Result<i64, String> {
    let digits = value.strip_suffix('d').unwrap_or(value);
    let days: i64 = digits
        .parse()
        .map_err(|_| format!("'{value}' is not a number of days, for example 365d"))?;
    if !(1..=profiles::MAX_DAYS).contains(&days) {
        return Err(format!(
            "the lifetime must be from 1 to {} days",
            profiles::MAX_DAYS
        ));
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
    cipher: Option<&str>,
    note: Option<&str>,
) -> Result<String> {
    let data = daemon_request(
        paths,
        &Request::ProfileAdd {
            name: name.to_string(),
            expires_days,
            cipher: cipher.map(str::to_string),
            note: note.map(str::to_string),
        },
    )
    .await?;
    let p: Profile = serde_json::from_value(data).context("invalid response from the daemon")?;
    Ok(format!(
        "Profile {id} ({name}) added. Data cipher: {cipher}. It expires on {date}.\n\
         Export it with: tovpn profile export {id} -o {name}.ovpn\n",
        id = p.id,
        name = p.name,
        cipher = p.data_cipher,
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
        [
            "ID", "NAME", "STATUS", "EXPIRES", "CIPHER", "SESSIONS", "NOTE",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for p in &profiles {
        rows.push(vec![
            p.id.to_string(),
            p.name.clone(),
            p.status.clone(),
            expiry(p, now),
            p.data_cipher.clone(),
            counts.get(&p.id).copied().unwrap_or(0).to_string(),
            p.note.clone().unwrap_or_else(|| "-".into()),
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
    let mut lines = vec![
        ("id", p.id.to_string()),
        ("name", p.name.clone()),
        ("status", p.status.clone()),
    ];
    if let Some(at) = p.deactivated_at {
        lines.push(("deactivated", crate::format_date(at)));
    }
    lines.extend([
        ("created", crate::format_date(p.created_at)),
        ("expires", expiry(&p, now)),
        ("cipher", p.data_cipher.clone()),
        ("sessions", sessions.to_string()),
        ("note", p.note.clone().unwrap_or_else(|| "-".into())),
    ]);
    let width = lines.iter().map(|(l, _)| l.len()).max().unwrap_or(0) + 1;
    Ok(lines
        .iter()
        .map(|(label, value)| format!("{:width$} {value}\n", format!("{label}:")))
        .collect())
}

/// Make the `.ovpn` file of a profile. Return the profile and the file contents.
pub fn profile_export(conn: &Connection, id: i64) -> Result<(Profile, Zeroizing<String>)> {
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
        data_cipher: &p.data_cipher,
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

    /// A DB with a PKI and two profiles: 1 (`alice`, active) and 2 (`bob`, inactive).
    fn profile_db() -> Connection {
        use crate::profiles::tests::{add_req, test_keys};
        let c = conn();
        let keys = test_keys();
        let srv = crate::pki::issue_server(&keys.ca_cert, &keys.ca_key).unwrap();
        db::pki_insert(
            &c,
            &db::PkiRow {
                ca_cert: keys.ca_cert.clone(),
                ca_key: keys.ca_key.clone(),
                server_cert: srv.cert_pem,
                server_key: srv.key_pem,
                server_not_after: srv.not_after,
                tls_crypt_v2_server_key: Zeroizing::new("S".into()),
                crl_number: 0,
            },
        )
        .unwrap();
        let req = profiles::AddRequest {
            note: Some("Alice, sales".into()),
            ..add_req("alice")
        };
        profiles::add_with_key(&c, &keys, &req, "TC2 KEY").unwrap();
        profiles::add_with_key(&c, &keys, &add_req("bob"), "T").unwrap();
        profiles::deactivate(&c, 2).unwrap();
        db::session_open(&c, 1, 5, 1, "01", None, 0).unwrap();
        c
    }

    #[test]
    fn expires_argument() {
        assert_eq!(parse_days("365d").unwrap(), 365);
        assert_eq!(parse_days("30").unwrap(), 30);
        assert_eq!(parse_days("3650d").unwrap(), 3650);
        assert!(parse_days("0d").unwrap_err().contains("1 to 3650"));
        assert!(parse_days("3651d").unwrap_err().contains("1 to 3650"));
        assert!(parse_days("1y").unwrap_err().contains("number of days"));
        assert!(parse_days("-5d").is_err());
    }

    #[test]
    fn profile_list_and_show() {
        let c = profile_db();
        let now = crate::now();
        let text = profile_list(&c, now).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].starts_with("ID  NAME   STATUS    EXPIRES"),
            "{text}"
        );
        assert!(lines[1].starts_with("1   alice  active"), "{text}");
        assert!(
            lines[1].contains("AES-128-GCM  1         Alice, sales"),
            "{text}"
        );
        assert!(lines[2].starts_with("2   bob    inactive"), "{text}");
        assert!(lines[2].ends_with("0         -"), "{text}");

        let show = profile_show(&c, 2, now).unwrap();
        assert!(show.contains("status:      inactive\n"), "{show}");
        assert!(show.contains("deactivated: "), "{show}");
        let show = profile_show(&c, 1, now).unwrap();
        assert!(show.contains("sessions: 1\n"), "{show}");
        assert!(!show.contains("deactivated"), "{show}");
        let later = crate::now() + 4000 * 86_400;
        assert!(profile_show(&c, 1, later).unwrap().contains("(expired)"));
        assert_eq!(
            profile_show(&c, 9, now).unwrap_err().to_string(),
            "no profile 9"
        );
        // No command output except export has a private key.
        for out in [
            profile_list(&c, now).unwrap(),
            profile_show(&c, 1, now).unwrap(),
        ] {
            assert!(!out.contains("PRIVATE KEY") && !out.contains("TC2 KEY"));
        }

        let empty = conn();
        assert!(
            profile_list(&empty, now)
                .unwrap()
                .starts_with("No profiles.")
        );
    }

    #[test]
    fn export() {
        let c = profile_db();
        let err = profile_export(&c, 1).unwrap_err().to_string();
        assert!(err.contains("server.public_host is not set"), "{err}");
        config_set(&c, settings::PUBLIC_HOST, "vpn.example.com").unwrap();
        config_set(&c, settings::UDP_PORT, "51820").unwrap();
        let (p, conf) = profile_export(&c, 1).unwrap();
        assert_eq!(p.name, "alice");
        assert!(conf.contains("remote vpn.example.com 51820 udp4\n"));
        assert!(conf.contains("remote vpn.example.com 443 tcp4-client\n"));
        assert!(conf.contains("data-ciphers AES-128-GCM\n"));
        assert!(conf.contains("<tls-crypt-v2>\nTC2 KEY\n</tls-crypt-v2>"));
        assert!(conf.contains("PRIVATE KEY-----\n</key>"));
        let ca = db::pki_get(&c).unwrap().unwrap().ca_cert;
        assert!(conf.contains(ca.trim()));
        // An inactive profile can be exported.
        assert_eq!(profile_export(&c, 2).unwrap().0.status, "inactive");
        assert_eq!(
            profile_export(&c, 9).unwrap_err().to_string(),
            "no profile 9"
        );
    }

    #[test]
    fn change_output() {
        let p = json!({
            "id": 7, "name": "alice", "status": "active", "data_cipher": "AES-128-GCM",
            "created_at": 0, "expires_at": 2_082_758_400, "deactivated_at": null, "note": null,
        });
        let data = json!({"profile": p, "disconnected": 2});
        let text = format_change(ProfileChange::Renew, &data).unwrap();
        assert!(
            text.starts_with(
                "Profile 7 (alice) renewed. It expires on 2036-01-01. 2 sessions disconnected."
            ),
            "{text}"
        );
        let data = json!({"profile": p, "disconnected": 1});
        let text = format_change(ProfileChange::Deactivate, &data).unwrap();
        assert!(
            text.contains("deactivated. 1 session disconnected."),
            "{text}"
        );
        assert!(text.contains("tovpn profile activate 7"), "{text}");
        let text = format_change(ProfileChange::Delete, &data).unwrap();
        assert_eq!(text, "Profile 7 (alice) deleted.\n");
        assert!(format_change(ProfileChange::Activate, &json!({})).is_err());
    }

    #[test]
    fn session_output() {
        assert_eq!(format_sessions(&[]), "No active sessions.\n");
        let s = Session {
            id: 42,
            run_id: 1,
            mgmt_cid: 3,
            profile_id: 7,
            profile_name: "alice".into(),
            cert_serial: "01".into(),
            real_addr: Some("203.0.113.7:51820".into()),
            vpn_ip: None,
            bytes_in: 1536,
            bytes_out: 5 * 1024 * 1024 * 1024,
            connected_at: 1_798_761_600,
            disconnected_at: None,
        };
        let text = format_sessions(&[s]);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].starts_with("ID  PROFILE  NAME   REAL ADDRESS"),
            "{text}"
        );
        assert_eq!(
            lines[1],
            "42  7        alice  203.0.113.7:51820  -       1.5 KiB  5.0 GiB  2027-01-01 00:00 UTC"
        );
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
    }

    #[tokio::test]
    async fn profile_commands_need_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        for err in [
            profile_add(&paths, "alice", None, None, None)
                .await
                .unwrap_err(),
            profile_change(&paths, ProfileChange::Deactivate, 1)
                .await
                .unwrap_err(),
            session_list(&paths, None).await.unwrap_err(),
            session_kill(&paths, 1).await.unwrap_err(),
        ] {
            assert!(err.to_string().contains("the daemon does not run"), "{err}");
        }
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
