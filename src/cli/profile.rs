//! The `tovpn profile` commands.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use zeroize::Zeroizing;

use super::format::{labeled, plural, table};
use super::request;
use crate::control::{ProfileChangeResult, Request};
use crate::db::{self, Profile};
use crate::paths::Paths;
use crate::render::{self, ClientConf, Protocol};
use crate::{fsutil, profiles, settings};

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
pub(super) enum DaysError {
    NotANumber,
    OutOfRange,
}

/// Parse a number of days with an optional `d` suffix. The result is from 1
/// to [`profiles::MAX_DAYS`].
pub(super) fn days_from_str(value: &str) -> Result<i64, DaysError> {
    let digits = value.strip_suffix('d').unwrap_or(value);
    let days: i64 = digits.parse().map_err(|_| DaysError::NotANumber)?;
    if !profiles::days_in_range(days) {
        return Err(DaysError::OutOfRange);
    }
    Ok(days)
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
    let p: Profile = request(
        paths,
        &Request::ProfileAdd {
            name: name.map(str::to_string),
            expires_days,
            note: note.map(str::to_string),
        },
    )
    .await?;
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
    let port: u16 = db::get_parsed(conn, port_key, |v| v.parse().ok())?;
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

/// Write an exported profile to `path` (mode 0600). Without a path, use
/// [`export_file_name`] in the current directory. Return the output text.
pub fn write_export(
    p: &Profile,
    conf: &str,
    protocol: Protocol,
    path: Option<PathBuf>,
) -> Result<String> {
    let path = path.unwrap_or_else(|| PathBuf::from(export_file_name(&p.name, protocol)));
    fsutil::set_umask(0o077);
    fsutil::atomic_write(&path, conf.as_bytes(), 0o600)?;
    Ok(format!(
        "Profile {} ({}) written to {}\n",
        p.id,
        p.name,
        path.display()
    ))
}

/// Default file name of `profile export -o`. A TCP profile gets its own
/// name, so that it does not replace the UDP profile. Profile names cannot
/// contain `+`, so the TCP name cannot be the name of a different profile.
pub(super) fn export_file_name(name: &str, protocol: Protocol) -> String {
    match protocol {
        Protocol::Udp => format!("{name}.ovpn"),
        Protocol::Tcp => format!("{name}+tcp.ovpn"),
    }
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
    Ok(format_change(change, &request(paths, &req).await?))
}

pub(super) fn format_change(change: ProfileChange, r: &ProfileChangeResult) -> String {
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
    text
}
