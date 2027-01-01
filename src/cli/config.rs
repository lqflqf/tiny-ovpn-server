//! The `tovpn config` commands.

use anyhow::{Result, anyhow};
use rusqlite::Connection;

use super::format::table;
use super::{Reply, send};
use crate::control::Request;
use crate::db;
use crate::paths::Paths;
use crate::settings::{self, Apply, SettingDef};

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
        Apply::Now(_) => {}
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

/// Tell the daemon that a setting changed. Return a message for the user.
pub async fn notify_change(paths: &Paths, key: &str) -> Result<Option<&'static str>> {
    let reply = send(paths, &Request::SettingChanged(key.to_string())).await?;
    let Some(Apply::Now(action)) = settings::find(key).map(|d| d.apply) else {
        return Ok(None);
    };
    Ok(Some(match reply {
        Reply::DaemonDown => "The daemon does not run. The value applies at the next start.",
        Reply::Done(_) => action.done(),
    }))
}
