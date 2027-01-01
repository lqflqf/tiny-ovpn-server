//! The `tovpn session` commands.

use anyhow::Result;
use serde_json::Value;

use super::format::{format_bytes, format_time, table};
use super::request;
use crate::control::Request;
use crate::db::Session;
use crate::paths::Paths;

/// Output of `session list`.
pub async fn session_list(paths: &Paths, profile: Option<i64>) -> Result<String> {
    let sessions: Vec<Session> = request(paths, &Request::SessionList { profile }).await?;
    Ok(format_sessions(&sessions))
}

pub(super) fn format_sessions(sessions: &[Session]) -> String {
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

/// Kick a session through the daemon. Return the output text.
pub async fn session_kill(paths: &Paths, id: i64) -> Result<String> {
    let _: Value = request(paths, &Request::SessionKill { id }).await?;
    Ok(format!(
        "The daemon sent a disconnect command to session {id}. The client connects again in a few seconds.\n\
         To stop a profile, use: tovpn profile deactivate <id>\n"
    ))
}
