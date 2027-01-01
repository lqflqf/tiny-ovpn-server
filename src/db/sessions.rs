//! The `sessions` table.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

/// The OpenVPN run and the client ID of a session. OpenVPN uses the client IDs
/// again in each run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKey {
    pub run_id: i64,
    pub cid: u64,
}

/// Number of bytes that the server received from a client and sent to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bytes {
    pub received: u64,
    pub sent: u64,
}

/// A row of the `sessions` table, with the profile name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Session {
    pub id: i64,
    pub run_id: i64,
    pub mgmt_cid: u64,
    pub profile_id: i64,
    pub profile_name: String,
    pub cert_serial: String,
    pub real_addr: Option<String>,
    pub vpn_ip: Option<String>,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub connected_at: i64,
    pub disconnected_at: Option<i64>,
}

const SESSION_SELECT: &str =
    "SELECT s.id, s.run_id, s.mgmt_cid, s.profile_id, p.name, s.cert_serial,
        s.real_addr, s.vpn_ip, s.bytes_in, s.bytes_out, s.connected_at, s.disconnected_at
     FROM sessions s JOIN profiles p ON p.id = s.profile_id";

fn session_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: r.get(0)?,
        run_id: r.get(1)?,
        mgmt_cid: r.get::<_, i64>(2)?.cast_unsigned(),
        profile_id: r.get(3)?,
        profile_name: r.get(4)?,
        cert_serial: r.get(5)?,
        real_addr: r.get(6)?,
        vpn_ip: r.get(7)?,
        bytes_in: r.get(8)?,
        bytes_out: r.get(9)?,
        connected_at: r.get(10)?,
        disconnected_at: r.get(11)?,
    })
}

pub fn session_open(
    conn: &Connection,
    key: SessionKey,
    profile_id: i64,
    cert_serial: &str,
    real_addr: Option<&str>,
    now: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO sessions (run_id, mgmt_cid, profile_id, cert_serial, real_addr, connected_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (run_id, mgmt_cid) DO NOTHING",
        params![
            key.run_id,
            key.cid as i64,
            profile_id,
            cert_serial,
            real_addr,
            now
        ],
    )?;
    Ok(())
}

pub fn session_established(
    conn: &Connection,
    key: SessionKey,
    vpn_ip: Option<&str>,
    real_addr: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE sessions SET vpn_ip = COALESCE(?3, vpn_ip), real_addr = COALESCE(?4, real_addr)
         WHERE run_id = ?1 AND mgmt_cid = ?2",
        params![key.run_id, key.cid as i64, vpn_ip, real_addr],
    )?;
    Ok(())
}

/// Store the byte counts of open sessions, with their CIDs, in one transaction, so that the
/// counts of all clients need only one disk sync.
pub fn sessions_bytes(conn: &Connection, run_id: i64, counts: &[(u64, Bytes)]) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare(
            "UPDATE sessions SET bytes_in = ?3, bytes_out = ?4
             WHERE run_id = ?1 AND mgmt_cid = ?2 AND disconnected_at IS NULL",
        )?;
        for &(cid, bytes) in counts {
            stmt.execute(params![
                run_id,
                cid as i64,
                bytes.received as i64,
                bytes.sent as i64
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Close a session. Return false if there is no open session for this CID.
pub fn session_close(
    conn: &Connection,
    key: SessionKey,
    now: i64,
    bytes: Option<Bytes>,
) -> Result<bool> {
    let n = conn.execute(
        "UPDATE sessions SET disconnected_at = ?3,
             bytes_in = COALESCE(?4, bytes_in), bytes_out = COALESCE(?5, bytes_out)
         WHERE run_id = ?1 AND mgmt_cid = ?2 AND disconnected_at IS NULL",
        params![
            key.run_id,
            key.cid as i64,
            now,
            bytes.map(|b| b.received as i64),
            bytes.map(|b| b.sent as i64)
        ],
    )?;
    Ok(n > 0)
}

/// Close all open sessions (at each OpenVPN start).
pub fn sessions_close_all(conn: &Connection, now: i64) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE sessions SET disconnected_at = ?1 WHERE disconnected_at IS NULL",
        params![now],
    )?)
}

/// Open sessions. Optional filters: profile ID, certificate serial.
pub fn sessions_open(
    conn: &Connection,
    profile_id: Option<i64>,
    cert_serial: Option<&str>,
) -> Result<Vec<Session>> {
    let mut stmt = conn.prepare(&format!(
        "{SESSION_SELECT} WHERE s.disconnected_at IS NULL
           AND (?1 IS NULL OR s.profile_id = ?1)
           AND (?2 IS NULL OR s.cert_serial = ?2)
         ORDER BY s.id"
    ))?;
    let rows = stmt.query_map(params![profile_id, cert_serial], session_from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Number of open sessions of an OpenVPN run. Without a run, there are none.
pub fn sessions_open_total(conn: &Connection, run_id: Option<i64>) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM sessions WHERE disconnected_at IS NULL AND run_id = ?1",
        params![run_id],
        |r| r.get(0),
    )?)
}

/// Number of open sessions for each profile ID.
pub fn sessions_open_count(conn: &Connection) -> Result<std::collections::HashMap<i64, i64>> {
    let mut stmt = conn.prepare(
        "SELECT profile_id, COUNT(*) FROM sessions WHERE disconnected_at IS NULL GROUP BY profile_id",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn session_by_id(conn: &Connection, id: i64) -> Result<Option<Session>> {
    Ok(conn
        .query_row(
            &format!("{SESSION_SELECT} WHERE s.id = ?1"),
            params![id],
            session_from_row,
        )
        .optional()?)
}

/// Delete closed sessions that ended before `before`.
pub fn sessions_purge(conn: &Connection, before: i64) -> Result<usize> {
    Ok(conn.execute(
        "DELETE FROM sessions WHERE disconnected_at IS NOT NULL AND disconnected_at < ?1",
        params![before],
    )?)
}
