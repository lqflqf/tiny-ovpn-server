//! The `profiles` table.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

use super::text_enum::text_enum;

/// Status of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileStatus {
    Active,
    Inactive,
}

text_enum!(ProfileStatus {
    Active => "active",
    Inactive => "inactive",
});

/// A row of the `profiles` table.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub id: i64,
    pub name: String,
    pub status: ProfileStatus,
    pub created_at: i64,
    pub expires_at: i64,
    pub deactivated_at: Option<i64>,
    pub note: Option<String>,
}

/// Data for a new profile. The DB gives the ID.
pub struct NewProfile<'a> {
    pub name: &'a str,
    pub created_at: i64,
    pub expires_at: i64,
    pub note: Option<&'a str>,
}

const PROFILE_COLS: &str = "id, name, status, created_at, expires_at, deactivated_at, note";

fn profile_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Profile> {
    Ok(Profile {
        id: r.get(0)?,
        name: r.get(1)?,
        status: r.get(2)?,
        created_at: r.get(3)?,
        expires_at: r.get(4)?,
        deactivated_at: r.get(5)?,
        note: r.get(6)?,
    })
}

/// Insert an active profile. Return its ID.
pub fn profile_insert(conn: &Connection, p: &NewProfile<'_>) -> Result<i64> {
    conn.execute(
        "INSERT INTO profiles (name, status, created_at, expires_at, note)
         VALUES (?1, 'active', ?2, ?3, ?4)",
        params![p.name, p.created_at, p.expires_at, p.note],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn profile_by_name(conn: &Connection, name: &str) -> Result<Option<Profile>> {
    Ok(conn
        .query_row(
            &format!("SELECT {PROFILE_COLS} FROM profiles WHERE name = ?1"),
            params![name],
            profile_from_row,
        )
        .optional()?)
}

pub fn profile_by_id(conn: &Connection, id: i64) -> Result<Option<Profile>> {
    Ok(conn
        .query_row(
            &format!("SELECT {PROFILE_COLS} FROM profiles WHERE id = ?1"),
            params![id],
            profile_from_row,
        )
        .optional()?)
}

/// All profiles, sorted by ID.
pub fn profile_list(conn: &Connection) -> Result<Vec<Profile>> {
    let mut stmt = conn.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles ORDER BY id"))?;
    let rows = stmt.query_map([], profile_from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Set the status. `inactive` records the time in `deactivated_at`, `active` clears it.
pub fn profile_set_status(
    conn: &Connection,
    id: i64,
    status: ProfileStatus,
    now: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE profiles SET status = ?2,
             deactivated_at = CASE WHEN ?2 = 'inactive' THEN ?3 ELSE NULL END
         WHERE id = ?1",
        params![id, status, now],
    )?;
    Ok(())
}

pub fn profile_set_name(conn: &Connection, id: i64, name: &str) -> Result<()> {
    conn.execute(
        "UPDATE profiles SET name = ?2 WHERE id = ?1",
        params![id, name],
    )?;
    Ok(())
}

pub fn profile_set_expiry(conn: &Connection, id: i64, expires_at: i64) -> Result<()> {
    conn.execute(
        "UPDATE profiles SET expires_at = ?2 WHERE id = ?1",
        params![id, expires_at],
    )?;
    Ok(())
}

/// Delete a profile. The foreign keys delete its certificates and sessions.
pub fn profile_delete(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
    Ok(())
}
