//! The `settings` table.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::settings::{self, SettingDef};

/// Write a row for each setting that has none. Update the default values and
/// the descriptions of the other rows.
pub(super) fn seed_settings(conn: &Connection) -> Result<()> {
    let now = crate::now();
    for def in settings::SETTINGS {
        conn.execute(
            "INSERT INTO settings (key, value, default_value, value_type, description, updated_at)
             VALUES (?1, ?2, ?2, ?3, ?4, ?5)
             ON CONFLICT (key) DO UPDATE SET
                 default_value = CASE WHEN key = ?6 THEN default_value ELSE ?2 END,
                 value_type = ?3, description = ?4",
            params![
                def.key,
                def.default,
                def.value_type.as_str(),
                def.description,
                now,
                // The default of the public host is the address found when the DB was made.
                settings::PUBLIC_HOST,
            ],
        )?;
    }
    Ok(())
}

/// One row of the `settings` table.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SettingRow {
    pub key: String,
    pub value: String,
    pub default_value: String,
    pub description: String,
}

/// The registry definition of a setting.
fn setting_def(key: &str) -> Result<&'static SettingDef> {
    settings::find(key).with_context(|| format!("unknown setting '{key}'"))
}

/// The value and the default value of a setting. Return the registry default
/// for both if the row is missing.
fn setting_values(conn: &Connection, key: &str) -> Result<(String, String)> {
    let def = setting_def(key)?;
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT value, default_value FROM settings WHERE key = ?1",
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.unwrap_or_else(|| (def.default.to_string(), def.default.to_string())))
}

/// Get a setting value. Return the default value if the row is missing.
pub fn get_setting(conn: &Connection, key: &str) -> Result<String> {
    Ok(setting_values(conn, key)?.0)
}

/// Get a setting value and parse it. A value that is not valid is an error.
/// The daemon and the CLI examine each value before they store it, so only a
/// manual change of the DB can cause this error.
pub fn get_parsed<T>(
    conn: &Connection,
    key: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T> {
    let value = get_setting(conn, key)?;
    parse(&value).with_context(|| format!("invalid value of {key}: '{value}'"))
}

/// Check and store a setting value. Return the stored (normal form) value.
///
/// A DB from an earlier version can have no row for a new setting. Then
/// insert the row with the registry data.
pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<String> {
    let def = setting_def(key)?;
    let value = settings::validate(key, value)?;
    conn.execute(
        "INSERT INTO settings (key, value, default_value, value_type, description, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![
            key,
            value,
            def.default,
            def.value_type.as_str(),
            def.description,
            crate::now()
        ],
    )?;
    Ok(value)
}

/// Get the default value of a setting from the DB. Return the registry
/// default if the row is missing.
pub fn default_setting(conn: &Connection, key: &str) -> Result<String> {
    Ok(setting_values(conn, key)?.1)
}

/// Set a setting back to its default value.
pub fn reset_setting(conn: &Connection, key: &str) -> Result<String> {
    let default = default_setting(conn, key)?;
    set_setting(conn, key, &default)
}

/// Set the value and the default value of `server.public_host`.
pub(super) fn init_public_host(conn: &Connection, host: &str) -> Result<()> {
    let host = settings::validate(settings::PUBLIC_HOST, host)?;
    conn.execute(
        "UPDATE settings SET value = ?2, default_value = ?2, updated_at = ?3 WHERE key = ?1",
        params![settings::PUBLIC_HOST, host, crate::now()],
    )?;
    Ok(())
}

/// All settings, in registry order. A missing row gives the registry default.
pub fn list_settings(conn: &Connection) -> Result<Vec<SettingRow>> {
    let mut stmt = conn.prepare("SELECT key, value, default_value FROM settings")?;
    let mut stored: std::collections::HashMap<String, (String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(settings::SETTINGS
        .iter()
        .map(|def| {
            let (value, default_value) = stored
                .remove(def.key)
                .unwrap_or_else(|| (def.default.to_string(), def.default.to_string()));
            SettingRow {
                key: def.key.to_string(),
                value,
                default_value,
                description: def.description.to_string(),
            }
        })
        .collect())
}
