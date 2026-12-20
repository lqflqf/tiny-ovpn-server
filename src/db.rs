// ohmyrust:allow LARGE_FILE_LOC reason="one module keeps all SQL; the production code is only 3 lines over the limit"
//! SQLite database: schema and queries.
//!
//! The DB contains all private keys in plain text. The DB file is a secret and
//! is protected with file permissions only.

use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::settings::{self, SettingDef};

pub mod worker;
pub use worker::DbWorker;

/// The value of `user_version` after the schema is written. Version 0 is an empty DB.
const SCHEMA_VERSION: usize = 1;

/// The DB schema. The tables do not change, so there are no migrations.
const SCHEMA: &str = r#"
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    default_value TEXT NOT NULL,
    value_type TEXT NOT NULL CHECK (value_type IN ('string', 'int', 'bool', 'list')),
    description TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE pki (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ca_cert TEXT NOT NULL,
    ca_key TEXT NOT NULL,
    server_cert TEXT NOT NULL,
    server_key TEXT NOT NULL,
    server_not_after INTEGER NOT NULL,
    tls_crypt_v2_server_key TEXT NOT NULL,
    crl_number INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'inactive')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    deactivated_at INTEGER,
    note TEXT
);
CREATE TABLE certs (
    serial TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    profile_id INTEGER NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('active', 'superseded')),
    cert TEXT NOT NULL,
    key TEXT,
    tls_crypt_v2_key TEXT,
    not_after INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX certs_profile ON certs (profile_id);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    mgmt_cid INTEGER NOT NULL,
    profile_id INTEGER NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    cert_serial TEXT NOT NULL,
    real_addr TEXT,
    vpn_ip TEXT,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    connected_at INTEGER NOT NULL,
    disconnected_at INTEGER,
    UNIQUE (run_id, mgmt_cid)
);
CREATE INDEX sessions_open ON sessions (disconnected_at);
CREATE INDEX sessions_profile ON sessions (profile_id);
CREATE TABLE state (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"#;

/// An open DB.
#[derive(Debug)]
pub struct Opened {
    pub conn: Connection,
    /// True if this call made the DB.
    pub created: bool,
}

/// Open the DB, create the data directory, write the schema and seed the settings.
///
/// If the DB is new, store the values in `seeds` (key and value in normal
/// form, see [`settings::seeds_from`]). If `seeds` has no
/// `server.public_host`, set it to the public IPv4 address from ifconfig.me.
/// This can take some seconds and blocks the thread.
///
/// The caller must set the umask to 077 before it calls this function.
pub fn open(path: &Path, seeds: &[(&'static str, String)]) -> Result<Opened> {
    open_with(path, seeds, detect_public_host)
}

fn detect_public_host() -> Option<String> {
    match crate::publicip::detect() {
        Ok(ip) => {
            tracing::info!(%ip, "public IPv4 address found");
            Some(ip.to_string())
        }
        Err(e) => {
            tracing::warn!(
                "cannot find the public IPv4 address: {e:#}. \
                 Set it with `tovpn config set server.public_host HOST`"
            );
            None
        }
    }
}

/// Like [`open`], but `detect` gives the public host for a new DB.
pub fn open_with(
    path: &Path,
    seeds: &[(&'static str, String)],
    detect: impl FnOnce() -> Option<String>,
) -> Result<Opened> {
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_dir(dir, 0o700)?;
    }
    let conn =
        Connection::open(path).with_context(|| format!("cannot open DB {}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    let created = init(&conn, seeds, detect)?;
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        crate::fsutil::chmod_if_exists(Path::new(&p), 0o600)?;
    }
    Ok(Opened { conn, created })
}

/// Open a DB that the daemon made. Do not create or seed it.
/// The CLI uses this.
pub fn open_existing(path: &Path) -> Result<Connection> {
    let not_ready = || {
        anyhow::anyhow!(
            "the database {} is not ready. Start the server first: the daemon makes it",
            path.display()
        )
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(|_| not_ready())?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    match schema_version(&conn)? {
        0 => Err(not_ready()),
        SCHEMA_VERSION => Ok(conn),
        v => bail!("the DB schema version {v} is not supported"),
    }
}

/// Open an in-memory DB with the full schema. Tests use this.
pub fn open_in_memory() -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    init(&conn, &[], || None)?;
    Ok(conn)
}

fn schema_version(conn: &Connection) -> Result<usize> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    usize::try_from(version).context("invalid user_version")
}

/// Write the schema to a new DB and seed the settings in one transaction.
/// Return true if the DB is new.
///
/// For a new DB, store the `seeds`. If they have no public host, call
/// `detect` before the transaction. Store the public host in the same
/// transaction. If the process stops before the commit, the DB stays at
/// version 0 and the next start tries again.
fn init(
    conn: &Connection,
    seeds: &[(&'static str, String)],
    detect: impl FnOnce() -> Option<String>,
) -> Result<bool> {
    let version = schema_version(conn)?;
    let is_new = match version {
        0 => true,
        SCHEMA_VERSION => false,
        v => bail!("the DB schema version {v} is not supported"),
    };
    let seeded_host = seeds
        .iter()
        .find(|(k, _)| *k == settings::PUBLIC_HOST)
        .map(|(_, v)| v.clone());
    let host = if is_new {
        seeded_host.or_else(detect)
    } else {
        None
    };
    let tx = conn.unchecked_transaction()?;
    if is_new {
        tx.execute_batch(SCHEMA)
            .context("cannot write the DB schema")?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION as i64)?;
    }
    seed_settings(&tx)?;
    if is_new {
        for (key, value) in seeds.iter().filter(|(k, _)| *k != settings::PUBLIC_HOST) {
            set_setting(&tx, key, value)?;
        }
    }
    if let Some(host) = host {
        init_public_host(&tx, &host)?;
    }
    tx.commit()?;
    Ok(is_new)
}

fn seed_settings(conn: &Connection) -> Result<()> {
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

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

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
fn init_public_host(conn: &Connection, host: &str) -> Result<()> {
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

// ---------------------------------------------------------------------------
// State counters
// ---------------------------------------------------------------------------

/// Increment a counter in the `state` table and return the new value.
pub fn next_counter(conn: &Connection, key: &str) -> Result<i64> {
    Ok(conn.query_row(
        "INSERT INTO state (key, value) VALUES (?1, 1)
         ON CONFLICT (key) DO UPDATE SET value = value + 1
         RETURNING value",
        params![key],
        |r| r.get(0),
    )?)
}

// ---------------------------------------------------------------------------
// PKI
// ---------------------------------------------------------------------------

/// The `pki` row.
pub struct PkiRow {
    pub ca_cert: String,
    pub ca_key: Zeroizing<String>,
    pub server_cert: String,
    pub server_key: Zeroizing<String>,
    pub server_not_after: i64,
    pub tls_crypt_v2_server_key: Zeroizing<String>,
    pub crl_number: i64,
}

pub fn pki_get(conn: &Connection) -> Result<Option<PkiRow>> {
    Ok(conn
        .query_row(
            "SELECT ca_cert, ca_key, server_cert, server_key, server_not_after,
                    tls_crypt_v2_server_key, crl_number FROM pki WHERE id = 1",
            [],
            |r| {
                Ok(PkiRow {
                    ca_cert: r.get(0)?,
                    ca_key: Zeroizing::new(r.get(1)?),
                    server_cert: r.get(2)?,
                    server_key: Zeroizing::new(r.get(3)?),
                    server_not_after: r.get(4)?,
                    tls_crypt_v2_server_key: Zeroizing::new(r.get(5)?),
                    crl_number: r.get(6)?,
                })
            },
        )
        .optional()?)
}

/// The `pki` row. Return an error if the PKI is not initialized.
pub fn pki_require(conn: &Connection) -> Result<PkiRow> {
    pki_get(conn)?.context("the PKI is not initialized")
}

pub fn pki_insert(conn: &Connection, row: &PkiRow) -> Result<()> {
    conn.execute(
        "INSERT INTO pki (id, ca_cert, ca_key, server_cert, server_key, server_not_after,
                          tls_crypt_v2_server_key, crl_number)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.ca_cert,
            row.ca_key.as_str(),
            row.server_cert,
            row.server_key.as_str(),
            row.server_not_after,
            row.tls_crypt_v2_server_key.as_str(),
            row.crl_number
        ],
    )?;
    Ok(())
}

pub fn pki_update_server(conn: &Connection, cert: &str, key: &str, not_after: i64) -> Result<()> {
    conn.execute(
        "UPDATE pki SET server_cert = ?1, server_key = ?2, server_not_after = ?3 WHERE id = 1",
        params![cert, key, not_after],
    )?;
    checkpoint(conn)
}

/// Increment the CRL number and return the new value.
pub fn next_crl_number(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row(
        "UPDATE pki SET crl_number = crl_number + 1 WHERE id = 1 RETURNING crl_number",
        [],
        |r| r.get(0),
    )?)
}

// ---------------------------------------------------------------------------
// Profiles and certificates
// ---------------------------------------------------------------------------

/// An enum that the DB stores as lowercase TEXT. Make `as_str`, `Display`,
/// `ToSql` and `FromSql` from the list of variants and their texts.
macro_rules! text_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl rusqlite::types::ToSql for $name {
            fn to_sql(&self, a: rusqlite::types::Assign) -> rusqlite::Result<()> {
                self.as_str().to_sql(a)
            }
        }

        impl rusqlite::types::FromSql for $name {
            fn column_result(
                value: rusqlite::types::ValueRef<'_>,
            ) -> rusqlite::types::FromSqlResult<Self> {
                match value.as_str()? {
                    $($text => Ok(Self::$variant),)+
                    other => Err(rusqlite::types::FromSqlError::Other(
                        format!("unknown {} '{other}'", stringify!($name)).into(),
                    )),
                }
            }
        }
    };
}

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

/// Status of a client certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    Active,
    /// `renew` replaced the certificate.
    Superseded,
}

text_enum!(CertStatus {
    Active => "active",
    Superseded => "superseded",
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

/// A row of the `certs` table, without the private keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRow {
    pub serial: String,
    pub fingerprint: String,
    pub profile_id: i64,
    pub status: CertStatus,
    pub cert: String,
    pub not_after: i64,
    pub revoked_at: Option<i64>,
}

/// A new client certificate with its keys.
pub struct NewCert<'a> {
    pub serial: &'a str,
    pub fingerprint: &'a str,
    pub profile_id: i64,
    pub cert: &'a str,
    pub key: &'a str,
    pub tls_crypt_v2_key: &'a str,
    pub not_after: i64,
}

pub fn cert_insert(conn: &Connection, c: &NewCert<'_>) -> Result<()> {
    conn.execute(
        "INSERT INTO certs (serial, fingerprint, profile_id, status, cert, key, tls_crypt_v2_key, not_after)
         VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7)",
        params![
            c.serial,
            c.fingerprint,
            c.profile_id,
            c.cert,
            c.key,
            c.tls_crypt_v2_key,
            c.not_after
        ],
    )?;
    Ok(())
}

const CERT_COLS: &str = "serial, fingerprint, profile_id, status, cert, not_after, revoked_at";

fn cert_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CertRow> {
    Ok(CertRow {
        serial: r.get(0)?,
        fingerprint: r.get(1)?,
        profile_id: r.get(2)?,
        status: r.get(3)?,
        cert: r.get(4)?,
        not_after: r.get(5)?,
        revoked_at: r.get(6)?,
    })
}

/// Find a certificate by serial or by fingerprint (both in normal form).
pub fn cert_lookup(conn: &Connection, serial: &str, fingerprint: &str) -> Result<Option<CertRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {CERT_COLS} FROM certs WHERE serial = ?1 OR fingerprint = ?2"),
            params![serial, fingerprint],
            cert_from_row,
        )
        .optional()?)
}

/// Active certificates of a profile.
pub fn certs_active(conn: &Connection, profile_id: i64) -> Result<Vec<CertRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CERT_COLS} FROM certs WHERE profile_id = ?1 AND status = 'active'"
    ))?;
    let rows = stmt.query_map(params![profile_id], cert_from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// An active certificate with its private key and tls-crypt-v2 client key.
pub struct ActiveKeys {
    pub cert: CertRow,
    pub key: Zeroizing<String>,
    pub tls_crypt_v2_key: Zeroizing<String>,
}

/// Private keys of the active certificate of a profile (for export).
pub fn cert_active_keys(conn: &Connection, profile_id: i64) -> Result<Option<ActiveKeys>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {CERT_COLS}, key, tls_crypt_v2_key FROM certs
                 WHERE profile_id = ?1 AND status = 'active' AND key IS NOT NULL
                   AND tls_crypt_v2_key IS NOT NULL
                 ORDER BY not_after DESC LIMIT 1"
            ),
            params![profile_id],
            |r| {
                Ok(ActiveKeys {
                    cert: cert_from_row(r)?,
                    key: Zeroizing::new(r.get::<_, String>(7)?),
                    tls_crypt_v2_key: Zeroizing::new(r.get::<_, String>(8)?),
                })
            },
        )
        .optional()?)
}

/// Mark a certificate as superseded and delete its private keys.
pub fn cert_supersede(conn: &Connection, serial: &str, at: i64) -> Result<()> {
    conn.execute(
        "UPDATE certs SET status = 'superseded', revoked_at = ?2, key = NULL, tls_crypt_v2_key = NULL
         WHERE serial = ?1",
        params![serial, at],
    )?;
    Ok(())
}

/// A certificate for the CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlCert {
    pub serial: String,
    /// Time of `renew` (superseded) or `deactivate` (on hold).
    pub revoked_at: i64,
    /// True for an active certificate of an inactive profile.
    pub on_hold: bool,
}

/// Certificates for the CRL, before their `not_after`: superseded
/// certificates, and active certificates of inactive profiles.
pub fn certs_for_crl(conn: &Connection, now: i64) -> Result<Vec<CrlCert>> {
    let mut stmt = conn.prepare(
        "SELECT c.serial, c.status = 'active', COALESCE(c.revoked_at, p.deactivated_at, ?1)
         FROM certs c JOIN profiles p ON p.id = c.profile_id
         WHERE c.not_after > ?1
           AND (c.status = 'superseded' OR (c.status = 'active' AND p.status = 'inactive'))
         ORDER BY c.serial",
    )?;
    let rows = stmt.query_map(params![now], |r| {
        Ok(CrlCert {
            serial: r.get(0)?,
            on_hold: r.get(1)?,
            revoked_at: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Move deleted key data out of the WAL file.
pub fn checkpoint(conn: &Connection) -> Result<()> {
    // In-memory DBs have no WAL. The pragma then returns an error row, which is harmless.
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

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
    run_id: i64,
    cid: u64,
    profile_id: i64,
    cert_serial: &str,
    real_addr: Option<&str>,
    now: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO sessions (run_id, mgmt_cid, profile_id, cert_serial, real_addr, connected_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (run_id, mgmt_cid) DO NOTHING",
        params![run_id, cid as i64, profile_id, cert_serial, real_addr, now],
    )?;
    Ok(())
}

pub fn session_established(
    conn: &Connection,
    run_id: i64,
    cid: u64,
    vpn_ip: Option<&str>,
    real_addr: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE sessions SET vpn_ip = COALESCE(?3, vpn_ip), real_addr = COALESCE(?4, real_addr)
         WHERE run_id = ?1 AND mgmt_cid = ?2",
        params![run_id, cid as i64, vpn_ip, real_addr],
    )?;
    Ok(())
}

pub fn session_bytes(
    conn: &Connection,
    run_id: i64,
    cid: u64,
    bytes_in: u64,
    bytes_out: u64,
) -> Result<()> {
    conn.execute(
        "UPDATE sessions SET bytes_in = ?3, bytes_out = ?4
         WHERE run_id = ?1 AND mgmt_cid = ?2 AND disconnected_at IS NULL",
        params![run_id, cid as i64, bytes_in as i64, bytes_out as i64],
    )?;
    Ok(())
}

/// Close a session. Return false if there is no open session for this CID.
pub fn session_close(
    conn: &Connection,
    run_id: i64,
    cid: u64,
    now: i64,
    bytes: Option<(u64, u64)>,
) -> Result<bool> {
    let n = conn.execute(
        "UPDATE sessions SET disconnected_at = ?3,
             bytes_in = COALESCE(?4, bytes_in), bytes_out = COALESCE(?5, bytes_out)
         WHERE run_id = ?1 AND mgmt_cid = ?2 AND disconnected_at IS NULL",
        params![
            run_id,
            cid as i64,
            now,
            bytes.map(|b| b.0 as i64),
            bytes.map(|b| b.1 as i64)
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

#[cfg(test)]
mod tests;
