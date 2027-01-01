//! SQLite database: schema, open and maintenance. Each table has its own module.
//!
//! The DB contains all private keys in plain text. The DB file is a secret and
//! is protected with file permissions only.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};

use crate::settings::PUBLIC_HOST;

mod backup;
mod certs;
mod pki;
mod profiles;
mod sessions;
mod settings;
mod text_enum;
pub mod worker;
pub use backup::{backup, clean_up as clean_up_backups};
pub use certs::*;
pub use pki::*;
pub use profiles::*;
pub use sessions::*;
pub use settings::*;
pub use worker::DbWorker;

/// Wait this long for a lock of a different process (daemon or CLI).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Wait only this long for the readers at a checkpoint: the DB thread also
/// checks the clients, and the maintenance tries the checkpoint again.
const CHECKPOINT_TIMEOUT: Duration = Duration::from_millis(500);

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
/// form, see [`crate::settings::seeds_from`]). If `seeds` has no
/// `server.public_host`, `detect` gives its value.
///
/// The caller must set the umask to 077 before it calls this function.
pub fn open(
    path: &Path,
    seeds: &[(&'static str, String)],
    detect: impl FnOnce() -> Option<String>,
) -> Result<Opened> {
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_dir(dir, 0o700)?;
    }
    let conn =
        Connection::open(path).with_context(|| format!("cannot open DB {}", path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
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
    conn.busy_timeout(BUSY_TIMEOUT)?;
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
        .find(|(k, _)| *k == PUBLIC_HOST)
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
    settings::seed_settings(&tx)?;
    if is_new {
        for (key, value) in seeds.iter().filter(|(k, _)| *k != PUBLIC_HOST) {
            set_setting(&tx, key, value)?;
        }
    }
    if let Some(host) = host {
        settings::init_public_host(&tx, &host)?;
    }
    tx.commit()?;
    Ok(is_new)
}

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

/// Move deleted key data out of the WAL file. Return false if this was not
/// possible, for example because a CLI command reads the DB. That is not an
/// error of the operation that deleted the keys, so only log it. The hourly
/// maintenance tries again.
pub fn checkpoint(conn: &Connection) -> bool {
    match try_checkpoint(conn) {
        Ok(true) => true,
        Ok(false) => {
            tracing::warn!(
                "the DB is in use, so deleted keys can stay in the WAL file; \
                 the hourly maintenance tries again"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                "cannot remove deleted keys from the WAL file: {e:#}; \
                 the hourly maintenance tries again"
            );
            false
        }
    }
}

fn try_checkpoint(conn: &Connection) -> Result<bool> {
    conn.busy_timeout(CHECKPOINT_TIMEOUT)?;
    // The first column is 1 if a reader or a writer stopped the checkpoint.
    let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    });
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Ok(busy? == 0)
}

#[cfg(test)]
mod tests;
