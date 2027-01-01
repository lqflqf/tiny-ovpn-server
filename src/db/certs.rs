//! The `certs` table: the client certificates and their private keys.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use super::text_enum::text_enum;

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

/// Find a certificate by its serial and its fingerprint (both in normal
/// form). The two must be of the same certificate.
pub fn cert_lookup(conn: &Connection, serial: &str, fingerprint: &str) -> Result<Option<CertRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {CERT_COLS} FROM certs WHERE serial = ?1 AND fingerprint = ?2"),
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
