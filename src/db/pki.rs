//! The `pki` table.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use super::checkpoint;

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
    checkpoint(conn);
    Ok(())
}

/// Increment the CRL number and return the new value.
pub fn next_crl_number(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row(
        "UPDATE pki SET crl_number = crl_number + 1 WHERE id = 1 RETURNING crl_number",
        [],
        |r| r.get(0),
    )?)
}
