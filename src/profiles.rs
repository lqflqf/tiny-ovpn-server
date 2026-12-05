//! Profile operations that the daemon runs for the CLI: add, renew, revoke,
//! delete, and the CRL.

use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;

use crate::db::{self, NewCert, Profile};
use crate::paths::Paths;
use crate::pki;

/// Shared DB connection.
pub type Db = Arc<Mutex<Connection>>;

/// Lock the shared DB connection.
pub fn lock(db: &Db) -> Result<MutexGuard<'_, Connection>> {
    db.lock().map_err(|_| anyhow!("the DB lock is poisoned"))
}

/// Maximum certificate lifetime for `--expires`.
pub const MAX_DAYS: i64 = 3650;

/// Check a profile name: `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if !ok {
        bail!(
            "invalid profile name '{name}': use 1 to 64 characters a-z, 0-9, '.', '_' or '-', and start with a-z or 0-9"
        );
    }
    Ok(())
}

fn validate_note(note: Option<&str>) -> Result<()> {
    if let Some(n) = note
        && (n.len() > 200 || n.chars().any(char::is_control))
    {
        bail!("the note must have at most 200 characters and no control characters");
    }
    Ok(())
}

struct CaKeys {
    ca_cert: String,
    ca_key: zeroize::Zeroizing<String>,
    tc2_server: zeroize::Zeroizing<String>,
}

fn ca_keys(conn: &Connection) -> Result<CaKeys> {
    let pki = db::pki_get(conn)?.context("the PKI is not initialized")?;
    Ok(CaKeys {
        ca_cert: pki.ca_cert,
        ca_key: pki.ca_key,
        tc2_server: pki.tls_crypt_v2_server_key,
    })
}

/// Make a new profile with a client certificate and a tls-crypt-v2 client key.
pub async fn add(
    db: &Db,
    paths: &Paths,
    openvpn: &str,
    name: &str,
    days: Option<i64>,
    note: Option<&str>,
) -> Result<Profile> {
    validate_name(name)?;
    validate_note(note)?;
    let days = days.unwrap_or(pki::CLIENT_CERT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        bail!("the lifetime must be from 1 to {MAX_DAYS} days");
    }
    let keys = {
        let conn = lock(db)?;
        if db::profile_by_name(&conn, name)?.is_some() {
            bail!("profile '{name}' already exists");
        }
        ca_keys(&conn)?
    };
    let id = pki::random_hex(8)?;
    let issued = pki::issue_client(&keys.ca_cert, &keys.ca_key, &id, days)?;
    let tc2 = pki::genkey_tls_crypt_v2_client(openvpn, &paths.run_dir, &keys.tc2_server).await?;
    let profile = Profile {
        id: id.clone(),
        name: name.to_string(),
        status: "active".into(),
        created_at: crate::now(),
        expires_at: issued.not_after,
        revoked_at: None,
        note: note.map(str::to_string),
    };
    let conn = lock(db)?;
    let tx = conn.unchecked_transaction()?;
    if db::profile_by_name(&tx, name)?.is_some() {
        bail!("profile '{name}' already exists");
    }
    db::profile_insert(&tx, &profile)?;
    db::cert_insert(
        &tx,
        &NewCert {
            serial: &issued.serial,
            fingerprint: &issued.fingerprint,
            profile_id: &id,
            cert: &issued.cert_pem,
            key: &issued.key_pem,
            tls_crypt_v2_key: &tc2,
            not_after: issued.not_after,
        },
    )?;
    tx.commit()?;
    Ok(profile)
}

/// Make a new certificate and tls-crypt-v2 key for a profile. The old
/// certificates become `superseded`. Return the profile and the old serials.
pub async fn renew(
    db: &Db,
    paths: &Paths,
    openvpn: &str,
    name: &str,
) -> Result<(Profile, Vec<String>)> {
    let (profile, keys) = {
        let conn = lock(db)?;
        let p = active_profile(&conn, name)?;
        (p, ca_keys(&conn)?)
    };
    let issued = pki::issue_client(
        &keys.ca_cert,
        &keys.ca_key,
        &profile.id,
        pki::CLIENT_CERT_DAYS,
    )?;
    let tc2 = pki::genkey_tls_crypt_v2_client(openvpn, &paths.run_dir, &keys.tc2_server).await?;
    let now = crate::now();
    let conn = lock(db)?;
    let tx = conn.unchecked_transaction()?;
    let profile = active_profile(&tx, name)?;
    let old: Vec<String> = db::certs_active(&tx, &profile.id)?
        .into_iter()
        .map(|c| c.serial)
        .collect();
    for serial in &old {
        db::cert_retire(&tx, serial, "superseded", now)?;
    }
    db::cert_insert(
        &tx,
        &NewCert {
            serial: &issued.serial,
            fingerprint: &issued.fingerprint,
            profile_id: &profile.id,
            cert: &issued.cert_pem,
            key: &issued.key_pem,
            tls_crypt_v2_key: &tc2,
            not_after: issued.not_after,
        },
    )?;
    db::profile_set_expiry(&tx, &profile.id, issued.not_after)?;
    tx.commit()?;
    db::checkpoint(&conn)?;
    let profile = db::profile_by_id(&conn, &profile.id)?.context("profile disappeared")?;
    Ok((profile, old))
}

fn active_profile(conn: &Connection, name: &str) -> Result<Profile> {
    let p = db::profile_by_name(conn, name)?.with_context(|| format!("no profile '{name}'"))?;
    if p.status != "active" {
        bail!("profile '{name}' is {}", p.status);
    }
    Ok(p)
}

/// Revoke a profile and all its active certificates.
pub fn revoke(conn: &Connection, name: &str) -> Result<Profile> {
    let tx = conn.unchecked_transaction()?;
    let p = active_profile(&tx, name)?;
    revoke_in_tx(&tx, &p)?;
    tx.commit()?;
    db::checkpoint(conn)?;
    db::profile_by_id(conn, &p.id)?.context("profile disappeared")
}

fn revoke_in_tx(tx: &Connection, p: &Profile) -> Result<()> {
    let now = crate::now();
    for c in db::certs_active(tx, &p.id)? {
        db::cert_retire(tx, &c.serial, "revoked", now)?;
    }
    db::profile_set_status(tx, &p.id, "revoked", Some(now))
}

/// Delete a profile (soft delete). An active profile is revoked first.
pub fn delete(conn: &Connection, name: &str) -> Result<Profile> {
    let tx = conn.unchecked_transaction()?;
    let p = db::profile_by_name(&tx, name)?.with_context(|| format!("no profile '{name}'"))?;
    if p.status == "active" {
        revoke_in_tx(&tx, &p)?;
    }
    db::profile_set_status(&tx, &p.id, "deleted", None)?;
    tx.commit()?;
    db::checkpoint(conn)?;
    db::profile_by_id(conn, &p.id)?.context("profile disappeared")
}

/// Sign a new CRL and write it to `/run/openvpn/crl.pem`.
pub fn rebuild_crl(conn: &Connection, paths: &Paths) -> Result<()> {
    let pki_row = db::pki_get(conn)?.context("the PKI is not initialized")?;
    let entries: Vec<pki::CrlEntry> = db::certs_for_crl(conn, crate::now())?
        .into_iter()
        .map(|c| pki::CrlEntry {
            serial: c.serial,
            revoked_at: c.revoked_at.unwrap_or_else(crate::now),
            superseded: c.status == "superseded",
        })
        .collect();
    let number = db::next_crl_number(conn)?;
    let pem = pki::build_crl(&pki_row.ca_cert, &pki_row.ca_key, number, &entries)?;
    crate::fsutil::atomic_write_newer(&paths.crl(), pem.as_bytes(), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["alice", "a", "bob-laptop.2", "0x_y"] {
            validate_name(ok).unwrap();
        }
        for bad in ["", "Alice", "-a", ".a", "a b", "a/b", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    fn insert(conn: &Connection, id: &str, name: &str, serial: &str) {
        db::profile_insert(
            conn,
            &Profile {
                id: id.into(),
                name: name.into(),
                status: "active".into(),
                created_at: 1,
                expires_at: i64::MAX,
                revoked_at: None,
                note: None,
            },
        )
        .unwrap();
        db::cert_insert(
            conn,
            &NewCert {
                serial,
                fingerprint: &format!("fp{serial}"),
                profile_id: id,
                cert: "C",
                key: "K",
                tls_crypt_v2_key: "T",
                not_after: i64::MAX,
            },
        )
        .unwrap();
    }

    #[test]
    fn revoke_and_delete() {
        let conn = db::open_in_memory().unwrap();
        insert(&conn, "p1", "alice", "0a");
        insert(&conn, "p2", "bob", "0b");
        let p = revoke(&conn, "alice").unwrap();
        assert_eq!(p.status, "revoked");
        assert!(revoke(&conn, "alice").is_err());
        assert_eq!(db::certs_for_crl(&conn, 0).unwrap().len(), 1);
        // Delete revokes an active profile first.
        let p = delete(&conn, "bob").unwrap();
        assert_eq!(p.status, "deleted");
        assert_eq!(db::certs_for_crl(&conn, 0).unwrap().len(), 2);
        assert!(db::profile_by_name(&conn, "bob").unwrap().is_none());
    }
}
