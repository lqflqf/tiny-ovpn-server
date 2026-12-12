//! Profile operations that the daemon runs for the CLI: add, renew,
//! deactivate, activate, delete, and the CRL.

use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::db::{self, NewCert, NewProfile, Profile};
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

/// Data ciphers that a profile can use. The server accepts all of them.
pub const CIPHERS: &[&str] = &["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"];

/// Default data cipher of a new profile.
pub const DEFAULT_CIPHER: &str = "AES-128-GCM";

/// Check a profile name: `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_name(name: &str) -> Result<()> {
    if !is_valid_name(name) {
        bail!(
            "invalid profile name '{name}': use 1 to 64 characters a-z, 0-9, '.', '_' or '-', and start with a-z or 0-9"
        );
    }
    Ok(())
}

/// True if `name` agrees with `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn is_valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Check a data cipher. The value is not case-sensitive. Return the normal form.
pub fn parse_cipher(value: &str) -> Result<&'static str> {
    CIPHERS
        .iter()
        .copied()
        .find(|c| c.eq_ignore_ascii_case(value.trim()))
        .ok_or_else(|| anyhow!("invalid data cipher '{value}': use {}", CIPHERS.join(", ")))
}

fn validate_note(note: Option<&str>) -> Result<()> {
    if let Some(n) = note
        && (n.chars().count() > 200 || n.chars().any(char::is_control))
    {
        bail!("the note must have at most 200 characters and no control characters");
    }
    Ok(())
}

fn validate_days(days: i64) -> Result<()> {
    if !days_in_range(days) {
        bail!("the lifetime must be from 1 to {MAX_DAYS} days");
    }
    Ok(())
}

/// True if a certificate lifetime in days is from 1 to [`MAX_DAYS`].
pub fn days_in_range(days: i64) -> bool {
    (1..=MAX_DAYS).contains(&days)
}

/// Result of [`ca_expiry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaExpiry {
    /// The client certificate expires on or before the CA.
    Ok,
    /// The CA expires in less than one day.
    CaExpired,
    /// The client certificate expires after the CA. `max_days` is the
    /// longest lifetime that is permitted.
    TooLate { max_days: i128 },
}

/// Compare the expiry of a client certificate with the CA. Use `i128`, so
/// that the subtraction cannot overflow.
fn ca_expiry(ca_not_after: i64, not_after: i64, now: i64) -> CaExpiry {
    if not_after <= ca_not_after {
        return CaExpiry::Ok;
    }
    let max_days = (i128::from(ca_not_after) - i128::from(now)) / 86_400;
    if max_days < 1 {
        CaExpiry::CaExpired
    } else {
        CaExpiry::TooLate { max_days }
    }
}

/// Stop if a client certificate that expires at `not_after` would expire after the CA.
pub fn check_ca_expiry(ca_not_after: i64, not_after: i64, now: i64) -> Result<()> {
    match ca_expiry(ca_not_after, not_after, now) {
        CaExpiry::Ok => Ok(()),
        CaExpiry::CaExpired => bail!(
            "the CA certificate expires on {}. A new client certificate cannot expire after the CA",
            crate::format_date(ca_not_after)
        ),
        CaExpiry::TooLate { max_days } => bail!(
            "the client certificate would expire after the CA certificate. \
             The last permitted expiry date is {} (--expires {max_days}d or less)",
            crate::format_date(ca_not_after)
        ),
    }
}

/// The CA and the tls-crypt-v2 server key.
pub struct CaKeys {
    pub ca_cert: String,
    pub ca_key: Zeroizing<String>,
    pub ca_not_after: i64,
    pub tc2_server: Zeroizing<String>,
}

fn ca_keys(conn: &Connection) -> Result<CaKeys> {
    let pki = db::pki_get(conn)?.context("the PKI is not initialized")?;
    Ok(CaKeys {
        ca_not_after: pki::cert_not_after(&pki.ca_cert)?,
        ca_cert: pki.ca_cert,
        ca_key: pki.ca_key,
        tc2_server: pki.tls_crypt_v2_server_key,
    })
}

/// Get a profile by ID.
pub fn get(conn: &Connection, id: i64) -> Result<Profile> {
    db::profile_by_id(conn, id)?.with_context(|| format!("no profile {id}"))
}

/// Request for a new profile.
#[derive(Debug, Clone, Default)]
pub struct AddRequest {
    pub name: String,
    pub days: Option<i64>,
    pub cipher: Option<String>,
    pub note: Option<String>,
}

/// Checked values of a new profile.
struct AddPlan<'a> {
    name: &'a str,
    days: i64,
    cipher: &'static str,
    note: Option<&'a str>,
}

fn plan(req: &AddRequest) -> Result<AddPlan<'_>> {
    validate_name(&req.name)?;
    validate_note(req.note.as_deref())?;
    let days = req.days.unwrap_or(pki::CLIENT_CERT_DAYS);
    validate_days(days)?;
    let cipher = parse_cipher(req.cipher.as_deref().unwrap_or(DEFAULT_CIPHER))?;
    Ok(AddPlan {
        name: &req.name,
        days,
        cipher,
        note: req.note.as_deref(),
    })
}

/// Make a new profile with a client certificate and a tls-crypt-v2 client key.
pub async fn add(db: &Db, paths: &Paths, openvpn: &str, req: &AddRequest) -> Result<Profile> {
    let p = plan(req)?;
    let keys = {
        let conn = lock(db)?;
        if db::profile_by_name(&conn, p.name)?.is_some() {
            bail!("profile name '{}' is in use", p.name);
        }
        ca_keys(&conn)?
    };
    let now = crate::now();
    check_ca_expiry(keys.ca_not_after, now + p.days * 86_400, now)?;
    let tc2 = pki::genkey_tls_crypt_v2_client(openvpn, &paths.run_dir, &keys.tc2_server).await?;
    add_with_key(&*lock(db)?, &keys, req, &tc2)
}

/// Store a new profile. The caller made the tls-crypt-v2 client key.
pub fn add_with_key(
    conn: &Connection,
    keys: &CaKeys,
    req: &AddRequest,
    tc2: &str,
) -> Result<Profile> {
    let p = plan(req)?;
    let now = crate::now();
    check_ca_expiry(keys.ca_not_after, now + p.days * 86_400, now)?;
    let tx = conn.unchecked_transaction()?;
    if db::profile_by_name(&tx, p.name)?.is_some() {
        bail!("profile name '{}' is in use", p.name);
    }
    let id = db::profile_insert(
        &tx,
        &NewProfile {
            name: p.name,
            data_cipher: p.cipher,
            created_at: now,
            expires_at: now + p.days * 86_400,
            note: p.note,
        },
    )?;
    let issued = pki::issue_client(&keys.ca_cert, &keys.ca_key, &id.to_string(), p.days)?;
    check_ca_expiry(keys.ca_not_after, issued.not_after, now)?;
    store_cert(&tx, id, &issued, tc2)?;
    db::profile_set_expiry(&tx, id, issued.not_after)?;
    tx.commit()?;
    get(conn, id)
}

fn store_cert(conn: &Connection, profile_id: i64, issued: &pki::Issued, tc2: &str) -> Result<()> {
    db::cert_insert(
        conn,
        &NewCert {
            serial: &issued.serial,
            fingerprint: &issued.fingerprint,
            profile_id,
            cert: &issued.cert_pem,
            key: &issued.key_pem,
            tls_crypt_v2_key: tc2,
            not_after: issued.not_after,
        },
    )
}

fn active_profile(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != db::ACTIVE {
        bail!(
            "profile {id} is {}. Run `tovpn profile activate {id}` first",
            p.status
        );
    }
    Ok(p)
}

/// Make a new certificate and tls-crypt-v2 key for an active profile. The old
/// certificates become `superseded`. Return the profile and the old serials.
pub async fn renew(
    db: &Db,
    paths: &Paths,
    openvpn: &str,
    id: i64,
) -> Result<(Profile, Vec<String>)> {
    let keys = {
        let conn = lock(db)?;
        active_profile(&conn, id)?;
        ca_keys(&conn)?
    };
    let now = crate::now();
    check_ca_expiry(keys.ca_not_after, now + pki::CLIENT_CERT_DAYS * 86_400, now)?;
    let tc2 = pki::genkey_tls_crypt_v2_client(openvpn, &paths.run_dir, &keys.tc2_server).await?;
    renew_with_key(&*lock(db)?, &keys, id, &tc2)
}

/// Store a new certificate for an active profile. The caller made the
/// tls-crypt-v2 client key.
pub fn renew_with_key(
    conn: &Connection,
    keys: &CaKeys,
    id: i64,
    tc2: &str,
) -> Result<(Profile, Vec<String>)> {
    let now = crate::now();
    let tx = conn.unchecked_transaction()?;
    let profile = active_profile(&tx, id)?;
    let issued = pki::issue_client(
        &keys.ca_cert,
        &keys.ca_key,
        &profile.id.to_string(),
        pki::CLIENT_CERT_DAYS,
    )?;
    check_ca_expiry(keys.ca_not_after, issued.not_after, now)?;
    let old: Vec<String> = db::certs_active(&tx, id)?
        .into_iter()
        .map(|c| c.serial)
        .collect();
    for serial in &old {
        db::cert_supersede(&tx, serial, now)?;
    }
    store_cert(&tx, id, &issued, tc2)?;
    db::profile_set_expiry(&tx, id, issued.not_after)?;
    tx.commit()?;
    db::checkpoint(conn)?;
    Ok((get(conn, id)?, old))
}

/// Set an active profile to inactive.
pub fn deactivate(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != db::ACTIVE {
        bail!("profile {id} is {} already", p.status);
    }
    db::profile_set_status(conn, id, db::INACTIVE, crate::now())?;
    get(conn, id)
}

/// Set an inactive profile to active.
pub fn activate(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != db::INACTIVE {
        bail!("profile {id} is {} already", p.status);
    }
    db::profile_set_status(conn, id, db::ACTIVE, crate::now())?;
    get(conn, id)
}

/// Delete an inactive profile with its certificates and sessions.
/// Return the profile as it was before the delete.
pub fn delete(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != db::INACTIVE {
        bail!(
            "profile {id} is {}. Run `tovpn profile deactivate {id}` first",
            p.status
        );
    }
    db::profile_delete(conn, id)?;
    db::checkpoint(conn)?;
    Ok(p)
}

/// Sign a new CRL and write it to `/run/openvpn/crl.pem`.
pub fn rebuild_crl(conn: &Connection, paths: &Paths) -> Result<()> {
    let pki_row = db::pki_get(conn)?.context("the PKI is not initialized")?;
    let entries: Vec<pki::CrlEntry> = db::certs_for_crl(conn, crate::now())?
        .into_iter()
        .map(|c| pki::CrlEntry {
            serial: c.serial,
            revoked_at: c.revoked_at,
            on_hold: c.on_hold,
        })
        .collect();
    let number = db::next_crl_number(conn)?;
    let pem = pki::build_crl(&pki_row.ca_cert, &pki_row.ca_key, number, &entries)?;
    crate::fsutil::atomic_write_newer(&paths.crl(), pem.as_bytes(), 0o644)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A test CA. `ca_not_after` can be changed to test the CA check.
    pub(crate) fn test_keys() -> CaKeys {
        let ca = pki::generate_ca().unwrap();
        CaKeys {
            ca_not_after: ca.not_after,
            ca_cert: ca.cert_pem,
            ca_key: ca.key_pem,
            tc2_server: Zeroizing::new("S".into()),
        }
    }

    pub(crate) fn add_req(name: &str) -> AddRequest {
        AddRequest {
            name: name.into(),
            ..AddRequest::default()
        }
    }

    #[test]
    fn names() {
        for ok in ["alice", "a", "bob-laptop.2", "0x_y"] {
            validate_name(ok).unwrap();
        }
        for bad in ["", "Alice", "-a", ".a", "a b", "a/b", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ciphers() {
        assert_eq!(parse_cipher("aes-256-gcm").unwrap(), "AES-256-GCM");
        assert_eq!(
            parse_cipher("ChaCha20-Poly1305").unwrap(),
            "CHACHA20-POLY1305"
        );
        let err = parse_cipher("AES-256-CBC").unwrap_err().to_string();
        assert!(
            err.contains("AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305"),
            "{err}"
        );
    }

    #[test]
    fn add_uses_defaults() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let p = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        assert_eq!(p.status, "active");
        assert_eq!(p.data_cipher, "AES-128-GCM");
        let days = (p.expires_at - crate::now()) / 86_400;
        assert!((3649..=3650).contains(&days), "{days}");
        let cert = db::certs_active(&conn, p.id).unwrap().remove(0);
        let (_, pem) = x509_parser::pem::parse_x509_pem(cert.cert.as_bytes()).unwrap();
        let x = pem.parse_x509().unwrap();
        let cn = x.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), p.id.to_string());
        let err = add_with_key(&conn, &keys, &add_req("alice"), "T")
            .unwrap_err()
            .to_string();
        assert!(err.contains("in use"), "{err}");
    }

    #[test]
    fn add_checks_the_arguments() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let req = AddRequest {
            name: "bob".into(),
            days: Some(30),
            cipher: Some("chacha20-poly1305".into()),
            note: Some("Bob".into()),
        };
        let p = add_with_key(&conn, &keys, &req, "T").unwrap();
        assert_eq!(p.data_cipher, "CHACHA20-POLY1305");
        assert_eq!(p.note.as_deref(), Some("Bob"));
        for (req, hint) in [
            (
                AddRequest {
                    days: Some(0),
                    ..add_req("c")
                },
                "1 to 3650",
            ),
            (
                AddRequest {
                    days: Some(3651),
                    ..add_req("c")
                },
                "1 to 3650",
            ),
            (
                AddRequest {
                    cipher: Some("BF-CBC".into()),
                    ..add_req("c")
                },
                "invalid data cipher",
            ),
            (
                AddRequest {
                    note: Some("a\nb".into()),
                    ..add_req("c")
                },
                "note",
            ),
            (add_req("C"), "invalid profile name"),
        ] {
            let err = add_with_key(&conn, &keys, &req, "T")
                .unwrap_err()
                .to_string();
            assert!(err.contains(hint), "{err}");
        }
        assert_eq!(db::profile_list(&conn).unwrap().len(), 1);
    }

    #[test]
    fn ca_expiry_extreme_times_do_not_overflow() {
        // `ca_not_after - now` is larger than i64::MAX.
        let err = check_ca_expiry(i64::MAX - 1, i64::MAX, i64::MIN)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--expires 213503982334601d"), "{err}");
        // `ca_not_after - now` is smaller than i64::MIN.
        let err = check_ca_expiry(i64::MIN, 0, i64::MAX)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot expire after the CA"), "{err}");
    }

    #[test]
    fn ca_expiry_limits_the_lifetime() {
        let now = 1_000_000_000;
        let ca = now + 100 * 86_400;
        check_ca_expiry(ca, ca, now).unwrap();
        let err = check_ca_expiry(ca, ca + 1, now).unwrap_err().to_string();
        assert!(err.contains("2001-12-18"), "{err}");
        assert!(err.contains("--expires 100d"), "{err}");

        let conn = db::open_in_memory().unwrap();
        let mut keys = test_keys();
        keys.ca_not_after = crate::now() + 10 * 86_400;
        let err = add_with_key(&conn, &keys, &add_req("alice"), "T")
            .unwrap_err()
            .to_string();
        assert!(err.contains("after the CA"), "{err}");
        let req = AddRequest {
            days: Some(5),
            ..add_req("alice")
        };
        add_with_key(&conn, &keys, &req, "T").unwrap();
    }

    #[test]
    fn renew_supersedes_the_old_cert() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let req = AddRequest {
            days: Some(30),
            cipher: Some("AES-256-GCM".into()),
            ..add_req("alice")
        };
        let p = add_with_key(&conn, &keys, &req, "T1").unwrap();
        let old = db::certs_active(&conn, p.id).unwrap().remove(0).serial;
        let (renewed, retired) = renew_with_key(&conn, &keys, p.id, "T2").unwrap();
        assert_eq!(retired, vec![old.clone()]);
        assert_eq!(renewed.data_cipher, "AES-256-GCM");
        assert!(renewed.expires_at > p.expires_at);
        let active = db::cert_active_keys(&conn, p.id).unwrap().unwrap();
        assert_ne!(active.cert.serial, old);
        assert_eq!(active.tls_crypt_v2_key.as_str(), "T2");
        let crl = db::certs_for_crl(&conn, crate::now()).unwrap();
        assert_eq!(crl.len(), 1);
        assert_eq!(crl[0].serial, old);
        assert!(!crl[0].on_hold);

        deactivate(&conn, p.id).unwrap();
        let err = renew_with_key(&conn, &keys, p.id, "T3")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is inactive"), "{err}");
    }

    #[test]
    fn deactivate_activate_delete() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let a = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        let b = add_with_key(&conn, &keys, &add_req("bob"), "T").unwrap();

        assert!(activate(&conn, a.id).is_err());
        let err = delete(&conn, a.id).unwrap_err().to_string();
        assert!(err.contains("tovpn profile deactivate"), "{err}");

        let p = deactivate(&conn, a.id).unwrap();
        assert_eq!(p.status, "inactive");
        assert!(deactivate(&conn, a.id).is_err());
        let crl = db::certs_for_crl(&conn, crate::now()).unwrap();
        assert_eq!(crl.len(), 1);
        assert!(crl[0].on_hold);

        assert_eq!(activate(&conn, a.id).unwrap().status, "active");
        assert!(db::certs_for_crl(&conn, crate::now()).unwrap().is_empty());

        deactivate(&conn, a.id).unwrap();
        delete(&conn, a.id).unwrap();
        assert!(db::profile_by_id(&conn, a.id).unwrap().is_none());
        assert!(db::certs_for_crl(&conn, crate::now()).unwrap().is_empty());
        let err = delete(&conn, a.id).unwrap_err().to_string();
        assert_eq!(err, format!("no profile {}", a.id));

        // The name is free, and the new profile has a new ID.
        let c = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        assert!(c.id > b.id);
    }

    #[test]
    fn crl_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::with_roots(dir.path().join("data"), dir.path());
        std::fs::create_dir_all(&paths.crl_dir).unwrap();
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let srv = pki::issue_server(&keys.ca_cert, &keys.ca_key).unwrap();
        db::pki_insert(
            &conn,
            &db::PkiRow {
                ca_cert: keys.ca_cert.clone(),
                ca_key: keys.ca_key.clone(),
                server_cert: srv.cert_pem,
                server_key: srv.key_pem,
                server_not_after: srv.not_after,
                tls_crypt_v2_server_key: Zeroizing::new("S".into()),
                crl_number: 0,
            },
        )
        .unwrap();
        let p = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        deactivate(&conn, p.id).unwrap();
        rebuild_crl(&conn, &paths).unwrap();
        let pem = std::fs::read_to_string(paths.crl()).unwrap();
        assert!(pem.starts_with("-----BEGIN X509 CRL-----"));
    }
}

#[cfg(kani)]
mod verification {
    use super::*;
    use crate::kani_util::any_str;

    /// `^[a-z0-9][a-z0-9._-]{0,63}$`, written with characters, not bytes.
    fn name_spec(s: &str) -> bool {
        let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        alnum(first)
            && s.chars().count() <= 64
            && chars.all(|c| alnum(c) || matches!(c, '.' | '_' | '-'))
    }

    /// `is_valid_name` agrees with the regex for all inputs up to 6 bytes.
    #[kani::proof]
    #[kani::unwind(8)]
    fn name_agrees_with_regex() {
        let bytes: [u8; 6] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let ok = is_valid_name(s);
        assert_eq!(ok, name_spec(s));
        kani::cover!(ok && s.len() == 6 && s.contains('.') && s.contains('-'));
        kani::cover!(!ok && s.starts_with('-'));
    }

    /// The length limit is 64 bytes.
    #[kani::proof]
    #[kani::unwind(68)]
    fn name_length_limit() {
        let len: usize = kani::any_where(|l| (63..=66).contains(l));
        let last: u8 = kani::any();
        let mut name = "a".repeat(len - 1);
        name.push(char::from(last));
        let ok = is_valid_name(&name);
        assert_eq!(ok, len <= 64 && name_spec(&name));
        kani::cover!(ok && len == 64);
        kani::cover!(!ok && len == 65 && last == b'a');
    }

    /// The accepted range is `1..=MAX_DAYS`.
    #[kani::proof]
    fn days_range() {
        let days: i64 = kani::any();
        assert_eq!(days_in_range(days), days >= 1 && days <= MAX_DAYS);
    }

    /// No overflow and no panic for all `i64` inputs. The unit tests check
    /// the day count, because Kani is slow on proofs about the quotient of a
    /// 128-bit division.
    #[kani::proof]
    fn ca_expiry_all_inputs() {
        let ca_not_after: i64 = kani::any();
        let not_after: i64 = kani::any();
        let now: i64 = kani::any();
        match ca_expiry(ca_not_after, not_after, now) {
            CaExpiry::Ok => assert!(not_after <= ca_not_after),
            CaExpiry::CaExpired => assert!(not_after > ca_not_after),
            CaExpiry::TooLate { max_days } => {
                assert!(not_after > ca_not_after);
                assert!(max_days >= 1);
            }
        }
        kani::cover!(ca_expiry(ca_not_after, not_after, now) == CaExpiry::CaExpired);
        kani::cover!(matches!(
            ca_expiry(ca_not_after, not_after, now),
            CaExpiry::TooLate { max_days } if max_days > i128::from(i64::MAX) / 86_400
        ));
    }
}
