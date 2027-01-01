//! Profile operations that the daemon runs for the CLI: add, renew,
//! deactivate, activate, delete, and the CRL.

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::db::{self, DbWorker, NewCert, NewProfile, Profile, ProfileStatus};
use crate::paths::Paths;
use crate::pki;

/// Maximum certificate lifetime for `--expires`.
pub const MAX_DAYS: i64 = 3650;

/// Prefix of the name that a profile without a name gets: `profile-<ID>`.
const DEFAULT_NAME_PREFIX: &str = "profile-";

/// Check a profile name: `^[a-z0-9][a-z0-9._-]{0,63}$`. Names of the form
/// `profile-<digits>` are kept for profiles without a name.
pub fn validate_name(name: &str) -> Result<()> {
    if !is_valid_name(name) {
        bail!(
            "invalid profile name '{name}': use 1 to 64 characters a-z, 0-9, '.', '_' or '-', and start with a-z or 0-9"
        );
    }
    if is_reserved_name(name) {
        bail!(
            "invalid profile name '{name}': names of the form '{DEFAULT_NAME_PREFIX}<number>' are kept for profiles without a name"
        );
    }
    Ok(())
}

/// True if `name` has the form `profile-<digits>`.
fn is_reserved_name(name: &str) -> bool {
    name.strip_prefix(DEFAULT_NAME_PREFIX)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The name of a profile that was added without a name.
fn default_name(id: i64) -> String {
    format!("{DEFAULT_NAME_PREFIX}{id}")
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
    let max_days = (i128::from(ca_not_after) - i128::from(now)) / i128::from(crate::SECS_PER_DAY);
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

impl CaKeys {
    /// Stop if a client certificate with a lifetime of `days` from `now` would
    /// expire after the CA.
    fn check_lifetime(&self, days: i64, now: i64) -> Result<()> {
        check_ca_expiry(self.ca_not_after, now + days * crate::SECS_PER_DAY, now)
    }
}

fn ca_keys(conn: &Connection) -> Result<CaKeys> {
    let pki = db::pki_require(conn)?;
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
    /// `None` gives the name `profile-<ID>`.
    pub name: Option<String>,
    pub days: Option<i64>,
    pub note: Option<String>,
}

/// Checked values of a new profile.
struct AddPlan<'a> {
    name: Option<&'a str>,
    days: i64,
    note: Option<&'a str>,
}

fn plan(req: &AddRequest) -> Result<AddPlan<'_>> {
    if let Some(name) = &req.name {
        validate_name(name)?;
    }
    validate_note(req.note.as_deref())?;
    let days = req.days.unwrap_or(pki::CLIENT_CERT_DAYS);
    validate_days(days)?;
    Ok(AddPlan {
        name: req.name.as_deref(),
        days,
        note: req.note.as_deref(),
    })
}

fn check_name_free(conn: &Connection, name: &str) -> Result<()> {
    if db::profile_by_name(conn, name)?.is_some() {
        bail!("profile name '{name}' is in use");
    }
    Ok(())
}

/// Prepare a new client certificate with a lifetime of `days`: run `check`, get
/// the CA keys and make the tls-crypt-v2 client key. This examines the CA
/// expiry before the slow step. [`store_new_cert`] examines it again.
async fn prepare(
    db: &DbWorker,
    paths: &Paths,
    openvpn: &str,
    days: i64,
    check: impl FnOnce(&Connection) -> Result<()> + Send + 'static,
) -> Result<(CaKeys, Zeroizing<String>)> {
    let keys = db
        .call(move |conn| {
            check(conn)?;
            ca_keys(conn)
        })
        .await?;
    keys.check_lifetime(days, crate::now())?;
    let tc2 = pki::genkey_tls_crypt_v2_client(openvpn, &paths.run_dir, &keys.tc2_server).await?;
    Ok((keys, tc2))
}

/// Make a new profile with a client certificate and a tls-crypt-v2 client key.
pub async fn add(db: &DbWorker, paths: &Paths, openvpn: &str, req: AddRequest) -> Result<Profile> {
    let days = plan(&req)?.days;
    let name = req.name.clone();
    let (keys, tc2) = prepare(db, paths, openvpn, days, move |conn| match &name {
        Some(name) => check_name_free(conn, name),
        None => Ok(()),
    })
    .await?;
    db.call(move |conn| add_with_key(conn, &keys, &req, &tc2))
        .await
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
    keys.check_lifetime(p.days, now)?;
    let tx = conn.unchecked_transaction()?;
    if let Some(name) = p.name {
        check_name_free(&tx, name)?;
    }
    // The DB gives the ID only at the insert. Without a name, insert an
    // empty name (no valid name is empty) and then set `profile-<ID>`.
    let id = db::profile_insert(
        &tx,
        &NewProfile {
            name: p.name.unwrap_or(""),
            created_at: now,
            expires_at: now + p.days * crate::SECS_PER_DAY,
            note: p.note,
        },
    )?;
    if p.name.is_none() {
        let name = default_name(id);
        if db::profile_by_name(&tx, &name)?.is_some() {
            bail!(
                "the default name '{name}' is in use by an older profile. Give the new profile a name"
            );
        }
        db::profile_set_name(&tx, id, &name)?;
    }
    store_new_cert(&tx, keys, id, p.days, tc2, now)?;
    tx.commit()?;
    get(conn, id)
}

/// Sign a client certificate for a profile and store it with its keys. The
/// profile gets the expiry of the certificate. Call this in a transaction.
fn store_new_cert(
    tx: &Connection,
    keys: &CaKeys,
    profile_id: i64,
    days: i64,
    tc2: &str,
    now: i64,
) -> Result<()> {
    let issued = pki::issue_client(&keys.ca_cert, &keys.ca_key, &profile_id.to_string(), days)?;
    // The real expiry can be later than the one that was examined before.
    check_ca_expiry(keys.ca_not_after, issued.not_after, now)?;
    db::cert_insert(
        tx,
        &NewCert {
            serial: &issued.serial,
            fingerprint: &issued.fingerprint,
            profile_id,
            cert: &issued.cert_pem,
            key: &issued.key_pem,
            tls_crypt_v2_key: tc2,
            not_after: issued.not_after,
        },
    )?;
    db::profile_set_expiry(tx, profile_id, issued.not_after)
}

fn active_profile(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != ProfileStatus::Active {
        bail!(
            "profile {id} is {}. Run `tovpn profile activate {id}` first",
            p.status
        );
    }
    Ok(p)
}

/// Make a new certificate and tls-crypt-v2 key for an active profile. The old
/// certificates become `superseded`. `days` is the lifetime of the new
/// certificate (default 3650). Return the profile and the old serials.
pub async fn renew(
    db: &DbWorker,
    paths: &Paths,
    openvpn: &str,
    id: i64,
    days: Option<i64>,
) -> Result<(Profile, Vec<String>)> {
    let days = days.unwrap_or(pki::CLIENT_CERT_DAYS);
    validate_days(days)?;
    let (keys, tc2) = prepare(db, paths, openvpn, days, move |conn| {
        active_profile(conn, id).map(|_| ())
    })
    .await?;
    db.call(move |conn| renew_with_key(conn, &keys, id, days, &tc2))
        .await
}

/// Store a new certificate with a lifetime of `days` for an active profile.
/// The caller made the tls-crypt-v2 client key.
pub fn renew_with_key(
    conn: &Connection,
    keys: &CaKeys,
    id: i64,
    days: i64,
    tc2: &str,
) -> Result<(Profile, Vec<String>)> {
    validate_days(days)?;
    let now = crate::now();
    keys.check_lifetime(days, now)?;
    let tx = conn.unchecked_transaction()?;
    active_profile(&tx, id)?;
    let old: Vec<String> = db::certs_active(&tx, id)?
        .into_iter()
        .map(|c| c.serial)
        .collect();
    for serial in &old {
        db::cert_supersede(&tx, serial, now)?;
    }
    store_new_cert(&tx, keys, id, days, tc2, now)?;
    tx.commit()?;
    db::checkpoint(conn);
    Ok((get(conn, id)?, old))
}

/// Set an active profile to inactive.
pub fn deactivate(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != ProfileStatus::Active {
        bail!("profile {id} is {} already", p.status);
    }
    db::profile_set_status(conn, id, ProfileStatus::Inactive, crate::now())?;
    get(conn, id)
}

/// Set an inactive profile to active.
pub fn activate(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != ProfileStatus::Inactive {
        bail!("profile {id} is {} already", p.status);
    }
    db::profile_set_status(conn, id, ProfileStatus::Active, crate::now())?;
    get(conn, id)
}

/// Delete an inactive profile with its certificates and sessions.
/// Return the profile as it was before the delete.
pub fn delete(conn: &Connection, id: i64) -> Result<Profile> {
    let p = get(conn, id)?;
    if p.status != ProfileStatus::Inactive {
        bail!(
            "profile {id} is {}. Run `tovpn profile deactivate {id}` first",
            p.status
        );
    }
    db::profile_delete(conn, id)?;
    db::checkpoint(conn);
    Ok(p)
}

/// Sign a new CRL and write it to `/run/openvpn/crl.pem`.
pub fn rebuild_crl(conn: &Connection, paths: &Paths) -> Result<()> {
    let pki_row = db::pki_require(conn)?;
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
    use crate::test_util::{all_bytes, each_str};

    /// `^[a-z0-9][a-z0-9._-]{0,63}$`, written with chars.
    fn name_spec(s: &str) -> bool {
        let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        let mut chars = s.chars();
        chars.next().is_some_and(alnum)
            && s.chars().count() <= 64
            && chars.all(|c| alnum(c) || matches!(c, '.' | '_' | '-'))
    }

    /// `is_valid_name` agrees with the regex for all inputs up to 3 bytes,
    /// for longer inputs from the characters that the regex examines, and at
    /// the length limit of 64 bytes.
    #[test]
    fn name_agrees_with_regex() {
        let check = |s: &str| assert_eq!(is_valid_name(s), name_spec(s), "{s:?}");
        each_str(&all_bytes(), 3, check);
        each_str(b"az09._-A/\xc3\xa9", 6, check);
        for len in 63..=66 {
            assert_eq!(is_valid_name(&"a".repeat(len)), len <= 64, "{len}");
        }
    }

    #[test]
    fn days_range() {
        for days in [i64::MIN, -1, 0, MAX_DAYS + 1, i64::MAX] {
            assert!(!days_in_range(days), "{days}");
        }
        for days in [1, 2, MAX_DAYS - 1, MAX_DAYS] {
            assert!(days_in_range(days), "{days}");
        }
    }

    /// No overflow and the correct result for each combination of extreme
    /// times and times near the limits of one day.
    #[test]
    fn ca_expiry_extreme_inputs() {
        const DAY: i128 = 86_400;
        let times = [
            i64::MIN,
            i64::MIN + 1,
            -86_401,
            -86_400,
            -1,
            0,
            1,
            86_399,
            86_400,
            86_401,
            172_800,
            i64::MAX - 86_400,
            i64::MAX - 1,
            i64::MAX,
        ];
        for ca in times {
            for not_after in times {
                for now in times {
                    let left = i128::from(ca) - i128::from(now);
                    match ca_expiry(ca, not_after, now) {
                        CaExpiry::Ok => assert!(not_after <= ca),
                        CaExpiry::CaExpired => assert!(not_after > ca && left < DAY),
                        CaExpiry::TooLate { max_days } => {
                            assert!(not_after > ca && max_days >= 1);
                            assert!(max_days * DAY <= left && left < (max_days + 1) * DAY);
                        }
                    }
                }
            }
        }
    }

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

    /// An in-memory DB with a PKI. Return the CA keys.
    pub(crate) fn pki_db() -> (Connection, CaKeys) {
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
                tls_crypt_v2_server_key: keys.tc2_server.clone(),
                crl_number: 0,
            },
        )
        .unwrap();
        (conn, keys)
    }

    pub(crate) fn add_req(name: &str) -> AddRequest {
        AddRequest {
            name: Some(name.into()),
            ..AddRequest::default()
        }
    }

    #[test]
    fn names() {
        for ok in [
            "alice",
            "a",
            "bob-laptop.2",
            "0x_y",
            "profile",
            "profile-",
            "profile-a",
            "profile-1a",
            "profile.1",
        ] {
            validate_name(ok).unwrap();
        }
        for bad in ["", "Alice", "-a", ".a", "a b", "a/b", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
        for reserved in ["profile-0", "profile-7", "profile-0123"] {
            let err = validate_name(reserved).unwrap_err().to_string();
            assert!(err.contains("without a name"), "{err}");
        }
    }

    #[test]
    fn add_without_name_uses_the_id() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let none = AddRequest::default;
        let a = add_with_key(&conn, &keys, &none(), "T").unwrap();
        let b = add_with_key(&conn, &keys, &add_req("bob"), "T").unwrap();
        let c = add_with_key(&conn, &keys, &none(), "T").unwrap();
        assert_eq!(
            [a.name.as_str(), &b.name, &c.name],
            [
                format!("profile-{}", a.id),
                "bob".into(),
                format!("profile-{}", c.id)
            ]
        );

        // A name from before the names `profile-<number>` were kept.
        let next = c.id + 2;
        db::profile_insert(
            &conn,
            &NewProfile {
                name: &format!("profile-{next}"),
                created_at: 0,
                expires_at: 0,
                note: None,
            },
        )
        .unwrap();
        let err = add_with_key(&conn, &keys, &none(), "T")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Give the new profile a name"), "{err}");
        assert_eq!(db::profile_list(&conn).unwrap().len(), 4);
        let d = add_with_key(&conn, &keys, &add_req("dave"), "T").unwrap();
        assert_eq!((d.id, d.name.as_str()), (next, "dave"));
    }

    #[test]
    fn add_uses_defaults() {
        let conn = db::open_in_memory().unwrap();
        let keys = test_keys();
        let p = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        assert_eq!(p.status, ProfileStatus::Active);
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
            name: Some("bob".into()),
            days: Some(30),
            note: Some("Bob".into()),
        };
        let p = add_with_key(&conn, &keys, &req, "T").unwrap();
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
            ..add_req("alice")
        };
        let p = add_with_key(&conn, &keys, &req, "T1").unwrap();
        let old = db::certs_active(&conn, p.id).unwrap().remove(0).serial;
        let (renewed, retired) =
            renew_with_key(&conn, &keys, p.id, pki::CLIENT_CERT_DAYS, "T2").unwrap();
        assert_eq!(retired, vec![old.clone()]);
        assert!(renewed.expires_at > p.expires_at);
        let active = db::cert_active_keys(&conn, p.id).unwrap().unwrap();
        assert_ne!(active.cert.serial, old);
        assert_eq!(active.tls_crypt_v2_key.as_str(), "T2");
        let crl = db::certs_for_crl(&conn, crate::now()).unwrap();
        assert_eq!(crl.len(), 1);
        assert_eq!(crl[0].serial, old);
        assert!(!crl[0].on_hold);

        deactivate(&conn, p.id).unwrap();
        let err = renew_with_key(&conn, &keys, p.id, 30, "T3")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is inactive"), "{err}");
    }

    /// Near the expiry of the CA, the default lifetime is too long, but a
    /// shorter one is permitted.
    #[test]
    fn renew_with_a_shorter_lifetime() {
        let conn = db::open_in_memory().unwrap();
        let mut keys = test_keys();
        let p = add_with_key(&conn, &keys, &add_req("alice"), "T1").unwrap();
        let now = crate::now();
        keys.ca_not_after = now + 100 * 86_400 + 3600;
        let err = renew_with_key(&conn, &keys, p.id, pki::CLIENT_CERT_DAYS, "T2")
            .unwrap_err()
            .to_string();
        assert!(err.contains("--expires 100d or less"), "{err}");
        let (renewed, _) = renew_with_key(&conn, &keys, p.id, 100, "T2").unwrap();
        assert!((renewed.expires_at - now - 100 * 86_400).abs() < 60);
        assert!(renew_with_key(&conn, &keys, p.id, 0, "T3").is_err());

        // A renewal that fails after it retired the old certificate changes nothing.
        keys.ca_key = Zeroizing::new("not a key".into());
        assert!(renew_with_key(&conn, &keys, p.id, 50, "T3").is_err());
        let active = db::cert_active_keys(&conn, p.id).unwrap().unwrap();
        assert_eq!(active.tls_crypt_v2_key.as_str(), "T2");
        assert_eq!(get(&conn, p.id).unwrap(), renewed);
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
        assert_eq!(p.status, ProfileStatus::Inactive);
        assert!(deactivate(&conn, a.id).is_err());
        let crl = db::certs_for_crl(&conn, crate::now()).unwrap();
        assert_eq!(crl.len(), 1);
        assert!(crl[0].on_hold);

        assert_eq!(activate(&conn, a.id).unwrap().status, ProfileStatus::Active);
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
        let (conn, keys) = pki_db();
        let p = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
        deactivate(&conn, p.id).unwrap();
        rebuild_crl(&conn, &paths).unwrap();
        let pem = std::fs::read_to_string(paths.crl()).unwrap();
        assert!(pem.starts_with("-----BEGIN X509 CRL-----"));
    }
}
