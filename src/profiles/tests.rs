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

/// `add` and `renew` examine the request before they run `openvpn`, and a
/// failure of `openvpn` changes nothing.
#[tokio::test]
async fn requests_are_examined_before_the_key_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::with_roots(dir.path().join("data"), dir.path());
    std::fs::create_dir_all(&paths.run_dir).unwrap();
    let (conn, keys) = pki_db();
    let alice = add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
    let bob = add_with_key(&conn, &keys, &add_req("bob"), "T").unwrap();
    deactivate(&conn, bob.id).unwrap();
    let db = DbWorker::start(conn).unwrap();

    let add = async |name| {
        let result = add(&db, &paths, "/bin/false", add_req(name)).await;
        result.unwrap_err().to_string()
    };
    let renew = async |id| {
        let result = renew(&db, &paths, "/bin/false", id, None).await;
        result.err().unwrap().to_string()
    };
    assert_eq!(add("alice").await, "profile name 'alice' is in use");
    assert!(renew(bob.id).await.contains("is inactive"));
    assert_eq!(renew(9).await, "no profile 9");
    for err in [add("carol").await, renew(alice.id).await] {
        assert!(err.contains("--genkey failed"), "{err}");
    }
    let (profiles, cert) = db
        .call(|c| Ok((db::profile_list(c)?, db::cert_active_keys(c, 1)?)))
        .await
        .unwrap();
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0], alice);
    assert_eq!(cert.unwrap().tls_crypt_v2_key.as_str(), "T");
    // No file with the server key stays.
    assert_eq!(std::fs::read_dir(&paths.run_dir).unwrap().count(), 0);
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
