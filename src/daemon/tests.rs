use std::collections::HashMap;

use rusqlite::Connection;

use super::*;
use crate::db::CertRow;
use crate::profiles::tests::{add_req, test_keys};
use crate::{pki, profiles};

/// A DB with profile 1 (`alice`). Return its active certificate.
fn setup() -> (Connection, CertRow) {
    let conn = db::open_in_memory().unwrap();
    let p = profiles::add_with_key(&conn, &test_keys(), &add_req("alice"), "T").unwrap();
    assert_eq!(p.id, 1);
    let cert = db::certs_active(&conn, 1).unwrap().remove(0);
    (conn, cert)
}

/// Format a hex string like OpenVPN: bytes separated by ':'.
fn openvpn_hex(h: &str) -> String {
    let h = if h.len() % 2 == 1 {
        format!("0{h}")
    } else {
        h.to_string()
    };
    h.as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(":")
}

fn env(serial: &str, cn: &str) -> HashMap<String, String> {
    HashMap::from([
        ("tls_serial_hex_0".to_string(), openvpn_hex(serial)),
        ("common_name".to_string(), cn.to_string()),
    ])
}

#[test]
fn auth_allows_active_certificate() {
    let (conn, cli) = setup();
    let now = crate::now();
    assert_eq!(
        auth_decision(&conn, &env(&cli.serial, "1"), now).unwrap(),
        Decision::Allow {
            profile_id: 1,
            profile_name: "alice".into(),
            serial: cli.serial.clone()
        }
    );
    // Lookup by fingerprint only also works.
    let fp = HashMap::from([(
        "tls_digest_sha256_0".to_string(),
        openvpn_hex(&cli.fingerprint).to_uppercase(),
    )]);
    assert!(matches!(
        auth_decision(&conn, &fp, now).unwrap(),
        Decision::Allow { .. }
    ));
}

#[test]
fn auth_denies_bad_cases() {
    let (conn, cli) = setup();
    let now = crate::now();
    let deny = |e: &HashMap<String, String>, at: i64| match auth_decision(&conn, e, at).unwrap() {
        Decision::Deny(r) => r,
        Decision::Allow { .. } => panic!("allowed"),
    };
    assert_eq!(deny(&HashMap::new(), now), "no client certificate");
    assert_eq!(deny(&env("abcd", "1"), now), "unknown certificate");
    assert_eq!(
        deny(&env(&cli.serial, "2"), now),
        "common name does not match the profile"
    );
    assert_eq!(
        deny(&env(&cli.serial, "1"), cli.not_after + 1),
        "certificate has expired"
    );
    profiles::deactivate(&conn, 1).unwrap();
    assert_eq!(deny(&env(&cli.serial, "1"), now), "profile is inactive");
    profiles::activate(&conn, 1).unwrap();
    let (_, old) = profiles::renew_with_key(&conn, &test_keys(), 1, 30, "T2").unwrap();
    assert_eq!(old, vec![cli.serial.clone()]);
    assert_eq!(
        deny(&env(&cli.serial, "1"), now),
        "certificate is superseded"
    );
    profiles::deactivate(&conn, 1).unwrap();
    profiles::delete(&conn, 1).unwrap();
    assert_eq!(deny(&env(&cli.serial, "1"), now), "unknown certificate");
}

#[test]
fn connect_decision_gives_the_cipher_list() {
    let (conn, cli) = setup();
    let now = crate::now();
    let (d, ciphers) = connect_decision(&conn, &env(&cli.serial, "1"), now).unwrap();
    assert!(matches!(d, Decision::Allow { .. }));
    assert_eq!(ciphers, "AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305");
    db::set_setting(&conn, settings::DATA_CIPHER, "chacha20-poly1305").unwrap();
    let (_, ciphers) = connect_decision(&conn, &env(&cli.serial, "1"), now).unwrap();
    assert_eq!(ciphers, "CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM");
    // A stored value that is not valid is an error, not a permanent deny.
    conn.execute(
        "UPDATE settings SET value = 'BF-CBC' WHERE key = ?1",
        [settings::DATA_CIPHER],
    )
    .unwrap();
    let err = connect_decision(&conn, &env(&cli.serial, "1"), now).unwrap_err();
    assert!(err.to_string().contains("server.data_cipher"), "{err}");
}

/// A DB with a PKI. Return the CA keys.
pub(super) fn pki_db() -> (Connection, profiles::CaKeys) {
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
            tls_crypt_v2_server_key: zeroize::Zeroizing::new("T".into()),
            crl_number: 0,
        },
    )
    .unwrap();
    (conn, keys)
}

fn expire_server_cert_in(conn: &Connection, days: i64) {
    conn.execute(
        "UPDATE pki SET server_not_after = ?1",
        [crate::now() + days * 86_400],
    )
    .unwrap();
}

#[test]
fn server_cert_renewal_is_due_only_near_expiry() {
    let (conn, _) = pki_db();
    assert!(!maint::renew_server_cert(&conn).unwrap());
    expire_server_cert_in(&conn, 10);
    assert!(maint::renew_server_cert(&conn).unwrap());
    let row = db::pki_get(&conn).unwrap().unwrap();
    assert!(row.server_not_after > crate::now() + 1000 * 86_400);
}

/// A failed CRL write does not stop the other maintenance jobs.
#[test]
fn maintenance_jobs_are_independent() {
    let (conn, _) = pki_db();
    expire_server_cert_in(&conn, 10);
    let dir = tempfile::tempdir().unwrap();
    // The CRL directory does not exist, so the CRL write fails.
    let paths = Paths::with_roots(dir.path().join("data"), dir.path());
    let now = crate::now();
    let due = maint::Due {
        crl: true,
        purge: true,
        running_server_not_after: Some(now + 3 * 86_400),
    };
    let report = maint::run_jobs(&conn, &paths, due, now);
    assert_eq!(
        report,
        maint::Report {
            crl_written: false,
            purged: true,
            restart: true,
            checked_server_not_after: Some(now + 3 * 86_400),
        }
    );
    let row = db::pki_get(&conn).unwrap().unwrap();
    assert!(row.server_not_after > now + 1000 * 86_400);

    // OpenVPN does not restart if it uses a certificate that expires later.
    let due = maint::Due {
        crl: false,
        purge: false,
        running_server_not_after: Some(now + 30 * 86_400),
    };
    assert!(!maint::run_jobs(&conn, &paths, due, now).restart);
}
