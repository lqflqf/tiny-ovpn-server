use super::*;

fn add_profile(conn: &Connection, name: &str) -> i64 {
    profile_insert(
        conn,
        &NewProfile {
            name,
            created_at: 1,
            expires_at: 100,
            note: None,
        },
    )
    .unwrap()
}

fn key(run_id: i64, cid: u64) -> SessionKey {
    SessionKey { run_id, cid }
}

fn bytes(received: u64, sent: u64) -> Bytes {
    Bytes { received, sent }
}

fn add_cert(conn: &Connection, profile_id: i64, serial: &str) {
    cert_insert(
        conn,
        &NewCert {
            serial,
            fingerprint: &format!("fp{serial}"),
            profile_id,
            cert: "C",
            key: "K",
            tls_crypt_v2_key: "T",
            not_after: 50,
        },
    )
    .unwrap();
}

#[test]
fn settings_are_seeded_and_validated() {
    let conn = open_in_memory().unwrap();
    assert_eq!(get_setting(&conn, settings::TCP_PORT).unwrap(), "443");
    assert_eq!(
        set_setting(&conn, settings::DNS_UPSTREAMS, "9.9.9.9 ,8.8.8.8").unwrap(),
        "9.9.9.9,8.8.8.8"
    );
    assert!(set_setting(&conn, settings::UDP_PORT, "0").is_err());
    assert_eq!(
        reset_setting(&conn, settings::DNS_UPSTREAMS).unwrap(),
        "1.1.1.1,1.0.0.1"
    );
    assert_eq!(
        list_settings(&conn).unwrap().len(),
        settings::SETTINGS.len()
    );
}

#[test]
fn new_db_gets_the_public_host() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data").join("tovpn.db");
    let conn = open_with(&path, &[], || Some("203.0.113.7".into()))
        .unwrap()
        .conn;
    set_setting(&conn, settings::PUBLIC_HOST, "vpn.example.com").unwrap();
    drop(conn);

    // An existing DB does not ask again and keeps the found default.
    let conn = open_with(&path, &[], || panic!("detect called for an existing DB"))
        .unwrap()
        .conn;
    assert_eq!(
        get_setting(&conn, settings::PUBLIC_HOST).unwrap(),
        "vpn.example.com"
    );
    assert_eq!(
        default_setting(&conn, settings::PUBLIC_HOST).unwrap(),
        "203.0.113.7"
    );
    assert_eq!(
        reset_setting(&conn, settings::PUBLIC_HOST).unwrap(),
        "203.0.113.7"
    );
    let row = list_settings(&conn)
        .unwrap()
        .into_iter()
        .find(|r| r.key == settings::PUBLIC_HOST)
        .unwrap();
    assert_eq!(row.default_value, "203.0.113.7");
}

#[test]
fn public_host_is_found_before_the_schema_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tovpn.db");
    let conn = open_with(&path, &[], || {
        // Another connection sees no schema yet, so a stop here leaves version 0.
        let other = Connection::open(&path).unwrap();
        assert_eq!(schema_version(&other).unwrap(), 0);
        Some("203.0.113.7".into())
    })
    .unwrap()
    .conn;
    assert_eq!(
        get_setting(&conn, settings::PUBLIC_HOST).unwrap(),
        "203.0.113.7"
    );
}

#[test]
fn seeds_apply_only_to_a_new_db() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tovpn.db");
    let seeds = [
        (settings::PUBLIC_HOST, "vpn.example.com".to_string()),
        (settings::UDP_PORT, "51820".to_string()),
    ];
    let opened = open_with(&path, &seeds, || panic!("detect called with a seeded host")).unwrap();
    assert!(opened.created);
    let conn = opened.conn;
    assert_eq!(get_setting(&conn, settings::UDP_PORT).unwrap(), "51820");
    assert_eq!(default_setting(&conn, settings::UDP_PORT).unwrap(), "443");
    assert_eq!(
        default_setting(&conn, settings::PUBLIC_HOST).unwrap(),
        "vpn.example.com"
    );
    set_setting(&conn, settings::UDP_PORT, "1194").unwrap();
    drop(conn);

    let seeds = [(settings::UDP_PORT, "4000".to_string())];
    let opened = open_with(&path, &seeds, || None).unwrap();
    assert!(!opened.created);
    assert_eq!(
        get_setting(&opened.conn, settings::UDP_PORT).unwrap(),
        "1194"
    );
}

/// A DB from an earlier version has no row for a new setting. A change
/// inserts the row.
#[test]
fn set_setting_inserts_a_missing_row() {
    let conn = open_in_memory().unwrap();
    conn.execute(
        "DELETE FROM settings WHERE key = ?1",
        [settings::VPN_SUBNET],
    )
    .unwrap();
    set_setting(&conn, settings::VPN_SUBNET, "192.168.77.0/24").unwrap();
    assert_eq!(
        get_setting(&conn, settings::VPN_SUBNET).unwrap(),
        "192.168.77.0/24"
    );
    assert_eq!(
        reset_setting(&conn, settings::VPN_SUBNET).unwrap(),
        "10.13.20.0/24"
    );
}

#[test]
fn unknown_schema_version_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tovpn.db");
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "user_version", 99).unwrap();
    drop(conn);

    let err = open_with(&path, &[], || None).unwrap_err().to_string();
    assert!(err.contains("not supported"), "{err}");
    let err = open_existing(&path).unwrap_err().to_string();
    assert!(err.contains("not supported"), "{err}");
}

#[test]
fn open_existing_does_not_make_the_db() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    assert!(open_existing(&missing).is_err());
    assert!(!missing.exists());

    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    let err = open_existing(&empty).unwrap_err().to_string();
    assert!(err.contains("not ready"), "{err}");
    assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);

    let made = dir.path().join("tovpn.db");
    drop(open_with(&made, &[], || None).unwrap());
    let conn = open_existing(&made).unwrap();
    assert_eq!(get_setting(&conn, settings::TCP_PORT).unwrap(), "443");
}

#[test]
fn new_db_without_public_host() {
    let dir = tempfile::tempdir().unwrap();
    let conn = open_with(&dir.path().join("tovpn.db"), &[], || None)
        .unwrap()
        .conn;
    assert_eq!(get_setting(&conn, settings::PUBLIC_HOST).unwrap(), "");
    assert_eq!(reset_setting(&conn, settings::PUBLIC_HOST).unwrap(), "");
}

#[test]
fn profile_ids_are_not_used_again() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    assert!(
        profile_insert(
            &conn,
            &NewProfile {
                name: "alice",
                created_at: 1,
                expires_at: 100,
                note: None,
            }
        )
        .is_err()
    );
    profile_delete(&conn, a).unwrap();
    let b = add_profile(&conn, "alice");
    assert!(b > a);
    assert_eq!(profile_by_name(&conn, "alice").unwrap().unwrap().id, b);
}

#[test]
fn delete_removes_certs_and_sessions() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    let b = add_profile(&conn, "bob");
    add_cert(&conn, a, "01");
    add_cert(&conn, b, "02");
    session_open(&conn, key(1, 7), a, "01", None, 10).unwrap();
    session_open(&conn, key(1, 8), b, "02", None, 10).unwrap();
    profile_delete(&conn, a).unwrap();
    assert!(profile_by_id(&conn, a).unwrap().is_none());
    assert!(cert_lookup(&conn, "01", "fp01").unwrap().is_none());
    assert!(cert_lookup(&conn, "02", "fp02").unwrap().is_some());
    // The serial and the fingerprint must be of the same certificate.
    assert!(cert_lookup(&conn, "02", "fp01").unwrap().is_none());
    assert!(cert_lookup(&conn, "02", "").unwrap().is_none());
    let open = sessions_open(&conn, None, None).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].profile_id, b);
}

#[test]
fn crl_has_superseded_and_on_hold_certs() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    let b = add_profile(&conn, "bob");
    add_cert(&conn, a, "01");
    add_cert(&conn, a, "02");
    add_cert(&conn, b, "03");
    assert!(cert_active_keys(&conn, a).unwrap().is_some());
    cert_supersede(&conn, "01", 10).unwrap();
    assert_eq!(
        certs_for_crl(&conn, 20).unwrap(),
        vec![CrlCert {
            serial: "01".into(),
            revoked_at: 10,
            on_hold: false
        }]
    );
    profile_set_status(&conn, b, ProfileStatus::Inactive, 15).unwrap();
    assert_eq!(
        profile_by_id(&conn, b).unwrap().unwrap().deactivated_at,
        Some(15)
    );
    let crl = certs_for_crl(&conn, 20).unwrap();
    assert_eq!(crl.len(), 2);
    assert_eq!(
        crl[1],
        CrlCert {
            serial: "03".into(),
            revoked_at: 15,
            on_hold: true
        }
    );
    profile_set_status(&conn, b, ProfileStatus::Active, 30).unwrap();
    assert_eq!(
        profile_by_id(&conn, b).unwrap().unwrap().deactivated_at,
        None
    );
    assert_eq!(certs_for_crl(&conn, 20).unwrap().len(), 1);
    // Expired certificates leave the CRL.
    assert!(certs_for_crl(&conn, 60).unwrap().is_empty());
}

#[test]
fn superseded_cert_loses_keys() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    add_cert(&conn, a, "01");
    cert_supersede(&conn, "01", 10).unwrap();
    assert!(cert_active_keys(&conn, a).unwrap().is_none());
    assert!(certs_active(&conn, a).unwrap().is_empty());
}

#[test]
fn session_lifecycle() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    session_open(&conn, key(1, 7), a, "01", Some("198.51.100.1:5000"), 10).unwrap();
    session_established(&conn, key(1, 7), Some("10.13.20.2"), None).unwrap();
    sessions_bytes(&conn, 1, &[(7, bytes(100, 200)), (8, bytes(1, 1))]).unwrap();
    let open = sessions_open(&conn, Some(a), None).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].vpn_ip.as_deref(), Some("10.13.20.2"));
    assert_eq!(open[0].profile_name, "alice");
    assert_eq!(sessions_open_count(&conn).unwrap().get(&a), Some(&1));
    for (run_id, n) in [(Some(1), 1), (Some(2), 0), (None, 0)] {
        assert_eq!(sessions_open_total(&conn, run_id).unwrap(), n);
    }
    // A disconnect for an unknown CID (a denied client) does nothing.
    assert!(!session_close(&conn, key(1, 8), 20, None).unwrap());
    assert!(session_close(&conn, key(1, 7), 20, Some(bytes(300, 400))).unwrap());
    assert!(sessions_open(&conn, None, None).unwrap().is_empty());
    assert!(sessions_open_count(&conn).unwrap().is_empty());
    assert_eq!(sessions_open_total(&conn, Some(1)).unwrap(), 0);
    assert_eq!(
        session_by_id(&conn, open[0].id).unwrap().unwrap().bytes_in,
        300
    );
    // A late sample does not change the final byte counts.
    sessions_bytes(&conn, 1, &[(7, bytes(1, 1))]).unwrap();
    assert_eq!(
        session_by_id(&conn, open[0].id).unwrap().unwrap().bytes_in,
        300
    );
    assert_eq!(sessions_purge(&conn, 30).unwrap(), 1);
}

#[test]
fn counters_increment() {
    let conn = open_in_memory().unwrap();
    assert_eq!(next_counter(&conn, "run_id").unwrap(), 1);
    assert_eq!(next_counter(&conn, "run_id").unwrap(), 2);
}

#[test]
fn profile_status_is_lowercase_text() {
    let conn = open_in_memory().unwrap();
    let a = add_profile(&conn, "alice");
    let p = profile_by_id(&conn, a).unwrap().unwrap();
    assert_eq!(p.status, ProfileStatus::Active);
    let json = serde_json::to_value(&p).unwrap();
    assert_eq!(json["status"], "active");
    let back: Profile = serde_json::from_value(json).unwrap();
    assert_eq!(back, p);

    // A status that is not known is an error, not a default.
    conn.pragma_update(None, "ignore_check_constraints", "ON")
        .unwrap();
    conn.execute("UPDATE profiles SET status = 'paused' WHERE id = ?1", [a])
        .unwrap();
    assert!(profile_by_id(&conn, a).is_err());
}

/// A checkpoint that a reader stops is reported. After the reader ends, the
/// checkpoint empties the WAL file.
#[test]
fn checkpoint_reports_a_busy_db() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tovpn.db");
    let conn = open_with(&path, &[], || None).unwrap().conn;
    let wal = dir.path().join("tovpn.db-wal");
    let reader = open_existing(&path).unwrap();
    let tx = reader.unchecked_transaction().unwrap();
    get_setting(&tx, settings::TCP_PORT).unwrap();
    add_profile(&conn, "alice");
    assert!(!checkpoint(&conn));
    drop(tx);
    assert!(checkpoint(&conn));
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    assert!(checkpoint(&open_in_memory().unwrap()));
}
