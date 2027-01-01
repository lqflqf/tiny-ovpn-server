use super::format::format_bytes;
use super::profile::{DaysError, days_from_str, export_file_name, format_change};
use super::session::format_sessions;
use super::*;
use crate::control::{ProfileChangeResult, Response, StatusInfo};
use crate::db::Session;
use crate::render::Protocol;
use crate::{profiles, settings};
use serde_json::json;
use tokio::sync::mpsc;

fn conn() -> Connection {
    db::open_in_memory().unwrap()
}

fn test_paths(dir: &std::path::Path) -> Paths {
    let paths = Paths::with_roots(dir.join("data"), dir);
    std::fs::create_dir_all(&paths.run_dir).unwrap();
    paths
}

#[test]
fn invalid_values_are_rejected() {
    let c = conn();
    for (key, value, hint) in [
        (settings::UDP_PORT, "0", "1 to 65535"),
        (settings::TCP_PORT, "70000", "1 to 65535"),
        (settings::DNS_UPSTREAMS, "2001:4860:4860::8888", "IPv4"),
        (settings::DNS_UPSTREAMS, "", "at least one"),
        (settings::DNS_UPSTREAMS, " , ", "at least one"),
        (
            settings::LOG_LEVEL,
            "verbose",
            "error, warn, info, debug or trace",
        ),
        (settings::PUBLIC_HOST, "bad_host", "host name or an IPv4"),
    ] {
        let err = config_set(&c, key, value).unwrap_err().to_string();
        assert!(err.contains(hint), "{key}={value}: {err}");
        assert_eq!(
            config_get(&c, key).unwrap(),
            settings::find(key).unwrap().default
        );
    }
}

#[test]
fn unknown_key_is_an_error() {
    let c = conn();
    for err in [
        config_get(&c, "server.max_clients").unwrap_err(),
        config_set(&c, "server.max_clients", "10").unwrap_err(),
        config_reset(&c, "server.max_clients").unwrap_err(),
    ] {
        let msg = err.to_string();
        assert!(
            msg.contains("unknown setting 'server.max_clients'"),
            "{msg}"
        );
        assert!(msg.contains(settings::DNS_UPSTREAMS), "{msg}");
    }
}

#[test]
fn set_and_reset() {
    let c = conn();
    assert_eq!(
        config_set(&c, settings::DNS_UPSTREAMS, "9.9.9.9, 149.112.112.112").unwrap(),
        "9.9.9.9,149.112.112.112"
    );
    assert_eq!(
        config_get(&c, settings::DNS_UPSTREAMS).unwrap(),
        "9.9.9.9,149.112.112.112"
    );
    assert_eq!(
        config_reset(&c, settings::DNS_UPSTREAMS).unwrap(),
        "1.1.1.1,1.0.0.1"
    );
    assert_eq!(
        config_get(&c, settings::DNS_UPSTREAMS).unwrap(),
        "1.1.1.1,1.0.0.1"
    );
}

#[test]
fn list_shows_value_default_and_description() {
    let c = conn();
    config_set(&c, settings::UDP_PORT, "51820").unwrap();
    let text = config_list(&c).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with(settings::UDP_PORT))
        .unwrap();
    assert!(line.contains("51820") && line.contains("443") && line.contains("Host UDP"));
    assert!(text.starts_with("KEY"));
    assert_eq!(text.lines().count(), settings::SETTINGS.len() + 1);
}

#[test]
fn cli_does_not_make_the_db() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let err = open_db(&paths).unwrap_err().to_string();
    assert!(err.contains("Start the server first"), "{err}");
    assert!(!paths.db().exists());
}

#[test]
fn port_map_note() {
    let udp = change_notes(settings::UDP_PORT, "51820").join("\n");
    assert!(udp.contains("\"51820:443/udp\""), "{udp}");
    assert!(udp.contains("export the profiles again"), "{udp}");
    let tcp = change_notes(settings::TCP_PORT, "8443").join("\n");
    assert!(tcp.contains("\"8443:443/tcp\""), "{tcp}");
    assert!(
        change_notes(settings::PUBLIC_HOST, "vpn.example.com")
            .join("\n")
            .contains("export the profiles again")
    );
    let cipher = change_notes(settings::DATA_CIPHER, "AES-256-GCM").join("\n");
    assert!(cipher.contains("applies to new connections"), "{cipher}");
    assert!(change_notes(settings::LOG_LEVEL, "debug").is_empty());
    assert!(change_notes(settings::DNS_UPSTREAMS, "9.9.9.9").is_empty());
}

#[tokio::test]
async fn daemon_down_when_socket_is_missing_or_stale() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    assert_eq!(
        send(&paths, &Request::Status).await.unwrap(),
        Reply::DaemonDown
    );
    drop(std::os::unix::net::UnixListener::bind(paths.ctl_sock()).unwrap());
    assert_eq!(
        send(&paths, &Request::Status).await.unwrap(),
        Reply::DaemonDown
    );
    assert_eq!(
        notify_change(&paths, settings::LOG_LEVEL).await.unwrap(),
        Some("The daemon does not run. The value applies at the next start.")
    );
    assert_eq!(
        notify_change(&paths, settings::UDP_PORT).await.unwrap(),
        None
    );
    assert!(server_restart(&paths).await.is_err());
    let status = server_status(&paths).await.unwrap();
    assert!(!status.healthy);
    assert!(status.text.contains("not running"));
}

#[tokio::test]
async fn daemon_answers() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let (tx, mut rx) = mpsc::channel(4);
    control::serve(control::listen(&paths.ctl_sock()).unwrap(), tx);
    tokio::spawn(async move {
        while let Some(inc) = rx.recv().await {
            let resp = match inc.request {
                Request::SettingChanged(k) if k == settings::DNS_UPSTREAMS => {
                    Response::err("s6-svc -h failed")
                }
                Request::SettingChanged(k) => Response::ok(json!({ "key": k })),
                _ => Response::ok(json!({ "restarting": true })),
            };
            let _ = inc.reply.send(resp);
        }
    });
    assert_eq!(
        notify_change(&paths, settings::LOG_LEVEL).await.unwrap(),
        Some("The daemon uses the new log level now.")
    );
    let err = notify_change(&paths, settings::DNS_UPSTREAMS)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("s6-svc -h failed"));
    server_restart(&paths).await.unwrap();
    let err = session_list(&paths, None).await.unwrap_err();
    assert!(err.to_string().contains("invalid response"), "{err}");
}

/// A DB with a PKI and two profiles: 1 (`alice`, active) and 2 (`bob`, inactive).
fn profile_db() -> Connection {
    use crate::profiles::tests::{add_req, pki_db};
    let (c, keys) = pki_db();
    let req = profiles::AddRequest {
        note: Some("Alice, sales".into()),
        ..add_req("alice")
    };
    profiles::add_with_key(&c, &keys, &req, "TC2 KEY").unwrap();
    profiles::add_with_key(&c, &keys, &add_req("bob"), "T").unwrap();
    profiles::deactivate(&c, 2).unwrap();
    let key = db::SessionKey { run_id: 1, cid: 5 };
    db::session_open(&c, key, 1, "01", None, 0).unwrap();
    c
}

#[test]
fn expires_argument() {
    assert_eq!(parse_days("365d").unwrap(), 365);
    assert_eq!(parse_days("30").unwrap(), 30);
    assert_eq!(parse_days("3650d").unwrap(), 3650);
    assert!(parse_days("0d").unwrap_err().contains("1 to 3650"));
    assert!(parse_days("3651d").unwrap_err().contains("1 to 3650"));
    assert!(parse_days("1y").unwrap_err().contains("number of days"));
    assert!(parse_days("-5d").is_err());
}

/// No panic for all short inputs, and a result is always in the range.
/// Each value in the range is accepted, also with leading zeros and `d`.
#[test]
fn days_from_str_range() {
    use crate::test_util::{all_bytes, each_str};
    let check = |s: &str| {
        if let Ok(days) = days_from_str(s) {
            assert!((1..=profiles::MAX_DAYS).contains(&days), "{s:?}");
        }
    };
    each_str(&all_bytes(), 3, check);
    each_str(b"0139d-+ a\xc3\xa9", 5, check);
    for days in 1..=profiles::MAX_DAYS {
        for text in [format!("{days}"), format!("{days:04}")] {
            assert_eq!(days_from_str(&text), Ok(days));
            assert_eq!(days_from_str(&format!("{text}d")), Ok(days));
        }
    }
    for text in ["0", "3651", "-1", "9223372036854775807"] {
        assert_eq!(days_from_str(text), Err(DaysError::OutOfRange), "{text}");
    }
    for text in ["", "d", "dd", "1dd", "9223372036854775808", "1 "] {
        assert_eq!(days_from_str(text), Err(DaysError::NotANumber), "{text}");
    }
}

#[test]
fn profile_list_and_show() {
    let c = profile_db();
    let now = crate::now();
    let text = profile_list(&c, now).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(
        lines[0].starts_with("ID  NAME   STATUS    EXPIRES"),
        "{text}"
    );
    assert!(lines[1].starts_with("1   alice  active"), "{text}");
    assert!(lines[1].ends_with("  1         Alice, sales"), "{text}");
    assert!(!text.contains("CIPHER") && !text.contains("GCM"), "{text}");
    assert!(lines[2].starts_with("2   bob    inactive"), "{text}");
    assert!(lines[2].ends_with("0         -"), "{text}");

    let show = profile_show(&c, 2, now).unwrap();
    assert!(show.contains("status:      inactive\n"), "{show}");
    assert!(show.contains("deactivated: "), "{show}");
    let show = profile_show(&c, 1, now).unwrap();
    assert!(show.contains("sessions: 1\n"), "{show}");
    assert!(!show.contains("cipher"), "{show}");
    assert!(!show.contains("deactivated"), "{show}");
    let later = crate::now() + 4000 * 86_400;
    assert!(profile_show(&c, 1, later).unwrap().contains("(expired)"));
    assert_eq!(
        profile_show(&c, 9, now).unwrap_err().to_string(),
        "no profile 9"
    );
    // No command output except export has a private key.
    for out in [
        profile_list(&c, now).unwrap(),
        profile_show(&c, 1, now).unwrap(),
    ] {
        assert!(!out.contains("PRIVATE KEY") && !out.contains("TC2 KEY"));
    }

    let empty = conn();
    assert!(
        profile_list(&empty, now)
            .unwrap()
            .starts_with("No profiles.")
    );
}

#[test]
fn export() {
    use Protocol::{Tcp, Udp};
    let c = profile_db();
    let err = profile_export(&c, 1, Udp).unwrap_err().to_string();
    assert!(err.contains("server.public_host is not set"), "{err}");
    config_set(&c, settings::PUBLIC_HOST, "vpn.example.com").unwrap();
    config_set(&c, settings::UDP_PORT, "51820").unwrap();
    config_set(&c, settings::TCP_PORT, "8443").unwrap();
    config_set(&c, settings::DATA_CIPHER, "chacha20-poly1305").unwrap();
    let (p, conf) = profile_export(&c, 1, Udp).unwrap();
    assert_eq!(p.name, "alice");
    assert!(conf.contains("remote vpn.example.com 51820 udp4\n"));
    assert!(!conf.contains(" tcp4-client\n"));
    assert!(!conf.contains("cipher"));
    assert!(conf.contains("<tls-crypt-v2>\nTC2 KEY\n</tls-crypt-v2>"));
    assert!(conf.contains("PRIVATE KEY-----\n</key>"));
    let ca = db::pki_get(&c).unwrap().unwrap().ca_cert;
    assert!(conf.contains(ca.trim()));
    let (_, tcp) = profile_export(&c, 1, Tcp).unwrap();
    assert!(tcp.contains("remote vpn.example.com 8443 tcp4-client\n"));
    assert!(!tcp.contains(" udp4\n"));
    assert!(!tcp.contains("\nexplicit-exit-notify\n"));
    // An inactive profile can be exported.
    assert_eq!(
        profile_export(&c, 2, Udp).unwrap().0.status,
        db::ProfileStatus::Inactive
    );
    assert_eq!(
        profile_export(&c, 9, Udp).unwrap_err().to_string(),
        "no profile 9"
    );
}

#[test]
fn export_file() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(export_file_name("alice", Protocol::Udp), "alice.ovpn");
    assert_eq!(export_file_name("alice", Protocol::Tcp), "alice+tcp.ovpn");
    let c = profile_db();
    let p = profiles::get(&c, 1).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.ovpn");
    let text = write_export(&p, "CONF", Protocol::Udp, Some(path.clone())).unwrap();
    assert_eq!(
        text,
        format!("Profile 1 (alice) written to {}\n", path.display())
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "CONF");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn change_output() {
    let result = |v| serde_json::from_value::<ProfileChangeResult>(v).unwrap();
    let p = json!({
        "id": 7, "name": "alice", "status": "active",
        "created_at": 0, "expires_at": 2_082_758_400, "deactivated_at": null, "note": null,
    });
    let data = result(json!({"profile": p, "disconnected": 2}));
    let text = format_change(ProfileChange::Renew { expires_days: None }, &data);
    assert!(
        text.starts_with(
            "Profile 7 (alice) renewed. It expires on 2036-01-01. \
             The daemon sent a disconnect command to 2 sessions."
        ),
        "{text}"
    );
    assert!(!text.contains("Warning"), "{text}");
    let data = result(json!({"profile": p, "disconnected": 1}));
    let text = format_change(ProfileChange::Deactivate, &data);
    assert!(
        text.contains("deactivated. The daemon sent a disconnect command to 1 session."),
        "{text}"
    );
    assert!(text.contains("tovpn profile activate 7"), "{text}");
    let text = format_change(ProfileChange::Delete, &data);
    assert_eq!(text, "Profile 7 (alice) deleted.\n");
    let data = result(json!({"profile": p, "disconnected": 0, "not_disconnected": 3}));
    let text = format_change(ProfileChange::Deactivate, &data);
    assert!(
        text.contains("Warning: the daemon cannot send a disconnect command to 3 sessions."),
        "{text}"
    );
}

#[test]
fn session_output() {
    assert_eq!(format_sessions(&[]), "No active sessions.\n");
    let s = Session {
        id: 42,
        run_id: 1,
        mgmt_cid: 3,
        profile_id: 7,
        profile_name: "alice".into(),
        cert_serial: "01".into(),
        real_addr: Some("203.0.113.7:51820".into()),
        vpn_ip: None,
        bytes_in: 1536,
        bytes_out: 5 * 1024 * 1024 * 1024,
        connected_at: 1_798_761_600,
        disconnected_at: None,
    };
    let text = format_sessions(&[s]);
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with("ID  PROFILE  NAME   REAL ADDRESS"),
        "{text}"
    );
    assert_eq!(
        lines[1],
        "42  7        alice  203.0.113.7:51820  -       1.5 KiB  5.0 GiB  2027-01-01 00:00 UTC"
    );
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(1023), "1023 B");
    assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
}

#[tokio::test]
async fn profile_commands_need_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    for err in [
        profile_add(&paths, Some("alice"), None, None)
            .await
            .unwrap_err(),
        profile_change(&paths, ProfileChange::Deactivate, 1)
            .await
            .unwrap_err(),
        session_list(&paths, None).await.unwrap_err(),
        session_kill(&paths, 1).await.unwrap_err(),
    ] {
        assert!(err.to_string().contains("the daemon does not run"), "{err}");
    }
}

fn status_info(openvpn_running: bool, healthy: bool) -> StatusInfo {
    StatusInfo {
        version: "2.7.10-r1".into(),
        openvpn_running,
        dco: crate::openvpn::DcoState {
            active: false,
            reason: "kernel module ovpn is missing on the host".into(),
        },
        dnsmasq: crate::dnsmasq::ServiceState::Up,
        dns_listening: healthy,
        sessions: 2,
        server_cert_not_after: 1_798_761_600,
        next_server_cert_not_after: None,
        ca_not_after: 2_082_758_400,
        public_host: String::new(),
        healthy,
    }
}

#[test]
fn status_output() {
    let s = format_status(Some(&status_info(true, true)));
    assert!(s.healthy);
    for part in [
        "daemon:      running",
        "openvpn:     running",
        "dco:         inactive (kernel module ovpn is missing on the host)",
        "dnsmasq:     up",
        "tunnel dns:  listening",
        "sessions:    2",
        "public host: not set",
        "server cert: expires 2027-01-01 00:00 UTC",
        "CA cert:     expires 2036-01-01 00:00 UTC",
        "health:      healthy",
    ] {
        assert!(s.text.contains(part), "missing '{part}' in:\n{}", s.text);
    }
    assert!(!s.text.contains("next server cert"), "{}", s.text);

    let s = format_status(Some(&status_info(false, false)));
    assert!(!s.healthy);
    assert!(s.text.contains("openvpn:     stopped"), "{}", s.text);
    assert!(s.text.contains("tunnel dns:  not listening"));
    assert!(s.text.contains("health:      not healthy"));

    let next = StatusInfo {
        next_server_cert_not_after: Some(1_830_297_600),
        ..status_info(true, true)
    };
    let s = format_status(Some(&next));
    assert!(
        s.text.contains(
            "next server cert: expires 2028-01-01 00:00 UTC; it applies at the next OpenVPN start"
        ),
        "{}",
        s.text
    );

    let s = format_status(None);
    assert!(!s.healthy);
    assert_eq!(s.text, "daemon: not running\nhealth: not healthy\n");
}

#[test]
fn status_info_wire_format() {
    let info = status_info(true, true);
    let v = serde_json::to_value(&info).unwrap();
    assert!(v.get("next_server_cert_not_after").is_none());
    assert_eq!(serde_json::from_value::<StatusInfo>(v).unwrap(), info);
}
