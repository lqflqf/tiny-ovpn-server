//! Tests of the main loop with a fake OpenVPN and a fake management interface.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::OwnedWriteHalf;
use tokio::task::JoinHandle;

use super::tests::pki_db;
use super::*;
use crate::control::{ProfileChangeResult, Request};
use crate::db::{CertRow, Session};
use crate::dnsmasq::ServiceState;
use crate::profiles::{self, tests::add_req};

/// The fake programs. Each test has links to them in its own directory `bin`.
/// Thus the daemon tests cannot use the real programs or network interfaces.
///
/// - `openvpn` writes its PID to `fake.pid` and adds a line to `fake.starts`,
///   in the directory of the config file. If the file `fake-exit` is in that
///   directory, it stops with exit code 1. If not, it sleeps.
/// - `nft` reads the ruleset. If `bin/nft.fail` exists, it fails after 0.5 s.
/// - `s6-svc` adds its action to `<service>.calls`. Then it copies the socket
///   tables in `<service>.next`, if they exist, to `proc-net`.
/// - `s6-svstat` shows the text in `<service>.up`, or `true` without this file.
///   If `<service>.hang` exists, it sleeps.
/// - `ip` adds its arguments to `bin/ip.calls`.
fn fake_tools(test_dir: &Path) -> Tools {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap().keep();
        for (name, script) in [
            (
                "openvpn",
                "dir=$(dirname \"$2\")\n\
                 echo $$ > \"$dir/fake.pid\"\n\
                 echo start >> \"$dir/fake.starts\"\n\
                 [ -e \"$dir/fake-exit\" ] && exit 1\n\
                 exec sleep 600\n",
            ),
            (
                "nft",
                "cat > /dev/null\n[ ! -e \"$0.fail\" ] || { sleep 0.5; exit 1; }\n",
            ),
            (
                "s6-svc",
                "echo \"$1\" >> \"$2.calls\"\n\
                 [ ! -d \"$2.next\" ] || cp \"$2.next\"/* \"$(dirname \"$2\")/../proc-net/\"\n",
            ),
            (
                "s6-svstat",
                "[ -e \"$3.hang\" ] && exec sleep 600\n\
                 cat \"$3.up\" 2>/dev/null || echo true\n",
            ),
            ("ip", "echo \"$*\" >> \"$0.calls\"\n"),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{script}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    });
    let bin = test_dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let tool = |name: &str| {
        let link = bin.join(name);
        std::os::unix::fs::symlink(dir.join(name), &link).unwrap();
        link.to_string_lossy().into_owned()
    };
    Tools {
        openvpn: tool("openvpn"),
        nft: tool("nft"),
        s6_svc: tool("s6-svc"),
        s6_svstat: tool("s6-svstat"),
        links: openvpn::Links {
            ip: tool("ip"),
            sys_net: test_dir.join("sys-net"),
        },
        proc_net: test_dir.join("proc-net"),
    }
}

/// Send SIGTERM to the fake OpenVPN.
fn stop_fake(run_dir: &Path) {
    if let Some(pid) = fake_pid(run_dir) {
        // SAFETY: kill has no memory safety requirements.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
}

fn fake_pid(run_dir: &Path) -> Option<libc::pid_t> {
    std::fs::read_to_string(run_dir.join("fake.pid"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// True if the process runs and is not a zombie.
fn alive(pid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
        s.rsplit_once(')')
            .is_some_and(|(_, r)| !r.trim_start().starts_with('Z'))
    })
}

async fn wait_until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f().await {
        assert!(Instant::now() < deadline, "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    paths: Paths,
    db: DbWorker,
    ctl: mpsc::Sender<Incoming>,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
    /// The fake management socket, if the test made one.
    listener: Option<UnixListener>,
}

/// Make a daemon with the fake programs. Profile 1 (`alice`) exists. With
/// `exit`, the fake OpenVPN stops at once.
// ohmyrust:allow RAW_BOOL_PARAM reason="test helper; the doc comment names the flag"
fn daemon(exit: bool) -> (tempfile::TempDir, Daemon, mpsc::Receiver<Event>) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::with_roots(dir.path().join("data"), dir.path());
    std::fs::create_dir_all(&paths.run_dir).unwrap();
    std::fs::create_dir_all(&paths.crl_dir).unwrap();
    if exit {
        std::fs::write(paths.run_dir.join("fake-exit"), "").unwrap();
    }
    let (conn, keys) = pki_db();
    profiles::add_with_key(&conn, &keys, &add_req("alice"), "T").unwrap();
    let db = DbWorker::start(conn).unwrap();
    let tools = fake_tools(dir.path());
    std::fs::create_dir_all(&tools.proc_net).unwrap();
    std::fs::create_dir_all(dir.path().join("service")).unwrap();
    let (daemon, events_rx) = Daemon::new(paths, db, logging::init(), tools);
    (dir, daemon, events_rx)
}

/// Start the main loop of [`daemon`]. With `mgmt`, the test makes the
/// management socket. If not, the daemon cannot connect to it.
// ohmyrust:allow RAW_BOOL_PARAM reason="test helper; the doc comments name each flag"
async fn start(mgmt: bool, exit: bool) -> Harness {
    let (dir, mut daemon, events_rx) = daemon(exit);
    let (paths, db) = (daemon.paths.clone(), daemon.db.clone());
    let listener = mgmt.then(|| UnixListener::bind(paths.mgmt_sock()).unwrap());
    let (ctl, ctl_rx) = mpsc::channel(8);
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        daemon
            .main_loop(Inputs::new(ctl_rx, events_rx, shutdown_rx))
            .await
    });
    Harness {
        _dir: dir,
        paths,
        db,
        ctl,
        shutdown,
        task,
        listener,
    }
}

impl Harness {
    /// Request a shutdown. Return the time until the main loop stopped.
    async fn stop(self) -> Duration {
        let t = Instant::now();
        self.shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(15), self.task)
            .await
            .expect("the main loop did not stop")
            .unwrap()
            .unwrap();
        t.elapsed()
    }

    fn starts(&self) -> usize {
        std::fs::read_to_string(self.paths.run_dir.join("fake.starts"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    async fn request(&self, request: Request) -> Response {
        let (reply, rx) = oneshot::channel();
        self.ctl.send(Incoming { request, reply }).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .unwrap()
            .unwrap()
    }

    /// Accept the management connection of the daemon. Read its first commands.
    async fn accept(&self) -> FakeMgmt {
        let listener = self.listener.as_ref().unwrap();
        let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (read, writer) = stream.into_split();
        let (tx, lines) = mpsc::channel(64);
        let run_dir = self.paths.run_dir.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(read).lines();
            while let Ok(Some(line)) = r.next_line().await {
                // As OpenVPN does: stop after `signal SIGTERM`.
                if line == "signal SIGTERM" {
                    stop_fake(&run_dir);
                }
                if tx.send(line).await.is_err() {
                    break;
                }
            }
        });
        let mut m = FakeMgmt { lines, writer };
        m.expect("bytecount 60").await;
        m.expect("state on").await;
        m.expect("hold release").await;
        m
    }

    /// The actions of the `s6-svc` calls for dnsmasq.
    fn svc_calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.paths.dnsmasq_service.with_extension("calls"))
            .map(|s| s.lines().map(str::to_string).collect())
            .unwrap_or_default()
    }

    async fn dns_listening(&self) -> bool {
        let r = self.request(Request::Status).await;
        r.data.unwrap()["dns_listening"].as_bool().unwrap()
    }

    async fn open_sessions(&self) -> Vec<Session> {
        self.db
            .call(|c| db::sessions_open(c, None, None))
            .await
            .unwrap()
    }

    /// Number of sessions in the DB, and number of open sessions.
    async fn session_counts(&self) -> (i64, i64) {
        self.db
            .call(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE disconnected_at IS NULL) FROM sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    }

    /// The active certificate of profile 1.
    async fn cert(&self) -> CertRow {
        self.db
            .call(|c| Ok(db::certs_active(c, 1)?.remove(0)))
            .await
            .unwrap()
    }
}

struct FakeMgmt {
    lines: mpsc::Receiver<String>,
    writer: OwnedWriteHalf,
}

impl FakeMgmt {
    async fn send(&mut self, lines: &[&str]) {
        for l in lines {
            self.writer
                .write_all(format!("{l}\n").as_bytes())
                .await
                .unwrap();
        }
    }

    async fn expect(&mut self, want: &str) {
        let got = tokio::time::timeout(Duration::from_secs(5), self.lines.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout: no '{want}'"))
            .unwrap();
        assert_eq!(got, want);
    }

    async fn client(&mut self, header: &str, cert: &CertRow) {
        let serial = format!(">CLIENT:ENV,tls_serial_hex_0={}", cert.serial);
        let digest = format!(">CLIENT:ENV,tls_digest_sha256_0={}", cert.fingerprint);
        self.send(&[
            header,
            &serial,
            &digest,
            ">CLIENT:ENV,common_name=1",
            ">CLIENT:ENV,untrusted_ip=198.51.100.7",
            ">CLIENT:ENV,END",
        ])
        .await;
    }
}

/// A setting that changes during the start of the daemon applies: when the
/// daemon reads the settings, the CLI can already connect to it.
#[tokio::test]
async fn setting_change_during_the_daemon_start_applies() {
    let (_dir, daemon, _events) = daemon(true);
    std::fs::create_dir_all(&daemon.paths.dnsmasq_dir).unwrap();
    let (db, paths, log) = (daemon.db.clone(), daemon.paths.clone(), logging::init());
    let sock = paths.ctl_sock();
    // The last job before the daemon reads the settings is a change of the CLI.
    db.submit("change a setting", move |c| {
        std::thread::sleep(Duration::from_millis(200));
        assert!(sock.exists(), "the CLI cannot tell the daemon");
        db::set_setting(c, settings::DNS_UPSTREAMS, "9.9.9.9")?;
        Ok(())
    });
    let dnsmasq = daemon.tools.dnsmasq(&paths);
    let _listener = startup::listen_and_apply(&db, &paths, &log, &dnsmasq)
        .await
        .unwrap();
    let servers = std::fs::read_to_string(paths.dnsmasq_servers()).unwrap();
    assert_eq!(servers, "server=9.9.9.9\n");
}

/// If only the daemon starts again, it tells the running dnsmasq to read the
/// DNS servers. At the first start, dnsmasq does not run yet.
#[tokio::test]
async fn daemon_start_reloads_a_running_dnsmasq() {
    let (_dir, daemon, _events) = daemon(true);
    let paths = &daemon.paths;
    std::fs::create_dir_all(&paths.dnsmasq_dir).unwrap();
    let dnsmasq = daemon.tools.dnsmasq(paths);
    let calls = paths.dnsmasq_service.with_extension("calls");
    let up = paths.dnsmasq_service.with_extension("up");
    std::fs::write(&up, "false").unwrap();
    let start = async || {
        startup::listen_and_apply(&daemon.db, paths, &daemon.log, &dnsmasq)
            .await
            .unwrap()
    };
    start().await;
    assert!(!calls.exists());
    std::fs::write(&up, "true").unwrap();
    start().await;
    assert_eq!(std::fs::read_to_string(&calls).unwrap(), "-h\n");
}

/// An invalid DNS server in the DB does not stop the daemon, and the daemon
/// does not use a part of the list.
#[tokio::test]
async fn invalid_dns_servers_do_not_stop_the_daemon() {
    let (_dir, daemon, _events) = daemon(true);
    std::fs::create_dir_all(&daemon.paths.dnsmasq_dir).unwrap();
    daemon
        .db
        .call(|c| {
            Ok(c.execute(
                "UPDATE settings SET value = '1.1.1.1,x' WHERE key = ?1",
                [settings::DNS_UPSTREAMS],
            )?)
        })
        .await
        .unwrap();
    let paths = &daemon.paths;
    let dnsmasq = daemon.tools.dnsmasq(paths);
    startup::listen_and_apply(&daemon.db, paths, &daemon.log, &dnsmasq)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(paths.dnsmasq_servers()).unwrap(),
        ""
    );
    let request = Request::SettingChanged(settings::DNS_UPSTREAMS.into());
    let err = ctl::run(daemon.ctl_ctx(), request).await.err().unwrap();
    assert!(err.to_string().contains("dns.upstreams"), "{err}");
}

/// An interface of an earlier OpenVPN is deleted before OpenVPN starts, with
/// the `ip` program of [`Tools`].
#[tokio::test]
async fn start_deletes_the_old_interface() {
    let (dir, daemon, _events) = daemon(true);
    std::fs::create_dir_all(daemon.tools.links.sys_net.join(crate::TUN_DEV)).unwrap();
    daemon.launch().await.unwrap();
    let calls = std::fs::read_to_string(dir.path().join("bin/ip.calls")).unwrap();
    assert_eq!(calls, "link delete ovpn0\n");
}

/// A shutdown request stops the start-up. The management socket does not
/// exist, so the start-up would wait 15 s for it.
#[tokio::test]
async fn shutdown_stops_a_slow_start() {
    let h = start(false, false).await;
    let run_dir = h.paths.run_dir.clone();
    wait_until("fake OpenVPN started", async || {
        fake_pid(&run_dir).is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pid = fake_pid(&run_dir).unwrap();
    assert!(alive(pid));
    let elapsed = h.stop().await;
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    assert!(!alive(pid));
}

/// The daemon answers requests while it waits for the management socket. The
/// status does not show the sessions of an earlier run.
#[tokio::test]
async fn requests_during_the_start_are_answered() {
    let h = start(false, false).await;
    wait_until("fake OpenVPN started", async || h.starts() == 1).await;
    let key = db::SessionKey { run_id: 99, cid: 1 };
    h.db.call(move |c| db::session_open(c, key, 1, "01", None, 0))
        .await
        .unwrap();
    let t = Instant::now();
    let r = h.request(Request::Status).await;
    let status: control::StatusInfo = serde_json::from_value(r.data.unwrap()).unwrap();
    assert!(!status.openvpn_running && !status.healthy);
    assert_eq!(status.sessions, 0);
    let r = h.request(Request::SessionList { profile: None }).await;
    assert_eq!(r.data.unwrap(), serde_json::json!([]));
    let r = h.request(Request::ProfileDeactivate { id: 1 }).await;
    assert!(r.ok, "{r:?}");
    assert!(h.paths.crl().exists());

    // A restart request does not wait for the management socket.
    let first = fake_pid(&h.paths.run_dir).unwrap();
    assert!(h.request(Request::ServerRestart).await.ok);
    wait_until("second start", async || h.starts() == 2).await;
    assert!(!alive(first));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    h.stop().await;
}

/// A restart request before the OpenVPN process starts is not lost: OpenVPN
/// starts again, with the settings of the time of the request.
#[tokio::test]
async fn restart_request_before_the_process_starts_is_not_lost() {
    let (_dir, mut daemon, events_rx) = daemon(false);
    let run_dir = daemon.paths.run_dir.clone();
    let (ctl, ctl_rx) = mpsc::channel(8);
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (reply, rx) = oneshot::channel();
    let request = Request::ServerRestart;
    ctl.send(Incoming { request, reply }).await.unwrap();
    daemon.disable_dco = true;
    let mut inputs = Inputs::new(ctl_rx, events_rx, shutdown_rx);
    let started = daemon.start(&mut inputs).await.unwrap();
    assert!(matches!(started, ControlFlow::Break(Exit::Restart)));
    assert!(rx.await.unwrap().ok);
    assert!(!daemon.disable_dco);
    // The daemon has the process, so it can stop it.
    assert!(daemon.run.is_some());
    daemon.stop_openvpn(true).await;
    assert!(fake_pid(&run_dir).is_none_or(|pid| !alive(pid)));
}

/// A fatal error during the start does not lose the response to a request
/// that still runs.
#[tokio::test]
async fn fatal_start_error_sends_the_responses() {
    let (_dir, mut daemon, events_rx) = daemon(false);
    std::fs::write(format!("{}.fail", daemon.tools.nft), "").unwrap();
    let db = daemon.db.clone();
    let (ctl, ctl_rx) = mpsc::channel(8);
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let inputs = Inputs::new(ctl_rx, events_rx, shutdown_rx);
    let task = tokio::spawn(async move { daemon.main_loop(inputs).await });
    // `nft` runs now. The DB job of the request ends after `nft` fails.
    tokio::time::sleep(Duration::from_millis(200)).await;
    db.submit("hold the DB thread", |_| {
        std::thread::sleep(Duration::from_millis(700));
        Ok(())
    });
    let (reply, rx) = oneshot::channel();
    let request = Request::ProfileDeactivate { id: 1 };
    ctl.send(Incoming { request, reply }).await.unwrap();
    assert!(is_fatal(&task.await.unwrap().unwrap_err()));
    assert!(rx.await.unwrap().ok);
}

/// If OpenVPN stops during the start-up, the daemon does not wait for the
/// management socket. It starts OpenVPN again after the backoff (1 s).
#[tokio::test]
async fn stop_during_start_is_found_at_once() {
    let h = start(false, true).await;
    let t = Instant::now();
    wait_until("second start", async || h.starts() >= 2).await;
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    h.stop().await;
}

#[tokio::test]
async fn client_events_and_profile_changes() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;

    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.expect("client-auth 0 1").await;
    m.expect("data-ciphers AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305")
        .await;
    m.expect("END").await;

    let unknown = CertRow {
        serial: "0a:0b".into(),
        ..cert.clone()
    };
    m.client(">CLIENT:CONNECT,1,1", &unknown).await;
    m.expect("client-deny 1 1 \"unknown certificate\"").await;

    m.send(&[
        ">CLIENT:ESTABLISHED,0",
        ">CLIENT:ENV,ifconfig_pool_remote_ip=10.13.20.2",
        ">CLIENT:ENV,END",
        ">BYTECOUNT_CLI:0,100,200",
    ])
    .await;
    wait_until("byte counts stored", async || {
        let sessions = h.open_sessions().await;
        sessions.first().is_some_and(|s| s.bytes_out == 200)
    })
    .await;
    let sessions = h.open_sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].vpn_ip.as_deref(), Some("10.13.20.2"));
    assert_eq!(sessions[0].real_addr.as_deref(), Some("198.51.100.7"));
    let session_id = sessions[0].id;

    let r = h.request(Request::SessionKill { id: session_id }).await;
    assert!(r.ok, "{r:?}");
    m.expect("client-kill 0").await;

    let r = h.request(Request::ProfileDeactivate { id: 1 }).await;
    assert!(r.ok, "{r:?}");
    let r: ProfileChangeResult = serde_json::from_value(r.data.unwrap()).unwrap();
    assert_eq!((r.disconnected, r.not_disconnected), (1, 0));
    m.expect("client-kill 0 HALT").await;
    assert!(h.paths.crl().exists());

    m.client(">CLIENT:REAUTH,0,2", &cert).await;
    m.expect("client-deny 0 2 \"profile is inactive\"").await;
    m.expect("client-kill 0 HALT").await;

    m.send(&[
        ">CLIENT:DISCONNECT,0",
        ">CLIENT:ENV,bytes_received=10",
        ">CLIENT:ENV,bytes_sent=20",
        ">CLIENT:ENV,END",
    ])
    .await;
    wait_until("session closed", async || {
        h.open_sessions().await.is_empty()
    })
    .await;
    let r = h.request(Request::SessionKill { id: session_id }).await;
    assert_eq!(
        r.error.as_deref(),
        Some(format!("session {session_id} is not active").as_str())
    );

    let r = h.request(Request::Status).await;
    let status: control::StatusInfo = serde_json::from_value(r.data.unwrap()).unwrap();
    assert!(status.openvpn_running);
    assert_eq!(status.sessions, 0);
    assert_eq!(status.next_server_cert_not_after, None);

    // A graceful stop: the daemon sends `signal SIGTERM`, and the fake
    // management interface stops the fake OpenVPN.
    let elapsed = h.stop().await;
    assert!(elapsed < STOP_TIMEOUT, "{elapsed:?}");
    m.expect("signal SIGTERM").await;
}

/// The main loop continues while the DB thread is busy. A client check that
/// does not end in time gives a temporary deny, and the session that the
/// late check opens is closed again.
#[tokio::test]
async fn busy_db_does_not_stop_the_main_loop() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;

    h.db.submit("block the DB thread", |_| {
        std::thread::sleep(AUTH_TIMEOUT + Duration::from_secs(1));
        Ok(())
    });
    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.send(&[">BYTECOUNT_CLI:0,1,2", ">HOLD:Waiting for hold release:0"])
        .await;
    let t = Instant::now();
    m.expect("hold release").await;
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    m.expect("client-deny 0 1 \"database timeout\" \"TEMP\"")
        .await;

    // (sessions, open sessions)
    wait_until("the late session is closed", async || {
        h.session_counts().await == (1, 0)
    })
    .await;
    h.stop().await;
}

/// If the management connection closes, the daemon stops OpenVPN and starts
/// it again after the backoff.
#[tokio::test]
async fn lost_management_connection_restarts_openvpn() {
    let h = start(true, false).await;
    let m = h.accept().await;
    let run_dir = h.paths.run_dir.clone();
    wait_until("fake OpenVPN started", async || {
        fake_pid(&run_dir).is_some()
    })
    .await;
    let first = fake_pid(&run_dir).unwrap();
    drop(m);
    let mut m = h.accept().await;
    assert!(!alive(first));
    wait_until("second start", async || h.starts() == 2).await;
    m.send(&[">INFO:OpenVPN Management Interface Version 5"])
        .await;
    h.stop().await;
}

/// A DISCONNECT right after a CONNECT closes the session that the check of
/// the CONNECT opens: the DB jobs run in the order of the events.
#[tokio::test]
async fn disconnect_after_connect_closes_the_session() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;
    // Hold the DB thread for more than one second, so that both jobs wait in
    // the queue and the CONNECT job runs in a later second than the events.
    h.db.submit("hold the DB thread", |_| {
        std::thread::sleep(Duration::from_millis(1100));
        Ok(())
    });
    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.send(&[">CLIENT:DISCONNECT,0", ">CLIENT:ENV,END"]).await;
    m.expect("client-auth 0 1").await;
    let counts =
        h.db.call(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*), COUNT(*) FILTER (WHERE disconnected_at IS NULL \
                 OR disconnected_at < connected_at) FROM sessions",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(counts, (1, 0), "(sessions, open sessions)");
    h.stop().await;
}

/// A DISCONNECT when the DB queue is full is not lost: the daemon closes
/// the session when the queue has space again.
#[tokio::test]
async fn disconnect_with_a_full_db_queue_closes_the_session() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;
    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.expect("client-auth 0 1").await;

    let (release, wait) = std::sync::mpsc::channel::<()>();
    let blocked =
        h.db.enqueue(move |_| {
            wait.recv()?;
            Ok(())
        })
        .unwrap();
    // The DB thread can take the first job from the queue before it blocks.
    tokio::time::sleep(Duration::from_millis(50)).await;
    while h.db.enqueue(|_| Ok(())).is_ok() {}
    m.send(&[">CLIENT:DISCONNECT,0", ">CLIENT:ENV,END"]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    release.send(()).unwrap();
    db::worker::receive(blocked).await.unwrap();

    wait_until("session closed", async || {
        h.open_sessions().await.is_empty()
    })
    .await;
    h.stop().await;
}

/// If the DB cannot close a session, the daemon tries again. A DISCONNECT
/// without byte counts keeps the last sample, also if it is not stored yet.
#[tokio::test]
async fn failed_session_close_is_done_again() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;
    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.expect("client-auth 0 1").await;
    h.db.call(|c| {
        Ok(c.execute_batch(
            "CREATE TRIGGER fail BEFORE UPDATE OF disconnected_at ON sessions
             BEGIN SELECT RAISE(ABORT, 'boom'); END",
        )?)
    })
    .await
    .unwrap();
    m.send(&[
        ">BYTECOUNT_CLI:0,100,200",
        ">CLIENT:DISCONNECT,0",
        ">CLIENT:ENV,END",
    ])
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.open_sessions().await.len(), 1);
    h.db.call(|c| Ok(c.execute_batch("DROP TRIGGER fail")?))
        .await
        .unwrap();
    wait_until("session closed", async || {
        h.open_sessions().await.is_empty()
    })
    .await;
    let s =
        h.db.call(|c| db::session_by_id(c, 1))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((s.bytes_in, s.bytes_out), (100, 200));
    h.stop().await;
}

/// A stop of OpenVPN stores the byte counts that are not in the DB yet.
#[tokio::test]
async fn restart_stores_the_last_byte_counts() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    let cert = h.cert().await;
    m.client(">CLIENT:CONNECT,0,1", &cert).await;
    m.expect("client-auth 0 1").await;
    // The answer to `hold` shows that the daemon has the byte counts.
    m.send(&[
        ">BYTECOUNT_CLI:0,100,200",
        ">HOLD:Waiting for hold release:0",
    ])
    .await;
    m.expect("data-ciphers AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305")
        .await;
    m.expect("END").await;
    m.expect("hold release").await;
    // A second session: its close with the final counts fails until the stop.
    m.client(">CLIENT:CONNECT,1,1", &cert).await;
    m.expect("client-auth 1 1").await;
    h.db.call(|c| {
        Ok(c.execute_batch(
            "CREATE TABLE fail (n); INSERT INTO fail VALUES (1);
             CREATE TRIGGER fail BEFORE UPDATE OF disconnected_at ON sessions
             WHEN NEW.disconnected_at NOT NULL AND EXISTS (SELECT 1 FROM fail)
             BEGIN SELECT RAISE(ABORT, 'boom'); END",
        )?)
    })
    .await
    .unwrap();
    m.send(&[
        ">CLIENT:DISCONNECT,1",
        ">CLIENT:ENV,bytes_received=10",
        ">CLIENT:ENV,bytes_sent=20",
        ">CLIENT:ENV,END",
    ])
    .await;
    // Shorter than the retry interval.
    tokio::time::sleep(Duration::from_millis(200)).await;
    h.db.call(|c| Ok(c.execute_batch("DELETE FROM fail")?))
        .await
        .unwrap();
    let r = h.request(Request::ServerRestart).await;
    assert!(r.ok, "{r:?}");
    let _m = h.accept().await;
    let s =
        h.db.call(|c| db::session_by_id(c, 2))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((s.bytes_in, s.bytes_out), (10, 20));
    let s =
        h.db.call(|c| db::session_by_id(c, 1))
            .await
            .unwrap()
            .unwrap();
    assert!(s.disconnected_at.is_some());
    assert_eq!((s.bytes_in, s.bytes_out), (100, 200));
    h.stop().await;
}

const CONNECTED: &str = ">STATE:1798016058,CONNECTED,SUCCESS,10.13.20.1,,,0.0.0.0,443";

/// Write socket tables with listeners on 10.13.20.1:53 to `dir`.
fn write_listeners(dir: &Path) {
    let ip = u32::from_ne_bytes([10, 13, 20, 1]);
    std::fs::create_dir_all(dir).unwrap();
    for (table, state) in [("udp", "07"), ("tcp", "0A")] {
        let text = format!("header\n 0: {ip:08X}:0035 00000000:0000 {state} 0:0\n");
        std::fs::write(dir.join(table), text).unwrap();
    }
}

/// If dnsmasq does not listen on the tunnel address after an OpenVPN start,
/// the daemon restarts it one time. If it listens, the daemon does nothing.
#[tokio::test]
async fn dnsmasq_restarts_only_if_it_does_not_listen() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    write_listeners(&h.paths.dnsmasq_service.with_extension("next"));
    assert!(!h.dns_listening().await);
    m.send(&[CONNECTED]).await;
    // A new CONNECTED cancels a check that runs, so wait for its result.
    wait_until("dnsmasq restart", async || h.dns_listening().await).await;
    m.send(&[CONNECTED]).await;
    // Longer than the wait for the listener. The sockets exist now.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(h.svc_calls(), ["-r"]);
    assert!(h.dns_listening().await);
    h.stop().await;
}

/// The check of one OpenVPN run does not restart dnsmasq in the next run.
#[tokio::test]
async fn openvpn_restart_cancels_the_dns_check() {
    let h = start(true, false).await;
    let mut m = h.accept().await;
    m.send(&[CONNECTED, ">HOLD:Waiting for hold release:0"])
        .await;
    // The answer shows that the check runs.
    m.expect("hold release").await;
    assert!(h.request(Request::ServerRestart).await.ok);
    let _m = h.accept().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(h.svc_calls().is_empty(), "{:?}", h.svc_calls());
    h.stop().await;
}

/// A program that hangs does not stop the status: the health check of Docker
/// waits at most 10 s.
#[tokio::test]
async fn status_answers_if_s6_svstat_hangs() {
    let h = start(true, false).await;
    let _m = h.accept().await;
    let status = async || {
        let r = h.request(Request::Status).await;
        serde_json::from_value::<control::StatusInfo>(r.data.unwrap()).unwrap()
    };
    assert_eq!(status().await.dnsmasq, ServiceState::Up);
    std::fs::write(h.paths.dnsmasq_service.with_extension("hang"), "").unwrap();
    let t = Instant::now();
    assert_eq!(status().await.dnsmasq, ServiceState::Unknown);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    h.stop().await;
}

/// At a shutdown, a control request that runs gets its result.
#[tokio::test]
async fn shutdown_waits_for_control_requests() {
    let h = start(true, false).await;
    let _m = h.accept().await;
    h.db.submit("hold the DB thread", |_| {
        std::thread::sleep(Duration::from_millis(500));
        Ok(())
    });
    let (reply, rx) = oneshot::channel();
    let request = Request::ProfileDeactivate { id: 1 };
    h.ctl.send(Incoming { request, reply }).await.unwrap();
    // Let the main loop start the request before the shutdown.
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.stop().await;
    let r = rx.await.unwrap();
    assert!(r.ok, "{r:?}");
}

/// A shutdown during the backoff sends the response of a request that runs to
/// the CLI. The test drops the runtime when the daemon stops, as `tovpn serve`
/// does, and the client has its own thread.
#[test]
fn shutdown_in_backoff_sends_the_response() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (stop, shutdown) = watch::channel(false);
    let (_dir, client) = runtime.block_on(async {
        let (dir, mut daemon, events_rx) = daemon(true);
        let (paths, db) = (daemon.paths.clone(), daemon.db.clone());
        let listener = control::listen(&paths.ctl_sock()).unwrap();
        let (tx, ctl_rx) = mpsc::channel(8);
        let replies = control::serve(listener, tx);
        let client = std::thread::spawn(move || {
            // The first start fails at once, and the backoff is 1 s.
            std::thread::sleep(Duration::from_millis(500));
            assert!(paths.run_dir.join("fake.starts").exists());
            db.submit("hold the DB thread", |_| {
                std::thread::sleep(Duration::from_millis(300));
                Ok(())
            });
            let mut stream = std::os::unix::net::UnixStream::connect(paths.ctl_sock()).unwrap();
            stream
                .write_all(b"{\"profile_deactivate\":{\"id\":1}}\n")
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
            stop.send_replace(true);
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        });
        let inputs = Inputs::new(ctl_rx, events_rx, shutdown);
        daemon.run(inputs, &replies).await.unwrap();
        (dir, client)
    });
    drop(runtime);
    let response = client.join().unwrap();
    assert!(response.contains("\"ok\":true"), "{response:?}");
}

/// If the CRL write after a profile change fails, the next maintenance writes
/// the CRL again.
#[tokio::test]
async fn failed_crl_write_is_done_again() {
    let (_dir, mut daemon, mut events) = daemon(true);
    std::fs::remove_dir(&daemon.paths.crl_dir).unwrap();
    let mut maintenance = async |daemon: &mut Daemon| {
        daemon.start_maintenance();
        let Some(Event::Maintenance(report)) = events.recv().await else {
            panic!("no maintenance result");
        };
        daemon.on_maintenance_done(report);
        report.crl_written
    };
    assert!(!maintenance(&mut daemon).await, "the CRL is not due");

    let change = ctl::run(daemon.ctl_ctx(), Request::ProfileDeactivate { id: 1 }).await;
    let response = daemon.on_ctl_done(change).await;
    assert!(response.error.unwrap().contains("cannot write the CRL"));
    std::fs::create_dir(&daemon.paths.crl_dir).unwrap();
    assert!(maintenance(&mut daemon).await);
    assert!(daemon.paths.crl().exists());
    assert!(!maintenance(&mut daemon).await, "the CRL is written");
}

/// A maintenance result for an earlier OpenVPN run does not restart OpenVPN.
#[tokio::test]
async fn maintenance_restart_applies_only_to_the_examined_run() {
    let (_dir, mut daemon, _events) = daemon(true);
    let report = |checked| maint::Report {
        restart: true,
        checked_server_not_after: Some(checked),
        ..maint::Report::default()
    };
    // OpenVPN is stopped.
    daemon.maint_running = true;
    assert!(!daemon.on_maintenance_done(report(2_000)));
    assert!(!daemon.maint_running);

    let mut run = daemon.launch().await.unwrap();
    run.server_not_after = 2_000;
    daemon.run = Some(run);
    assert!(!daemon.on_maintenance_done(report(1_000)));
    assert!(daemon.on_maintenance_done(report(2_000)));
}
