//! The `tovpn serve` daemon.

use std::collections::HashMap;
use std::os::fd::FromRawFd;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{debug, error, info, trace, warn};

use crate::control::{self, Incoming, Request, Response};
use crate::db::{self, Session};
use crate::error::{fatal, is_fatal};
use crate::mgmt::{self, ClientEvent, ClientEventKind, Message};
use crate::openvpn::{self, DcoState};
use crate::paths::Paths;
use crate::profiles::{self, Db, lock};
use crate::{dnsmasq, fsutil, logging, pki, render, settings};

/// Daemon options.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// s6 readiness file descriptor.
    pub notify_fd: Option<i32>,
}

const MGMT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
/// OpenVPN needs about 2 s to stop (`explicit-exit-notify 1`). SIGKILL after
/// this time, so that the daemon stops before the s6 `timeout-kill` (10 s).
const STOP_TIMEOUT: Duration = Duration::from_secs(6);
const STABLE_RUN: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const DAY: Duration = Duration::from_secs(86_400);
const DCO_MAX_FAILURES: u32 = 3;
const SESSION_HISTORY_SECS: i64 = 30 * 86_400;
const RUN_ID_KEY: &str = "run_id";

/// Run the daemon until SIGTERM or SIGINT.
pub async fn run(opts: Options, log: logging::Handle) -> Result<()> {
    fsutil::set_umask(0o077);
    run_with(Paths::from_env(), opts, log, openvpn::OPENVPN_BIN).await
}

/// Stop an orphaned OpenVPN and delete the key files. The s6 `finish` script runs this.
pub fn cleanup(paths: &Paths) -> Result<()> {
    openvpn::kill_orphan(&paths.pid_file())?;
    remove_key_files(paths);
    Ok(())
}

async fn run_with(paths: Paths, opts: Options, log: logging::Handle, bin: &str) -> Result<()> {
    info!(version = crate::version(), "starting");
    check_run_dir(&paths)?;
    fsutil::ensure_dir(&paths.crl_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    fsutil::ensure_dir(&paths.dnsmasq_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    // A new DB asks ifconfig.me for the public address, so do not block the runtime.
    let db_path = paths.db();
    let conn = tokio::task::spawn_blocking(move || db::open(&db_path))
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
        .map_err(|e| fatal(format!("cannot open the DB: {e:#}")))?;
    let level = db::get_setting(&conn, settings::LOG_LEVEL)?;
    if let Err(e) = log.set_level(&level) {
        warn!("{e:#}");
    }
    let db: Db = Arc::new(Mutex::new(conn));

    init_pki(&db, &paths, bin).await?;
    renew_server_cert(&*lock(&db)?)?;
    profiles::rebuild_crl(&*lock(&db)?, &paths).context("cannot write the CRL")?;
    let upstreams = db::get_setting(&*lock(&db)?, settings::DNS_UPSTREAMS)?;
    dnsmasq::write_servers(&paths, &upstreams).context("cannot write the dnsmasq servers file")?;
    notify_ready(opts.notify_fd);

    let (ctl_tx, ctl_rx) = mpsc::channel(32);
    control::serve(control::listen(&paths.ctl_sock())?, ctl_tx);

    let mut daemon = Daemon {
        paths,
        db,
        log,
        bin: bin.to_string(),
        run_id: 0,
        mgmt: None,
        child: None,
        dco: DcoState::default(),
        dco_failures: 0,
        disable_dco: false,
        running_server_not_after: None,
        last_crl: Instant::now(),
        crl_failed: false,
        last_purge: Instant::now() - DAY,
    };
    let result = daemon.main_loop(ctl_rx).await;
    let _ = fsutil::remove_if_exists(&daemon.paths.ctl_sock());
    info!("stopped");
    result
}

fn check_run_dir(paths: &Paths) -> Result<()> {
    let dir = &paths.run_dir;
    if !dir.is_dir() {
        return Err(fatal(format!(
            "{} does not exist; mount a tmpfs there",
            dir.display()
        )));
    }
    match fsutil::is_tmpfs(dir) {
        Ok(true) => {}
        Ok(false) => {
            return Err(fatal(format!(
                "{} is not a tmpfs; mount a tmpfs there so that keys stay in RAM",
                dir.display()
            )));
        }
        Err(e) => return Err(fatal(format!("{e:#}"))),
    }
    fsutil::ensure_dir(dir, 0o700).map_err(|e| fatal(format!("{e:#}")))
}

async fn init_pki(db: &Db, paths: &Paths, bin: &str) -> Result<()> {
    if db::pki_get(&*lock(db)?)?.is_some() {
        return Ok(());
    }
    info!("empty DB: making the CA, the server certificate and the tls-crypt-v2 server key");
    let ca = pki::generate_ca()?;
    let srv = pki::issue_server(&ca.cert_pem, &ca.key_pem)?;
    let tc2 = pki::genkey_tls_crypt_v2_server(bin, &paths.run_dir).await?;
    db::pki_insert(
        &*lock(db)?,
        &db::PkiRow {
            ca_cert: ca.cert_pem,
            ca_key: ca.key_pem,
            server_cert: srv.cert_pem,
            server_key: srv.key_pem,
            server_not_after: srv.not_after,
            tls_crypt_v2_server_key: tc2,
            crl_number: 0,
        },
    )
    .map_err(|e| fatal(format!("cannot store the PKI: {e:#}")))
}

/// Make a new server certificate if the current one expires in 30 days or less.
/// Return true if a new certificate was made.
fn renew_server_cert(conn: &Connection) -> Result<bool> {
    let row = db::pki_get(conn)?.context("the PKI is not initialized")?;
    if row.server_not_after - crate::now() > pki::SERVER_RENEW_DAYS * 86_400 {
        return Ok(false);
    }
    let srv = pki::issue_server(&row.ca_cert, &row.ca_key)?;
    db::pki_update_server(conn, &srv.cert_pem, &srv.key_pem, srv.not_after)?;
    info!("made a new server certificate; it applies at the next OpenVPN start");
    Ok(true)
}

fn notify_ready(fd: Option<i32>) {
    let Some(fd) = fd else { return };
    // SAFETY: fcntl with F_GETFD only reads the descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        warn!(fd, "readiness file descriptor is not open");
        return;
    }
    // SAFETY: s6 gives this descriptor to the daemon, and nothing else uses it.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    if let Err(e) = std::io::Write::write_all(&mut file, b"\n") {
        warn!("cannot write to the readiness file descriptor: {e}");
    }
}

fn remove_key_files(paths: &Paths) {
    for p in [
        paths.server_key(),
        paths.tls_crypt_v2_server_key(),
        paths.server_cert(),
        paths.ca_cert(),
        paths.server_conf(),
        paths.pid_file(),
    ] {
        if let Err(e) = fsutil::remove_if_exists(&p) {
            warn!("{e:#}");
        }
    }
}

async fn apply_nft() -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run nft")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(render::nft_ruleset().as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Result of the certificate check for a client.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow {
        profile_id: i64,
        profile_name: String,
        serial: String,
    },
    Deny(String),
}

/// Check the client certificate from the management environment against the DB.
pub fn auth_decision(
    conn: &Connection,
    env: &HashMap<String, String>,
    now: i64,
) -> Result<Decision> {
    let get = |k: &str| env.get(k).map(String::as_str).unwrap_or("");
    let serial = pki::normalize_hex(get("tls_serial_hex_0"));
    let fp = pki::normalize_fingerprint(get("tls_digest_sha256_0"));
    if get("tls_serial_hex_0").is_empty() && fp.is_empty() {
        return Ok(Decision::Deny("no client certificate".into()));
    }
    let Some(cert) = db::cert_lookup(conn, &serial, &fp)? else {
        return Ok(Decision::Deny("unknown certificate".into()));
    };
    if cert.status != "active" {
        return Ok(Decision::Deny(format!("certificate is {}", cert.status)));
    }
    if cert.not_after <= now {
        return Ok(Decision::Deny("certificate has expired".into()));
    }
    let Some(profile) = db::profile_by_id(conn, cert.profile_id)? else {
        return Ok(Decision::Deny("unknown profile".into()));
    };
    if profile.status != "active" {
        return Ok(Decision::Deny(format!("profile is {}", profile.status)));
    }
    if profile.expires_at <= now {
        return Ok(Decision::Deny("profile has expired".into()));
    }
    let cn = get("common_name");
    if !cn.is_empty() && cn != profile.id.to_string() {
        return Ok(Decision::Deny(
            "common name does not match the profile".into(),
        ));
    }
    Ok(Decision::Allow {
        profile_id: profile.id,
        profile_name: profile.name,
        serial: cert.serial,
    })
}

enum Check {
    Done(Decision),
    /// The DB did not answer in time, or failed.
    Unavailable(String),
}

enum Exit {
    ChildExited(String),
    MgmtLost,
    Restart,
    Shutdown,
}

struct Daemon {
    paths: Paths,
    db: Db,
    log: logging::Handle,
    bin: String,
    run_id: i64,
    mgmt: Option<mgmt::Connection>,
    child: Option<openvpn::Child>,
    dco: DcoState,
    dco_failures: u32,
    disable_dco: bool,
    /// Expiry of the server certificate that the running OpenVPN uses.
    running_server_not_after: Option<i64>,
    last_crl: Instant,
    /// True if the last CRL write after a profile change failed. The hourly
    /// maintenance then writes the CRL again.
    crl_failed: bool,
    last_purge: Instant,
}

impl Daemon {
    async fn main_loop(&mut self, mut ctl_rx: mpsc::Receiver<Incoming>) -> Result<()> {
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut maint = tokio::time::interval(Duration::from_secs(3600));
        maint.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        maint.tick().await;
        let mut backoff = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            let exit = match self.start_openvpn().await {
                Ok((mgmt_rx, dco_rx)) => {
                    self.supervise(
                        mgmt_rx,
                        dco_rx,
                        &mut ctl_rx,
                        &mut sigterm,
                        &mut sigint,
                        &mut maint,
                    )
                    .await
                }
                Err(e) if is_fatal(&e) => {
                    self.stop_openvpn(false).await;
                    return Err(e);
                }
                Err(e) => {
                    error!("cannot start OpenVPN: {e:#}");
                    Exit::ChildExited("start failed".into())
                }
            };
            match exit {
                Exit::Shutdown => {
                    info!("stopping");
                    self.stop_openvpn(true).await;
                    return Ok(());
                }
                Exit::Restart => {
                    info!("restarting OpenVPN");
                    self.stop_openvpn(true).await;
                    backoff = Duration::from_secs(1);
                    continue;
                }
                Exit::MgmtLost => {
                    warn!("lost the management connection; restarting OpenVPN");
                    self.stop_openvpn(false).await;
                }
                Exit::ChildExited(status) => {
                    warn!(%status, "OpenVPN stopped");
                    self.count_dco_failure();
                    self.stop_openvpn(false).await;
                }
            }
            if started.elapsed() >= STABLE_RUN {
                backoff = Duration::from_secs(1);
            }
            info!(
                seconds = backoff.as_secs(),
                "waiting before the next OpenVPN start"
            );
            if self
                .wait(backoff, &mut ctl_rx, &mut sigterm, &mut sigint)
                .await
            {
                info!("stopping");
                return Ok(());
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Wait, but answer control requests. Return true on SIGTERM or SIGINT.
    async fn wait(
        &mut self,
        delay: Duration,
        ctl_rx: &mut mpsc::Receiver<Incoming>,
        sigterm: &mut Signal,
        sigint: &mut Signal,
    ) -> bool {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => return false,
                Some(inc) = ctl_rx.recv() => {
                    if self.on_ctl(inc).await {
                        return false;
                    }
                }
                _ = sigterm.recv() => return true,
                _ = sigint.recv() => return true,
            }
        }
    }

    fn count_dco_failure(&mut self) {
        let Some(child) = self.child.as_ref() else {
            return;
        };
        if self.disable_dco || !openvpn::has_dco_error(&child.recent_lines()) {
            return;
        }
        self.dco_failures += 1;
        warn!(
            failures = self.dco_failures,
            "OpenVPN stopped with a DCO error"
        );
        if self.dco_failures >= DCO_MAX_FAILURES {
            self.disable_dco = true;
            warn!(
                "turning off DCO after {DCO_MAX_FAILURES} failures; run `tovpn server restart` to try again"
            );
        }
    }

    async fn start_openvpn(
        &mut self,
    ) -> Result<(mpsc::Receiver<Message>, mpsc::Receiver<DcoState>)> {
        let pid_file = self.paths.pid_file();
        tokio::task::spawn_blocking(move || openvpn::kill_orphan(&pid_file)).await??;

        let row = db::pki_get(&*lock(&self.db)?)?.context("the PKI is not initialized")?;
        let p = &self.paths;
        fsutil::atomic_write(&p.ca_cert(), row.ca_cert.as_bytes(), 0o600)?;
        fsutil::atomic_write(&p.server_cert(), row.server_cert.as_bytes(), 0o600)?;
        fsutil::atomic_write(&p.server_key(), row.server_key.as_bytes(), 0o600)?;
        fsutil::atomic_write(
            &p.tls_crypt_v2_server_key(),
            row.tls_crypt_v2_server_key.as_bytes(),
            0o600,
        )?;
        let conf = render::server_conf(p, self.disable_dco);
        fsutil::atomic_write(&p.server_conf(), conf.as_bytes(), 0o600)?;

        openvpn::delete_iface(crate::TUN_DEV).await?;
        apply_nft()
            .await
            .map_err(|e| fatal(format!("cannot load the nftables rules: {e:#}")))?;

        {
            let conn = lock(&self.db)?;
            self.run_id = db::next_counter(&conn, RUN_ID_KEY)?;
            let closed = db::sessions_close_all(&conn, crate::now())?;
            if closed > 0 {
                debug!(closed, "closed sessions of the previous OpenVPN run");
            }
        }

        info!(
            run_id = self.run_id,
            dco_allowed = !self.disable_dco,
            "starting OpenVPN"
        );
        let child = openvpn::spawn(&self.bin, &self.paths.server_conf())?;
        let recent = child.recent.clone();
        self.child = Some(child);
        let (mut conn, rx) =
            mgmt::Connection::connect(&self.paths.mgmt_sock(), MGMT_CONNECT_TIMEOUT).await?;
        conn.send("bytecount 60").await?;
        conn.send("hold release").await?;
        self.mgmt = Some(conn);
        self.running_server_not_after = Some(row.server_not_after);

        let (dco_tx, dco_rx) = mpsc::channel(1);
        let disabled = self.disable_dco;
        tokio::spawn(async move {
            let state = openvpn::detect_dco(crate::TUN_DEV, recent, disabled).await;
            let _ = dco_tx.send(state).await;
        });
        Ok((rx, dco_rx))
    }

    async fn supervise(
        &mut self,
        mut mgmt_rx: mpsc::Receiver<Message>,
        mut dco_rx: mpsc::Receiver<DcoState>,
        ctl_rx: &mut mpsc::Receiver<Incoming>,
        sigterm: &mut Signal,
        sigint: &mut Signal,
        maint: &mut tokio::time::Interval,
    ) -> Exit {
        let Some(mut exited) = self.child.as_ref().map(|c| c.exited.clone()) else {
            return Exit::ChildExited("not started".into());
        };
        loop {
            tokio::select! {
                msg = mgmt_rx.recv() => match msg {
                    Some(m) => self.on_mgmt(m).await,
                    None => {
                        // The socket also closes when OpenVPN stops. Prefer that reason.
                        if let Some(mut ex) = self.child.as_ref().map(|c| c.exited.clone())
                            && tokio::time::timeout(
                                Duration::from_millis(500),
                                ex.wait_for(Option::is_some),
                            )
                            .await
                            .is_ok()
                        {
                            let status = ex.borrow().clone().unwrap_or_default();
                            return Exit::ChildExited(status);
                        }
                        return Exit::MgmtLost;
                    }
                },
                r = exited.wait_for(Option::is_some) => {
                    let status = r.ok().and_then(|s| s.clone()).unwrap_or_default();
                    return Exit::ChildExited(status);
                }
                Some(inc) = ctl_rx.recv() => {
                    if self.on_ctl(inc).await {
                        return Exit::Restart;
                    }
                }
                Some(state) = dco_rx.recv() => {
                    info!(active = state.active, reason = %state.reason, "DCO state");
                    self.dco = state;
                }
                _ = maint.tick() => {
                    if self.maintenance().await {
                        return Exit::Restart;
                    }
                }
                _ = sigterm.recv() => return Exit::Shutdown,
                _ = sigint.recv() => return Exit::Shutdown,
            }
        }
    }

    async fn stop_openvpn(&mut self, graceful: bool) {
        if let Some(mut child) = self.child.take()
            && !child.has_exited()
        {
            {
                let mut asked = false;
                if graceful && let Some(m) = self.mgmt.as_mut() {
                    asked = m.send("signal SIGTERM").await.is_ok();
                }
                if !asked {
                    child.signal(libc::SIGTERM);
                }
                if !child.wait_exit(STOP_TIMEOUT).await {
                    warn!("OpenVPN did not stop in time; sending SIGKILL");
                    child.signal(libc::SIGKILL);
                    child.wait_exit(Duration::from_secs(2)).await;
                }
            }
        }
        self.mgmt = None;
        self.dco = DcoState::default();
        remove_key_files(&self.paths);
        match lock(&self.db).and_then(|c| db::sessions_close_all(&c, crate::now())) {
            Ok(0) => {}
            Ok(n) => debug!(closed = n, "closed the sessions of the stopped OpenVPN"),
            Err(e) => warn!("cannot close the sessions: {e:#}"),
        }
    }

    async fn send(&mut self, cmd: &str) {
        match self.mgmt.as_mut() {
            Some(m) => {
                if let Err(e) = m.send(cmd).await {
                    warn!("cannot send a management command: {e:#}");
                }
            }
            None => debug!("no management connection; command not sent"),
        }
    }

    async fn on_mgmt(&mut self, msg: Message) {
        match msg {
            Message::Client(ev) => match ev.kind {
                ClientEventKind::Connect => self.on_connect(ev).await,
                ClientEventKind::Reauth => self.on_reauth(ev).await,
                ClientEventKind::Established => self.on_established(&ev),
                ClientEventKind::Disconnect => self.on_disconnect(&ev),
            },
            Message::ByteCount {
                cid,
                bytes_in,
                bytes_out,
            } => {
                if let Err(e) = lock(&self.db)
                    .and_then(|c| db::session_bytes(&c, self.run_id, cid, bytes_in, bytes_out))
                {
                    warn!("cannot store byte counts: {e:#}");
                }
            }
            Message::Hold(_) => self.send("hold release").await,
            Message::Error(e) => warn!("management error: {e}"),
            Message::Success(s) => trace!("management: {s}"),
            Message::Info(s) | Message::Other(s) => trace!("management: {s}"),
        }
    }

    async fn check(&self, ev: &ClientEvent) -> Check {
        let db = self.db.clone();
        let env = ev.env.clone();
        let task = tokio::task::spawn_blocking(move || {
            let conn = lock(&db)?;
            auth_decision(&conn, &env, crate::now())
        });
        match tokio::time::timeout(AUTH_TIMEOUT, task).await {
            Err(_) => Check::Unavailable("database timeout".into()),
            Ok(Err(e)) => Check::Unavailable(format!("internal error: {e}")),
            Ok(Ok(Err(e))) => Check::Unavailable(format!("database error: {e:#}")),
            Ok(Ok(Ok(d))) => Check::Done(d),
        }
    }

    async fn on_connect(&mut self, ev: ClientEvent) {
        let kid = ev.kid.unwrap_or(0);
        let real = addr(&ev, "untrusted_ip", "untrusted_port");
        match self.check(&ev).await {
            Check::Done(Decision::Allow {
                profile_id,
                profile_name,
                serial,
            }) => {
                let stored = lock(&self.db).and_then(|c| {
                    db::session_open(
                        &c,
                        self.run_id,
                        ev.cid,
                        profile_id,
                        &serial,
                        real.as_deref(),
                        crate::now(),
                    )
                });
                if let Err(e) = stored {
                    warn!("cannot store the session: {e:#}");
                    self.send(&mgmt::cmd_client_deny(ev.cid, kid, "database error", true))
                        .await;
                    return;
                }
                self.send(&mgmt::cmd_client_auth(ev.cid, kid)).await;
                info!(
                    profile = %profile_name,
                    real = real.as_deref().unwrap_or("-"),
                    cid = ev.cid,
                    "client connected"
                );
            }
            Check::Done(Decision::Deny(reason)) => {
                info!(real = real.as_deref().unwrap_or("-"), %reason, "client denied");
                self.send(&mgmt::cmd_client_deny(ev.cid, kid, &reason, false))
                    .await;
            }
            Check::Unavailable(reason) => {
                warn!(%reason, "client denied for a short time");
                self.send(&mgmt::cmd_client_deny(ev.cid, kid, &reason, true))
                    .await;
            }
        }
    }

    async fn on_reauth(&mut self, ev: ClientEvent) {
        let kid = ev.kid.unwrap_or(0);
        match self.check(&ev).await {
            Check::Done(Decision::Allow { .. }) => {
                self.send(&mgmt::cmd_client_auth(ev.cid, kid)).await;
            }
            Check::Done(Decision::Deny(reason)) => {
                info!(cid = ev.cid, %reason, "client denied at re-authentication");
                self.send(&mgmt::cmd_client_deny(ev.cid, kid, &reason, false))
                    .await;
                self.send(&mgmt::cmd_client_kill(ev.cid, true)).await;
            }
            Check::Unavailable(reason) => {
                // The session was authorized before. Keep it.
                warn!(cid = ev.cid, %reason, "cannot check the client at re-authentication; keeping the session");
                self.send(&mgmt::cmd_client_auth(ev.cid, kid)).await;
            }
        }
    }

    fn on_established(&self, ev: &ClientEvent) {
        let vpn_ip = ev.env("ifconfig_pool_remote_ip");
        let real = addr(ev, "trusted_ip", "trusted_port");
        let r = lock(&self.db).and_then(|c| {
            db::session_established(&c, self.run_id, ev.cid, vpn_ip, real.as_deref())
        });
        if let Err(e) = r {
            warn!("cannot update the session: {e:#}");
        }
        debug!(
            cid = ev.cid,
            vpn_ip = vpn_ip.unwrap_or("-"),
            "client established"
        );
    }

    fn on_disconnect(&self, ev: &ClientEvent) {
        let bytes = match (
            ev.env("bytes_received").and_then(|v| v.parse().ok()),
            ev.env("bytes_sent").and_then(|v| v.parse().ok()),
        ) {
            (Some(i), Some(o)) => Some((i, o)),
            _ => None,
        };
        match lock(&self.db)
            .and_then(|c| db::session_close(&c, self.run_id, ev.cid, crate::now(), bytes))
        {
            Ok(true) => info!(cid = ev.cid, "client disconnected"),
            Ok(false) => debug!(cid = ev.cid, "disconnect of a client without a session"),
            Err(e) => warn!("cannot close the session: {e:#}"),
        }
    }

    /// Send `client-kill` to the sessions of the current OpenVPN run. Return their number.
    async fn kill_sessions(&mut self, sessions: Vec<Session>, halt: bool) -> usize {
        let mut n = 0;
        for s in sessions {
            if s.run_id == self.run_id {
                self.send(&mgmt::cmd_client_kill(s.mgmt_cid, halt)).await;
                n += 1;
            }
        }
        n
    }

    /// Answer a control request. Return true if OpenVPN must restart.
    async fn on_ctl(&mut self, inc: Incoming) -> bool {
        debug!(request = ?inc.request, "control request");
        let restart = matches!(inc.request, Request::ServerRestart);
        let response = match self.handle(inc.request).await {
            Ok(r) => r,
            Err(e) => Response::err(format!("{e:#}")),
        };
        let _ = inc.reply.send(response);
        restart
    }

    async fn handle(&mut self, req: Request) -> Result<Response> {
        Ok(match req {
            Request::Status => Response::ok(self.status().await?),
            Request::ServerRestart => {
                self.disable_dco = false;
                self.dco_failures = 0;
                Response::ok(json!({"restarting": true}))
            }
            Request::SettingChanged(key) => {
                self.setting_changed(&key).await?;
                Response::ok(json!({"key": key}))
            }
            Request::ProfileAdd {
                name,
                expires_days,
                cipher,
                note,
            } => {
                let req = profiles::AddRequest {
                    name,
                    days: expires_days,
                    cipher,
                    note,
                };
                let p = profiles::add(&self.db, &self.paths, &self.bin, &req).await?;
                info!(id = p.id, profile = %p.name, cipher = %p.data_cipher, "profile added");
                Response::ok(&p)
            }
            Request::ProfileRenew { id } => {
                let (p, old) = profiles::renew(&self.db, &self.paths, &self.bin, id).await?;
                info!(id, profile = %p.name, "profile renewed");
                let n = self
                    .after_crl_change(|conn| {
                        let mut out = Vec::new();
                        for serial in &old {
                            out.extend(db::sessions_open(conn, None, Some(serial))?);
                        }
                        Ok(out)
                    })
                    .await?;
                Response::ok(json!({"profile": p, "disconnected": n}))
            }
            Request::ProfileDeactivate { id } => {
                let p = profiles::deactivate(&*lock(&self.db)?, id)?;
                info!(id, profile = %p.name, "profile deactivated");
                let n = self
                    .after_crl_change(|conn| db::sessions_open(conn, Some(id), None))
                    .await?;
                Response::ok(json!({"profile": p, "disconnected": n}))
            }
            Request::ProfileActivate { id } => {
                let p = profiles::activate(&*lock(&self.db)?, id)?;
                info!(id, profile = %p.name, "profile activated");
                self.after_crl_change(|_| Ok(Vec::new())).await?;
                Response::ok(json!({"profile": p, "disconnected": 0}))
            }
            Request::ProfileDelete { id } => {
                let p = profiles::delete(&*lock(&self.db)?, id)?;
                info!(id, profile = %p.name, "profile deleted");
                self.after_crl_change(|_| Ok(Vec::new())).await?;
                Response::ok(json!({"profile": p, "disconnected": 0}))
            }
            Request::SessionList { profile } => {
                let conn = lock(&self.db)?;
                if let Some(id) = profile {
                    profiles::get(&conn, id)?;
                }
                Response::ok(db::sessions_open(&conn, profile, None)?)
            }
            Request::SessionKill { id } => {
                let s = db::session_by_id(&*lock(&self.db)?, id)?
                    .with_context(|| format!("no session {id}"))?;
                if s.disconnected_at.is_some() || s.run_id != self.run_id {
                    bail!("session {id} is not active");
                }
                self.send(&mgmt::cmd_client_kill(s.mgmt_cid, false)).await;
                info!(session = id, profile = %s.profile_name, "session kicked");
                Response::ok(json!({"killed": id}))
            }
        })
    }

    /// After a DB change that changes the CRL: write the CRL, then disconnect
    /// the affected sessions with HALT. Return the number of disconnected sessions.
    ///
    /// The sessions are disconnected also if the CRL write fails, because the
    /// DB change is committed and the client-auth check uses the DB.
    async fn after_crl_change(
        &mut self,
        sessions: impl FnOnce(&Connection) -> Result<Vec<Session>>,
    ) -> Result<usize> {
        let (crl, list) = {
            let conn = lock(&self.db)?;
            let crl = profiles::rebuild_crl(&conn, &self.paths);
            match &crl {
                Ok(()) => {
                    self.last_crl = Instant::now();
                    self.crl_failed = false;
                }
                Err(e) => {
                    error!("cannot write the CRL: {e:#}; the daemon tries again in one hour");
                    self.crl_failed = true;
                }
            }
            (crl, sessions(&conn)?)
        };
        let n = self.kill_sessions(list, true).await;
        crl.with_context(|| {
            format!(
                "the change is saved and {n} session(s) are disconnected, but the daemon \
                 cannot write the CRL. It tries again in one hour"
            )
        })?;
        Ok(n)
    }

    async fn setting_changed(&mut self, key: &str) -> Result<()> {
        match key {
            settings::LOG_LEVEL => {
                let level = db::get_setting(&*lock(&self.db)?, key)?;
                self.log.set_level(&level)?;
                info!(%level, "log level changed");
            }
            settings::DNS_UPSTREAMS => {
                let upstreams = db::get_setting(&*lock(&self.db)?, key)?;
                dnsmasq::write_servers(&self.paths, &upstreams)?;
                dnsmasq::reload(&self.paths.dnsmasq_service).await?;
                info!(%upstreams, "DNS upstream servers changed");
            }
            k if settings::find(k).is_some() => {
                debug!(key = k, "setting applies at the next profile export");
            }
            _ => bail!("unknown setting '{key}'"),
        }
        Ok(())
    }

    async fn status(&self) -> Result<serde_json::Value> {
        let (pki_row, sessions, public_host) = {
            let conn = lock(&self.db)?;
            (
                db::pki_get(&conn)?.context("the PKI is not initialized")?,
                db::sessions_open(&conn, None, None)?.len(),
                db::get_setting(&conn, settings::PUBLIC_HOST)?,
            )
        };
        let openvpn_running =
            self.mgmt.is_some() && self.child.as_ref().is_some_and(|c| !c.has_exited());
        let dnsmasq_state = dnsmasq::state(&self.paths.dnsmasq_service).await;
        Ok(json!({
            "version": crate::version(),
            "openvpn": if openvpn_running { "running" } else { "stopped" },
            "dco": self.dco,
            "dnsmasq": dnsmasq_state,
            "sessions": sessions,
            "server_cert_not_after": pki_row.server_not_after,
            "ca_not_after": pki::cert_not_after(&pki_row.ca_cert)?,
            "public_host": public_host,
            "healthy": openvpn_running && dnsmasq_state == "up",
        }))
    }

    /// Hourly jobs. Return true if OpenVPN must restart.
    async fn maintenance(&mut self) -> bool {
        match self.maintenance_inner() {
            Ok(restart) => restart,
            Err(e) => {
                error!("maintenance failed: {e:#}");
                false
            }
        }
    }

    fn maintenance_inner(&mut self) -> Result<bool> {
        let conn = lock(&self.db)?;
        let now = crate::now();
        if self.crl_failed || self.last_crl.elapsed() >= DAY {
            profiles::rebuild_crl(&conn, &self.paths)?;
            self.last_crl = Instant::now();
            self.crl_failed = false;
            debug!("signed a new CRL");
        }
        if self.last_purge.elapsed() >= DAY {
            let n = db::sessions_purge(&conn, now - SESSION_HISTORY_SECS)?;
            self.last_purge = Instant::now();
            debug!(deleted = n, "deleted old sessions");
        }
        renew_server_cert(&conn)?;
        let row = db::pki_get(&conn)?.context("the PKI is not initialized")?;
        if let Some(running) = self.running_server_not_after
            && running - now <= pki::SERVER_FORCE_RESTART_DAYS * 86_400
            && row.server_not_after > running
        {
            warn!(
                "the server certificate of OpenVPN expires soon; restarting OpenVPN to use the new one"
            );
            return Ok(true);
        }
        Ok(false)
    }
}

fn addr(ev: &ClientEvent, ip: &str, port: &str) -> Option<String> {
    let ip = ev.env(ip)?;
    Some(match ev.env(port) {
        Some(p) => format!("{ip}:{p}"),
        None => ip.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::CertRow;
    use crate::profiles::tests::{add_req, test_keys};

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
        let deny = |e: &HashMap<String, String>, at: i64| match auth_decision(&conn, e, at).unwrap()
        {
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
        let (_, old) = profiles::renew_with_key(&conn, &test_keys(), 1, "T2").unwrap();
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
    fn server_cert_renewal_is_due_only_near_expiry() {
        let conn = db::open_in_memory().unwrap();
        let ca = pki::generate_ca().unwrap();
        let srv = pki::issue_server(&ca.cert_pem, &ca.key_pem).unwrap();
        db::pki_insert(
            &conn,
            &db::PkiRow {
                ca_cert: ca.cert_pem,
                ca_key: ca.key_pem,
                server_cert: srv.cert_pem,
                server_key: srv.key_pem,
                server_not_after: srv.not_after,
                tls_crypt_v2_server_key: zeroize::Zeroizing::new("T".into()),
                crl_number: 0,
            },
        )
        .unwrap();
        assert!(!renew_server_cert(&conn).unwrap());
        conn.execute(
            "UPDATE pki SET server_not_after = ?1",
            [crate::now() + 10 * 86_400],
        )
        .unwrap();
        assert!(renew_server_cert(&conn).unwrap());
        let row = db::pki_get(&conn).unwrap().unwrap();
        assert!(row.server_not_after > crate::now() + 1000 * 86_400);
    }
}
