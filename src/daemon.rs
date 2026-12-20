//! The `tovpn serve` daemon.
//!
//! The main loop starts and supervises OpenVPN, and handles the management
//! events, the control requests and the maintenance. It does not wait for the
//! DB: the DB thread ([`DbWorker`]) runs the DB jobs, and the tasks that wait
//! for them send an [`Event`] back to the main loop.

mod auth;
mod clients;
mod ctl;
mod maint;

use std::os::fd::FromRawFd;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, error, info, trace, warn};

pub use auth::{Decision, auth_decision, connect_decision};

use crate::control::{self, Incoming, Response};
use crate::db::{self, DbWorker};
use crate::error::{fatal, is_fatal};
use crate::mgmt::{self, ClientEventKind, Message};
use crate::openvpn::{self, DcoState};
use crate::orphan;
use crate::paths::Paths;
use crate::settings::{Mtu, Subnet};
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
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(crate::SECS_PER_DAY.unsigned_abs());
const DCO_MAX_FAILURES: u32 = 3;
/// At a shutdown, wait this long for the control requests that run.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// At an OpenVPN stop, wait this long for the DB to close the sessions.
const CLOSE_SESSIONS_TIMEOUT: Duration = Duration::from_secs(1);
const RUN_ID_KEY: &str = "run_id";
/// Try again the session closes that did not fit in the DB queue at this interval.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// External programs that the daemon runs. Tests use other programs.
#[derive(Debug, Clone)]
struct Tools {
    openvpn: String,
    nft: String,
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            openvpn: openvpn::OPENVPN_BIN.to_string(),
            nft: "nft".to_string(),
        }
    }
}

/// Run the daemon until SIGTERM or SIGINT.
pub async fn run(opts: Options, log: logging::Handle) -> Result<()> {
    fsutil::set_umask(0o077);
    run_with(Paths::from_env(), opts, log, Tools::default()).await
}

/// Stop an orphaned OpenVPN and delete the key files. The s6 `finish` script runs this.
pub fn cleanup(paths: &Paths) -> Result<()> {
    orphan::kill_orphan(&paths.pid_file())?;
    remove_key_files(paths);
    Ok(())
}

async fn run_with(paths: Paths, opts: Options, log: logging::Handle, tools: Tools) -> Result<()> {
    info!(version = crate::version(), "starting");
    check_run_dir(&paths)?;
    fsutil::ensure_dir(&paths.crl_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    fsutil::ensure_dir(&paths.dnsmasq_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    let seeds =
        settings::seeds_from(|name| std::env::var(name).ok()).map_err(|e| fatal(format!("{e}")))?;
    let seed_names: Vec<String> = seeds.iter().map(|(k, _)| settings::env_name(k)).collect();
    // A new DB asks ifconfig.me for the public address, so do not block the runtime.
    let db_path = paths.db();
    let opened = tokio::task::spawn_blocking(move || db::open(&db_path, &seeds))
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
        .map_err(|e| fatal(format!("cannot open the DB: {e:#}")))?;
    if opened.created && !seed_names.is_empty() {
        info!(variables = %seed_names.join(","), "new DB: used the settings from the environment");
    } else if !seed_names.is_empty() {
        info!(
            variables = %seed_names.join(","),
            "the DB exists, so the settings from the environment are not used; use `tovpn config set`"
        );
    }
    let db = DbWorker::start(opened.conn).map_err(|e| fatal(format!("{e:#}")))?;
    let level = db.call(|c| db::get_setting(c, settings::LOG_LEVEL)).await?;
    if let Err(e) = log.set_level(&level) {
        warn!("{e:#}");
    }

    init_pki(&db, &paths, &tools.openvpn).await?;
    let p = paths.clone();
    let upstreams = db
        .call(move |c| {
            maint::renew_server_cert(c)?;
            crate::profiles::rebuild_crl(c, &p).context("cannot write the CRL")?;
            db::get_setting(c, settings::DNS_UPSTREAMS)
        })
        .await?;
    dnsmasq::write_servers(&paths, &upstreams).context("cannot write the dnsmasq servers file")?;
    // Tell s6 that the daemon is ready only after the control socket exists.
    let listener = control::listen(&paths.ctl_sock())?;
    notify_ready(opts.notify_fd);

    let (ctl_tx, ctl_rx) = mpsc::channel(32);
    control::serve(listener, ctl_tx);
    let shutdown = shutdown_on_signal()?;
    let (mut daemon, events_rx) = Daemon::new(paths, db, log, tools);
    let result = daemon
        .main_loop(Inputs::new(ctl_rx, events_rx, shutdown))
        .await;
    if let Err(e) = fsutil::remove_if_exists(&daemon.paths.ctl_sock()) {
        debug!("{e:#}");
    }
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

async fn init_pki(db: &DbWorker, paths: &Paths, bin: &str) -> Result<()> {
    if db.call(|c| Ok(db::pki_get(c)?.is_some())).await? {
        return Ok(());
    }
    info!("empty DB: making the CA, the server certificate and the tls-crypt-v2 server key");
    let ca = pki::generate_ca()?;
    let srv = pki::issue_server(&ca.cert_pem, &ca.key_pem)?;
    let tc2 = pki::genkey_tls_crypt_v2_server(bin, &paths.run_dir).await?;
    let row = db::PkiRow {
        ca_cert: ca.cert_pem,
        ca_key: ca.key_pem,
        server_cert: srv.cert_pem,
        server_key: srv.key_pem,
        server_not_after: srv.not_after,
        tls_crypt_v2_server_key: tc2,
        crl_number: 0,
    };
    db.call(move |c| db::pki_insert(c, &row))
        .await
        .map_err(|e| fatal(format!("cannot store the PKI: {e:#}")))
}

fn notify_ready(fd: Option<i32>) {
    let Some(fd) = fd else { return };
    // SAFETY: fcntl with F_GETFD only reads the descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        warn!(fd, "readiness file descriptor is not open");
        return;
    }
    // SAFETY: s6 gives this descriptor to the daemon, and nothing else uses it.
    // ohmyrust:allow BLOCKING_IN_ASYNC_FILE reason="notify_ready is synchronous and runs one time at start-up"
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    if let Err(e) = std::io::Write::write_all(&mut file, b"\n") {
        warn!("cannot write to the readiness file descriptor: {e}");
    }
}

/// Watch SIGTERM and SIGINT. The value changes to true at the first signal.
fn shutdown_on_signal() -> Result<watch::Receiver<bool>> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
        tx.send_replace(true);
    });
    Ok(rx)
}

/// Wait until a shutdown is requested. A closed channel also requests a
/// shutdown, because no signal can arrive after that.
async fn shutdown_requested(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|stop| *stop).await.is_err() {
        debug!("the shutdown channel is closed");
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
        fsutil::remove_file_logged(&p);
    }
}

async fn apply_nft(nft: &str, subnet: Subnet, mtu: Mtu) -> Result<()> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {nft}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(render::nft_ruleset(subnet, mtu).as_bytes())
            .await?;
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
/// A result that a task sends back to the main loop.
enum Event {
    /// The check of a CONNECT is done.
    Connect {
        run_id: i64,
        cid: u64,
        kid: u64,
        real: Option<String>,
        check: clients::Check<(Decision, String)>,
    },
    /// The check of a REAUTH is done.
    Reauth {
        run_id: i64,
        cid: u64,
        kid: u64,
        check: clients::Check<Decision>,
    },
    /// A control task is done.
    Ctl {
        reply: oneshot::Sender<Response>,
        result: Result<ctl::Outcome>,
    },
    /// The maintenance is done.
    Maintenance(maint::Report),
}

/// The inputs of the main loop.
struct Inputs {
    ctl_rx: mpsc::Receiver<Incoming>,
    events_rx: mpsc::Receiver<Event>,
    shutdown: watch::Receiver<bool>,
    maint: tokio::time::Interval,
    /// Ticks for the session closes that wait for space in the DB queue.
    retry: tokio::time::Interval,
}

impl Inputs {
    fn new(
        ctl_rx: mpsc::Receiver<Incoming>,
        events_rx: mpsc::Receiver<Event>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let first = tokio::time::Instant::now() + MAINTENANCE_INTERVAL;
        let mut maint = tokio::time::interval_at(first, MAINTENANCE_INTERVAL);
        maint.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut retry = tokio::time::interval(RETRY_INTERVAL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            ctl_rx,
            events_rx,
            shutdown,
            maint,
            retry,
        }
    }
}

enum Exit {
    ChildExited(String),
    MgmtLost,
    Restart,
    Shutdown,
}

struct Daemon {
    paths: Paths,
    db: DbWorker,
    log: logging::Handle,
    tools: Tools,
    events: mpsc::Sender<Event>,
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
    /// Time of the last deletion of old sessions. `None`: not done yet.
    last_purge: Option<Instant>,
    /// Session closes that did not fit in the DB queue.
    pending_closes: Vec<clients::Close>,
    /// True while a maintenance task runs.
    maint_running: bool,
    /// Number of control tasks that did not send their result.
    ctl_pending: usize,
    /// Only one setting change applies at a time.
    settings_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Daemon {
    fn new(
        paths: Paths,
        db: DbWorker,
        log: logging::Handle,
        tools: Tools,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (events, events_rx) = mpsc::channel(64);
        let daemon = Self {
            paths,
            db,
            log,
            tools,
            events,
            run_id: 0,
            mgmt: None,
            child: None,
            dco: DcoState::default(),
            dco_failures: 0,
            disable_dco: false,
            running_server_not_after: None,
            last_crl: Instant::now(),
            crl_failed: false,
            last_purge: None,
            pending_closes: Vec::new(),
            maint_running: false,
            ctl_pending: 0,
            settings_lock: Arc::default(),
        };
        (daemon, events_rx)
    }

    async fn main_loop(&mut self, mut inputs: Inputs) -> Result<()> {
        let mut backoff = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            // A shutdown request stops the start-up, so that the daemon
            // stops before the s6 `timeout-kill`.
            let start = tokio::select! {
                r = self.start_openvpn() => Some(r),
                () = shutdown_requested(&mut inputs.shutdown) => None,
            };
            let exit = match start {
                None => Exit::Shutdown,
                Some(Ok((mgmt_rx, dco_rx))) => self.supervise(mgmt_rx, dco_rx, &mut inputs).await,
                Some(Err(e)) if is_fatal(&e) => {
                    self.stop_openvpn(false).await;
                    return Err(e);
                }
                Some(Err(e)) => {
                    error!("cannot start OpenVPN: {e:#}");
                    Exit::ChildExited("start failed".into())
                }
            };
            match exit {
                Exit::Shutdown => {
                    info!("stopping");
                    self.finish_ctl(&mut inputs).await;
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
            if self.wait(backoff, &mut inputs).await {
                info!("stopping");
                self.finish_ctl(&mut inputs).await;
                return Ok(());
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Wait, but answer control requests. Return true on a shutdown request.
    async fn wait(&mut self, delay: Duration, inputs: &mut Inputs) -> bool {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return false,
                Some(inc) = inputs.ctl_rx.recv() => {
                    if self.on_ctl(inc) {
                        return false;
                    }
                }
                // OpenVPN starts again after the wait, so a restart request
                // from the maintenance has no effect here.
                Some(ev) = inputs.events_rx.recv() => {
                    self.on_event(ev).await;
                }
                () = shutdown_requested(&mut inputs.shutdown) => return true,
            }
        }
    }

    /// Before a shutdown, wait for the control tasks that run, so that the
    /// CLI gets their results. Wait at most [`DRAIN_TIMEOUT`].
    async fn finish_ctl(&mut self, inputs: &mut Inputs) {
        let deadline = tokio::time::sleep(DRAIN_TIMEOUT);
        tokio::pin!(deadline);
        while self.ctl_pending > 0 {
            tokio::select! {
                () = &mut deadline => {
                    warn!(pending = self.ctl_pending, "control requests did not end before the shutdown");
                    return;
                }
                Some(ev) = inputs.events_rx.recv() => {
                    self.on_event(ev).await;
                }
            }
        }
    }

    fn count_dco_failure(&mut self) {
        let Some(child) = self.child.as_ref() else {
            return;
        };
        if self.disable_dco || !openvpn::has_dco_error(&child.recent.snapshot()) {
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
        tokio::task::spawn_blocking(move || orphan::kill_orphan(&pid_file)).await??;

        let (row, subnet, mtu) = self
            .db
            .call(|c| {
                let row = db::pki_require(c)?;
                Ok((
                    row,
                    db::get_setting(c, settings::VPN_SUBNET)?,
                    db::get_setting(c, settings::VPN_MTU)?,
                ))
            })
            .await?;
        let subnet = Subnet::parse(&subnet)
            .with_context(|| format!("invalid value of {}: {subnet}", settings::VPN_SUBNET))?;
        let mtu = Mtu::parse(&mtu)
            .with_context(|| format!("invalid value of {}: {mtu}", settings::VPN_MTU))?;
        let p = &self.paths;
        fsutil::atomic_write(&p.ca_cert(), row.ca_cert.as_bytes(), 0o600)?;
        fsutil::atomic_write(&p.server_cert(), row.server_cert.as_bytes(), 0o600)?;
        fsutil::atomic_write(&p.server_key(), row.server_key.as_bytes(), 0o600)?;
        fsutil::atomic_write(
            &p.tls_crypt_v2_server_key(),
            row.tls_crypt_v2_server_key.as_bytes(),
            0o600,
        )?;
        let conf = render::server_conf(p, self.disable_dco, subnet, mtu);
        fsutil::atomic_write(&p.server_conf(), conf.as_bytes(), 0o600)?;

        openvpn::delete_iface(crate::TUN_DEV).await?;
        apply_nft(&self.tools.nft, subnet, mtu)
            .await
            .map_err(|e| fatal(format!("cannot load the nftables rules: {e:#}")))?;

        let (run_id, closed) = self
            .db
            .call(|c| {
                let run_id = db::next_counter(c, RUN_ID_KEY)?;
                Ok((run_id, db::sessions_close_all(c, crate::now())?))
            })
            .await?;
        self.run_id = run_id;
        if closed > 0 {
            debug!(closed, "closed sessions of the previous OpenVPN run");
        }

        info!(
            run_id = self.run_id,
            dco_allowed = !self.disable_dco,
            %subnet,
            %mtu,
            "starting OpenVPN"
        );
        let child = openvpn::spawn(&self.tools.openvpn, &self.paths.server_conf())?;
        let recent = child.recent.clone();
        let mut exited = child.exited.clone();
        self.child = Some(child);
        // Stop at once if OpenVPN stops before its management socket is ready.
        let mgmt_sock = self.paths.mgmt_sock();
        let (mut conn, rx) = tokio::select! {
            r = mgmt::Connection::connect(&mgmt_sock, MGMT_CONNECT_TIMEOUT) => r?,
            status = exit_status(&mut exited) => {
                bail!("OpenVPN stopped during start-up ({status})");
            }
        };
        conn.send("bytecount 60").await?;
        conn.send("hold release").await?;
        self.mgmt = Some(conn);
        self.running_server_not_after = Some(row.server_not_after);

        let (dco_tx, dco_rx) = mpsc::channel(1);
        let disabled = self.disable_dco;
        tokio::spawn(async move {
            let state = openvpn::detect_dco(crate::TUN_DEV, recent, disabled).await;
            if dco_tx.send(state).await.is_err() {
                debug!("the DCO result has no receiver, because OpenVPN restarted");
            }
        });
        Ok((rx, dco_rx))
    }

    async fn supervise(
        &mut self,
        mut mgmt_rx: mpsc::Receiver<Message>,
        mut dco_rx: mpsc::Receiver<DcoState>,
        inputs: &mut Inputs,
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
                status = exit_status(&mut exited) => return Exit::ChildExited(status),
                Some(inc) = inputs.ctl_rx.recv() => {
                    if self.on_ctl(inc) {
                        return Exit::Restart;
                    }
                }
                Some(ev) = inputs.events_rx.recv() => {
                    if self.on_event(ev).await {
                        return Exit::Restart;
                    }
                }
                Some(state) = dco_rx.recv() => {
                    info!(active = state.active, reason = %state.reason, "DCO state");
                    self.dco = state;
                }
                _ = inputs.maint.tick() => self.start_maintenance(),
                _ = inputs.retry.tick(), if !self.pending_closes.is_empty() => self.retry_closes(),
                () = shutdown_requested(&mut inputs.shutdown) => return Exit::Shutdown,
            }
        }
    }

    // ohmyrust:allow RAW_BOOL_PARAM reason="private method; graceful selects SIGTERM or SIGKILL"
    async fn stop_openvpn(&mut self, graceful: bool) {
        if let Some(mut child) = self.child.take()
            && !child.has_exited()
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
        self.mgmt = None;
        self.dco = DcoState::default();
        remove_key_files(&self.paths);
        let close = self.db.call(|c| db::sessions_close_all(c, crate::now()));
        match tokio::time::timeout(CLOSE_SESSIONS_TIMEOUT, close).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => debug!(closed = n, "closed the sessions of the stopped OpenVPN"),
            Ok(Err(e)) => warn!("cannot close the sessions: {e:#}"),
            // The next OpenVPN start closes them.
            Err(_) => warn!("cannot close the sessions: database timeout"),
        }
    }

    /// Run `write` on the management connection. Return `None` if there is
    /// no connection. If the write fails, close the connection: it is not
    /// usable now. OpenVPN then restarts, and the daemon closes all sessions.
    async fn write_mgmt(
        &mut self,
        write: impl AsyncFnOnce(&mut mgmt::Connection) -> Result<()>,
    ) -> Option<Result<()>> {
        let m = self.mgmt.as_mut()?;
        let result = write(m).await;
        if result.is_err() {
            self.mgmt = None;
        }
        Some(result)
    }

    /// Send a management command ([`Self::write_mgmt`]).
    async fn send(&mut self, cmd: &str) -> Result<()> {
        match self.write_mgmt(async |m| m.send(cmd).await).await {
            None => bail!("OpenVPN has no management connection"),
            Some(r) => r.context("cannot send a management command; closing the connection"),
        }
    }

    /// Send a management command. Log an error.
    async fn send_logged(&mut self, cmd: &str) {
        if let Err(e) = self.send(cmd).await {
            warn!("{e:#}");
        }
    }

    async fn on_mgmt(&mut self, msg: Message) {
        let run_id = self.run_id;
        match msg {
            Message::Client(ev) => match ev.kind {
                ClientEventKind::Connect => self.on_connect(ev),
                ClientEventKind::Reauth => self.on_reauth(ev),
                ClientEventKind::Established => self.on_established(&ev),
                ClientEventKind::Disconnect => self.on_disconnect(&ev),
            },
            Message::ByteCount {
                cid,
                bytes_in,
                bytes_out,
            } => {
                // A lost byte count is not important: the next one comes in 60 s.
                self.db.submit("store the byte counts", move |c| {
                    db::session_bytes(c, run_id, cid, bytes_in, bytes_out)
                });
            }
            Message::Hold(_) => self.send_logged("hold release").await,
            Message::Error(e) => warn!("management error: {e}"),
            Message::Success(s) => trace!("management: {s}"),
            Message::Info(s) | Message::Other(s) => trace!("management: {s}"),
        }
    }

    /// Handle an event. Return true if OpenVPN must restart.
    async fn on_event(&mut self, ev: Event) -> bool {
        match ev {
            Event::Connect {
                run_id,
                cid,
                kid,
                real,
                check,
            } => self.on_connect_done(run_id, cid, kid, real, check).await,
            Event::Reauth {
                run_id,
                cid,
                kid,
                check,
            } => self.on_reauth_done(run_id, cid, kid, check).await,
            Event::Ctl { reply, result } => {
                self.ctl_pending = self.ctl_pending.saturating_sub(1);
                let response = self.on_ctl_done(result).await;
                ctl::send_reply(reply, response);
            }
            Event::Maintenance(report) => return self.on_maintenance_done(report),
        }
        false
    }
}

/// Wait until OpenVPN stops. Return its exit status text.
async fn exit_status(exited: &mut watch::Receiver<Option<String>>) -> String {
    // Copy the value, so that the borrow of the channel ends here.
    exited
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|s| s.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod loop_tests;
#[cfg(test)]
mod tests;
