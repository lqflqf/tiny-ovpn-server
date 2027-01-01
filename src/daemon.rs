//! The `tovpn serve` daemon.
//!
//! The main loop starts and supervises OpenVPN, and handles the management
//! events, the control requests and the maintenance. It does not wait for the
//! DB: the DB thread ([`DbWorker`]) runs the DB jobs, and the tasks that wait
//! for them send an [`Event`] back to the main loop.

mod auth;
mod clients;
mod ctl;
mod dco;
mod dns;
mod maint;
mod startup;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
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
use crate::{dnsmasq, fsutil, logging, nft, render, settings};

/// Daemon options.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// s6 readiness file descriptor.
    pub notify_fd: Option<i32>,
}

const MGMT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
/// OpenVPN needs about 2 s to stop (`explicit-exit-notify 1`). SIGKILL after
/// this time. The daemon must stop before the s6 `timeout-kill` (10 s), so
/// the sum of the times of a shutdown is smaller: [`DRAIN_TIMEOUT`] with one
/// [`MGMT_WRITE_TIMEOUT`], this time, [`KILL_TIMEOUT`],
/// [`CLOSE_SESSIONS_TIMEOUT`] and [`REPLY_TIMEOUT`].
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum time to write a management command. An OpenVPN that hangs does not
/// read its socket, and must not stop the main loop.
const MGMT_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// Wait this long for the end of OpenVPN after SIGKILL.
const KILL_TIMEOUT: Duration = Duration::from_secs(1);
const STABLE_RUN: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(crate::SECS_PER_DAY.unsigned_abs());
/// At a shutdown, wait this long for the control requests that run.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// At an OpenVPN stop, wait this long for the DB to close the sessions.
const CLOSE_SESSIONS_TIMEOUT: Duration = Duration::from_secs(1);
/// After the main loop stops, wait this long until the control responses are
/// on the socket.
const REPLY_TIMEOUT: Duration = Duration::from_millis(200);
const RUN_ID_KEY: &str = "run_id";
/// Try again the session closes that failed at this interval.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// OpenVPN sends the byte counts of all clients at the same time. Collect
/// them for this long, then store them in one transaction.
const COUNTS_WINDOW: Duration = Duration::from_millis(200);

/// External programs that the daemon runs. Tests use other programs.
#[derive(Debug, Clone)]
struct Tools {
    openvpn: String,
    nft: String,
    s6_svc: String,
    /// Directory of the kernel socket tables.
    proc_net: PathBuf,
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            openvpn: openvpn::OPENVPN_BIN.to_string(),
            nft: "nft".to_string(),
            s6_svc: "s6-svc".to_string(),
            proc_net: PathBuf::from("/proc/net"),
        }
    }
}

/// Run the daemon until SIGTERM or SIGINT.
pub async fn run(opts: Options, log: logging::Handle) -> Result<()> {
    fsutil::set_umask(0o077);
    crate::banner::print();
    run_with(Paths::production(), opts, log, Tools::default()).await
}

/// Stop an orphaned OpenVPN and delete the key files. The s6 `finish` script runs this.
pub fn cleanup(paths: &Paths) -> Result<()> {
    orphan::kill_orphan(&paths.pid_file())?;
    remove_key_files(paths);
    orphan::remove_temp_files(&paths.run_dir);
    Ok(())
}

async fn run_with(paths: Paths, opts: Options, log: logging::Handle, tools: Tools) -> Result<()> {
    info!(
        version = crate::version(),
        build_time = crate::banner::build_time(),
        "starting"
    );
    startup::check_run_dir(&paths)?;
    orphan::remove_temp_files(&paths.run_dir);
    fsutil::ensure_dir(&paths.crl_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    fsutil::ensure_dir(&paths.dnsmasq_dir, 0o755).map_err(|e| fatal(format!("{e:#}")))?;
    // `std::env::vars` panics if a variable is not UTF-8.
    let unknown = settings::unknown_env_names(std::env::vars_os().map(|(name, _)| name));
    if !unknown.is_empty() {
        warn!(
            variables = %unknown.join(","),
            "unknown environment variables are ignored; examine the names"
        );
    }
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

    startup::init_pki(&db, &paths, &tools.openvpn).await?;
    let p = paths.clone();
    let upstreams = db
        .call(move |c| {
            maint::renew_server_cert(c)?;
            crate::profiles::rebuild_crl(c, &p).context("cannot write the CRL")?;
            db::get_setting(c, settings::DNS_UPSTREAMS)
        })
        .await?;
    dnsmasq::write_conf(&paths).context("cannot write the dnsmasq configuration")?;
    dnsmasq::write_servers(&paths, &upstreams).context("cannot write the dnsmasq servers file")?;
    // Tell s6 that the daemon is ready only after the control socket exists.
    let listener = control::listen(&paths.ctl_sock())?;
    startup::notify_ready(opts.notify_fd);

    let (ctl_tx, ctl_rx) = mpsc::channel(32);
    let replies = control::serve(listener, ctl_tx);
    let shutdown = shutdown_on_signal()?;
    let (mut daemon, events_rx) = Daemon::new(paths, db, log, tools);
    let result = daemon
        .run(Inputs::new(ctl_rx, events_rx, shutdown), &replies)
        .await;
    if let Err(e) = fsutil::remove_if_exists(&daemon.paths.ctl_sock()) {
        debug!("{e:#}");
    }
    info!("stopped");
    result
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
    /// The DB could not close a session.
    CloseFailed(clients::Close),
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
    /// Ticks for the session closes that failed.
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
    dco_failures: dco::Failures,
    disable_dco: bool,
    /// Expiry of the server certificate that the running OpenVPN uses.
    running_server_not_after: Option<i64>,
    /// Tunnel address of the server of the last OpenVPN start.
    server_ip: Option<Ipv4Addr>,
    last_crl: Instant,
    /// True if the last CRL write after a profile change failed. The hourly
    /// maintenance then writes the CRL again.
    crl_failed: bool,
    /// Time of the last deletion of old sessions. `None`: not done yet.
    last_purge: Option<Instant>,
    /// Session closes that failed, or did not fit in the DB queue.
    pending_closes: Vec<clients::Close>,
    /// Byte counts (received, sent) by CID that are not in the DB yet.
    counts: HashMap<u64, (u64, u64)>,
    /// Time to store `counts`. `None` if there are no counts.
    counts_due: Option<tokio::time::Instant>,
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
            dco_failures: dco::Failures::default(),
            disable_dco: false,
            running_server_not_after: None,
            server_ip: None,
            last_crl: Instant::now(),
            crl_failed: false,
            last_purge: None,
            pending_closes: Vec::new(),
            counts: HashMap::new(),
            counts_due: None,
            maint_running: false,
            ctl_pending: 0,
            settings_lock: Arc::default(),
        };
        (daemon, events_rx)
    }

    /// Run the main loop. Then wait until the CLI has its responses, because
    /// the runtime stops after this.
    async fn run(&mut self, inputs: Inputs, replies: &control::OpenReplies) -> Result<()> {
        let result = self.main_loop(inputs).await;
        if tokio::time::timeout(REPLY_TIMEOUT, replies.wait_written())
            .await
            .is_err()
        {
            warn!("some control responses were not sent before the shutdown");
        }
        result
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
                    self.count_dco_failure().await;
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

    async fn count_dco_failure(&mut self) {
        if self.disable_dco {
            return;
        }
        let Some(child) = self.child.as_mut() else {
            return;
        };
        if !openvpn::has_dco_error(&child.final_lines().await) {
            return;
        }
        let failures = self.dco_failures.add(Instant::now());
        warn!(failures, "OpenVPN stopped with a DCO error");
        if failures >= dco::MAX_FAILURES {
            self.disable_dco = true;
            warn!(
                "turning off DCO after {failures} failures in one hour; run `tovpn server restart` to try again"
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
        nft::apply(&self.tools.nft, subnet, mtu)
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
        // OpenVPN then tells when the tunnel is ready (`Message::Connected`).
        conn.send("state on").await?;
        conn.send("hold release").await?;
        self.mgmt = Some(conn);
        self.running_server_not_after = Some(row.server_not_after);
        self.server_ip = Some(subnet.server_ip());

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
        // The end of this function cancels the check, so that it cannot
        // restart dnsmasq in the next OpenVPN run.
        let mut dns_check: Option<dns::Check> = None;
        loop {
            let counts_due = self.counts_due;
            tokio::select! {
                msg = mgmt_rx.recv() => match msg {
                    Some(Message::Connected) => dns_check = self.dns_check(),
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
                () = dns::run(&mut dns_check) => dns_check = None,
                () = sleep_until(counts_due) => self.store_counts(),
                () = shutdown_requested(&mut inputs.shutdown) => return Exit::Shutdown,
            }
        }
    }

    // ohmyrust:allow RAW_BOOL_PARAM reason="private method; graceful selects SIGTERM or SIGKILL"
    async fn stop_openvpn(&mut self, graceful: bool) {
        if let Some(mut child) = self.child.take()
            && !child.has_exited()
        {
            let deadline = Instant::now() + STOP_TIMEOUT;
            let mut asked = false;
            if graceful && let Some(m) = self.mgmt.as_mut() {
                let ask = tokio::time::timeout(MGMT_WRITE_TIMEOUT, m.send("signal SIGTERM"));
                asked = matches!(ask.await, Ok(Ok(())));
            }
            if !asked {
                child.signal(libc::SIGTERM);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if !child.wait_exit(left).await {
                warn!("OpenVPN did not stop in time; sending SIGKILL");
                child.signal(libc::SIGKILL);
                child.wait_exit(KILL_TIMEOUT).await;
            }
        }
        self.mgmt = None;
        self.dco = DcoState::default();
        remove_key_files(&self.paths);
        let close = self.close_all_sessions();
        match tokio::time::timeout(CLOSE_SESSIONS_TIMEOUT, close).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => debug!(closed = n, "closed the sessions of the stopped OpenVPN"),
            Ok(Err(e)) => warn!("cannot close the sessions: {e:#}"),
            // The next OpenVPN start closes them.
            Err(_) => warn!("cannot close the sessions: database timeout"),
        }
    }

    /// Run `write` on the management connection. Return `None` if there is
    /// no connection. If the write fails or does not end in
    /// [`MGMT_WRITE_TIMEOUT`], close the connection: it is not usable now. OpenVPN then restarts, and the daemon closes all sessions.
    async fn write_mgmt(
        &mut self,
        write: impl AsyncFnOnce(&mut mgmt::Connection) -> Result<()>,
    ) -> Option<Result<()>> {
        let m = self.mgmt.as_mut()?;
        let result = tokio::time::timeout(MGMT_WRITE_TIMEOUT, write(m))
            .await
            .unwrap_or_else(|_| Err(anyhow!("OpenVPN does not read the management commands")));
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

    /// Take the collected byte counts.
    fn take_counts(&mut self) -> Vec<db::ByteCount> {
        self.counts_due = None;
        self.counts
            .drain()
            .map(|(cid, (bytes_in, bytes_out))| (cid, bytes_in, bytes_out))
            .collect()
    }

    /// Store the collected byte counts in one DB job.
    fn store_counts(&mut self) {
        let run_id = self.run_id;
        let counts = self.take_counts();
        // A lost byte count is not important: the next one comes in 60 s.
        self.db.submit("store the byte counts", move |c| {
            db::sessions_bytes(c, run_id, &counts)
        });
    }

    async fn on_mgmt(&mut self, msg: Message) {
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
                self.counts.insert(cid, (bytes_in, bytes_out));
                self.counts_due
                    .get_or_insert_with(|| tokio::time::Instant::now() + COUNTS_WINDOW);
            }
            Message::Hold(_) => self.send_logged("hold release").await,
            Message::Error(e) => warn!("management error: {e}"),
            // `supervise` handles it.
            Message::Connected => {}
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
            Event::CloseFailed(close) => self.on_close_failed(close),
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

/// Wait until `at`. Without a time, wait forever.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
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
