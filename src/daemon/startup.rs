//! Start-up checks of the daemon: the runtime directory, the PKI and the
//! s6 readiness notification.

use std::os::fd::FromRawFd;

use anyhow::{Context, Result};
use tokio::net::UnixListener;
use tracing::{error, info, warn};

use crate::db::{self, DbWorker};
use crate::dnsmasq::ServiceState;
use crate::error::fatal;
use crate::paths::Paths;
use crate::settings::Upstreams;
use crate::{control, dnsmasq, fsutil, logging, pki, publicip, settings};

/// Stop with a fatal error if the runtime directory is missing or is not a
/// tmpfs. Then set its mode to 0700.
pub(super) fn check_run_dir(paths: &Paths) -> Result<()> {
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

/// Find the value of `server.public_host` for a new DB: the public IPv4
/// address from icanhazip.com. This can take some seconds and blocks the
/// thread.
pub(super) fn detect_public_host() -> Option<String> {
    match publicip::detect() {
        Ok(ip) => {
            info!(%ip, "public IPv4 address found");
            Some(ip.to_string())
        }
        Err(e) => {
            warn!(
                "cannot find the public IPv4 address: {e:#}. \
                 Set it with `tovpn config set server.public_host HOST`"
            );
            None
        }
    }
}

/// Make the CA, the server certificate and the tls-crypt-v2 server key if
/// the DB has no PKI.
pub(super) async fn init_pki(db: &DbWorker, paths: &Paths, bin: &str) -> Result<()> {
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

/// Make the control socket, then apply the settings that the daemon applies at
/// once: the log level and the upstream DNS servers.
///
/// The sequence is important. If the CLI changes a setting before this reads
/// it, the new value applies. If the CLI changes it later, the socket exists,
/// and the daemon gets the request when it accepts the connections. This step
/// must be short, because the CLI waits.
pub(super) async fn listen_and_apply(
    db: &DbWorker,
    paths: &Paths,
    log: &logging::Handle,
    dnsmasq: &dnsmasq::Control,
) -> Result<UnixListener> {
    let listener = control::listen(&paths.ctl_sock())?;
    let (level, upstreams) = db
        .call(|c| {
            Ok((
                db::get_setting(c, settings::LOG_LEVEL)?,
                db::get_setting(c, settings::DNS_UPSTREAMS)?,
            ))
        })
        .await?;
    if let Err(e) = log.set_level(&level) {
        warn!("{e:#}");
    }
    // Only a manual change of the DB can make this value invalid. The VPN
    // continues without DNS, and the user can set a correct value.
    let upstreams = Upstreams::parse(&upstreams).unwrap_or_else(|reason| {
        error!(
            "invalid value of {key} '{upstreams}': {reason}. DNS in the tunnel does not work. \
             Set a correct value with `tovpn config set {key} IP,IP`",
            key = settings::DNS_UPSTREAMS
        );
        Upstreams::default()
    });
    dnsmasq::write_servers(paths, &upstreams).context("cannot write the dnsmasq servers file")?;
    // If only the daemon starts again, for example after a crash, dnsmasq
    // continues to run with the old servers.
    if dnsmasq.state().await == ServiceState::Up
        && let Err(e) = dnsmasq.reload().await
    {
        warn!("cannot tell dnsmasq to read the DNS servers: {e:#}");
    }
    Ok(listener)
}

/// Tell s6 that the daemon is ready.
pub(super) fn notify_ready(fd: Option<i32>) {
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
