//! One run of OpenVPN: the start, the management connection and the stop.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use super::tools::Tools;
use super::{
    COUNTS_WINDOW, Daemon, KILL_TIMEOUT, MGMT_CONNECT_TIMEOUT, MGMT_WRITE_TIMEOUT, RUN_ID_KEY,
    STOP_TIMEOUT,
};
use crate::db::{self, DbWorker};
use crate::error::fatal;
use crate::mgmt::{self, Message};
use crate::openvpn::{self, DcoState};
use crate::paths::Paths;
use crate::settings::{Mtu, Subnet};
use crate::{fsutil, nft, orphan, render, settings};

/// An OpenVPN process and its state.
pub(super) struct Run {
    /// Number of this run. The sessions in the DB have it.
    pub id: i64,
    pub child: openvpn::Child,
    /// `None` before the daemon connects, and after a failed write.
    pub mgmt: Option<mgmt::Connection>,
    pub dco: DcoState,
    /// Tunnel address of the server.
    pub server_ip: Ipv4Addr,
    /// Expiry of the server certificate that OpenVPN uses.
    pub server_not_after: i64,
    /// Byte counts (received, sent) by CID that are not in the DB yet.
    counts: HashMap<u64, (u64, u64)>,
    /// Time to store `counts`. `None` if there are no counts.
    pub counts_due: Option<tokio::time::Instant>,
}

impl Run {
    /// True if OpenVPN runs and the daemon has its management connection.
    pub fn is_up(&self) -> bool {
        self.mgmt.is_some() && !self.child.has_exited()
    }

    /// Collect the byte counts of a client. They are due a short time after
    /// the first ones.
    pub fn add_counts(&mut self, cid: u64, bytes: (u64, u64)) {
        self.counts.insert(cid, bytes);
        self.counts_due
            .get_or_insert_with(|| tokio::time::Instant::now() + COUNTS_WINDOW);
    }

    /// Take the collected byte counts of one client.
    pub fn take_client_counts(&mut self, cid: u64) -> Option<(u64, u64)> {
        self.counts.remove(&cid)
    }

    /// Take the collected byte counts of all clients.
    pub fn take_counts(&mut self) -> Vec<db::ByteCount> {
        self.counts_due = None;
        self.counts
            .drain()
            .map(|(cid, (bytes_in, bytes_out))| (cid, bytes_in, bytes_out))
            .collect()
    }

    /// Stop OpenVPN. With `graceful`, ask it through the management
    /// connection. If not, or if that fails, send SIGTERM. Then send SIGKILL
    /// if it does not stop in time.
    // ohmyrust:allow RAW_BOOL_PARAM reason="private method; graceful selects the management command or SIGTERM"
    pub async fn stop(&mut self, graceful: bool) {
        if self.child.has_exited() {
            return;
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        let mut asked = false;
        if graceful && let Some(m) = self.mgmt.as_mut() {
            let ask = tokio::time::timeout(MGMT_WRITE_TIMEOUT, m.send("signal SIGTERM"));
            asked = matches!(ask.await, Ok(Ok(())));
        }
        if !asked {
            self.child.signal(libc::SIGTERM);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if !self.child.wait_exit(left).await {
            warn!("OpenVPN did not stop in time; sending SIGKILL");
            self.child.signal(libc::SIGKILL);
            self.child.wait_exit(KILL_TIMEOUT).await;
        }
    }
}

/// What a start of OpenVPN needs. It does not borrow the [`Daemon`], so the
/// daemon can do other work during the start.
struct Launch {
    paths: Paths,
    db: DbWorker,
    tools: Tools,
    disable_dco: bool,
}

impl Daemon {
    /// Prepare the files, the DB and the network, then start OpenVPN. The
    /// result has no management connection yet: see [`connect`].
    ///
    /// The process starts in the last step, without a wait after it. Thus a
    /// drop of the future cannot lose a process.
    pub(super) fn launch(&self) -> impl Future<Output = Result<Run>> + Send + use<> {
        let launch = Launch {
            paths: self.paths.clone(),
            db: self.db.clone(),
            tools: self.tools.clone(),
            disable_dco: self.disable_dco,
        };
        launch.start()
    }
}

impl Launch {
    async fn start(self) -> Result<Run> {
        let p = &self.paths;
        let pid_file = p.pid_file();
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
        let conf = render::server_conf(p, self.disable_dco, subnet, mtu);
        for (path, text) in [
            (p.ca_cert(), row.ca_cert.as_str()),
            (p.server_cert(), &row.server_cert),
            (p.server_key(), &row.server_key),
            (p.tls_crypt_v2_server_key(), &row.tls_crypt_v2_server_key),
            (p.server_conf(), &conf),
        ] {
            fsutil::atomic_write(&path, text.as_bytes(), 0o600)?;
        }

        self.tools.links.delete(crate::TUN_DEV).await?;
        nft::apply(&self.tools.nft, subnet, mtu)
            .await
            .map_err(|e| fatal(format!("cannot load the nftables rules: {e:#}")))?;

        let (id, closed) = self
            .db
            .call(|c| {
                let id = db::next_counter(c, RUN_ID_KEY)?;
                Ok((id, db::sessions_close_all(c, crate::now())?))
            })
            .await?;
        if closed > 0 {
            debug!(closed, "closed sessions of the previous OpenVPN run");
        }

        info!(
            run_id = id,
            dco_allowed = !self.disable_dco,
            %subnet,
            %mtu,
            "starting OpenVPN"
        );
        Ok(Run {
            id,
            child: openvpn::spawn(&self.tools.openvpn, &p.server_conf())?,
            mgmt: None,
            dco: DcoState::default(),
            server_ip: subnet.server_ip(),
            server_not_after: row.server_not_after,
            counts: HashMap::new(),
            counts_due: None,
        })
    }
}

/// Connect to the management socket and release OpenVPN. Stop at once if
/// OpenVPN stops before its management socket is ready.
pub(super) async fn connect(
    mgmt_sock: PathBuf,
    mut exited: watch::Receiver<Option<String>>,
) -> Result<(mgmt::Connection, mpsc::Receiver<Message>)> {
    let (mut conn, rx) = tokio::select! {
        r = mgmt::Connection::connect(&mgmt_sock, MGMT_CONNECT_TIMEOUT) => r?,
        status = exit_status(&mut exited) => {
            bail!("OpenVPN stopped during start-up ({status})");
        }
    };
    tokio::time::timeout(MGMT_WRITE_TIMEOUT, async {
        conn.send("bytecount 60").await?;
        // OpenVPN then tells when the tunnel is ready (`Message::Connected`).
        conn.send("state on").await?;
        conn.send("hold release").await
    })
    .await
    .context("OpenVPN does not read the management commands")??;
    Ok((conn, rx))
}

/// Wait until OpenVPN stops. Return its exit status text.
pub(super) async fn exit_status(exited: &mut watch::Receiver<Option<String>>) -> String {
    // Copy the value, so that the borrow of the channel ends here.
    exited
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|s| s.clone())
        .unwrap_or_default()
}
