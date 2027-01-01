//! Hourly maintenance. Each job runs and logs its errors independently, so
//! that a failed job does not stop the other jobs.

use std::time::Instant;

use anyhow::Result;
use rusqlite::Connection;
use tracing::{debug, error, info, warn};

use super::{DAY, Daemon, Event};

use crate::paths::Paths;
use crate::{db, pki, profiles};

/// Delete closed sessions after this time.
const SESSION_HISTORY_SECS: i64 = 30 * crate::SECS_PER_DAY;

/// Shows if the daemon must sign and write the CRL again.
#[derive(Debug)]
pub(super) struct CrlState {
    /// Time of the last write.
    last_write: Instant,
    /// The last write after a profile change failed.
    failed: bool,
}

impl CrlState {
    /// The daemon writes the CRL when it starts.
    pub(super) fn new() -> Self {
        Self {
            last_write: Instant::now(),
            failed: false,
        }
    }

    pub(super) fn written(&mut self) {
        *self = Self::new();
    }

    pub(super) fn failed(&mut self) {
        self.failed = true;
    }

    /// True after a failed write, and one day after the last write.
    fn due(&self) -> bool {
        self.failed || self.last_write.elapsed() >= DAY
    }
}

/// The jobs that are due.
#[derive(Debug, Clone, Copy)]
pub(super) struct Due {
    /// Sign a new CRL.
    pub crl: bool,
    /// Delete old sessions.
    pub purge: bool,
    /// Expiry of the server certificate that the running OpenVPN uses.
    pub running_server_not_after: Option<i64>,
}

/// Result of the maintenance.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Report {
    /// The CRL is written.
    pub crl_written: bool,
    /// The old sessions are deleted.
    pub purged: bool,
    /// OpenVPN must restart to use a new server certificate.
    pub restart: bool,
    /// The expiry of the running server certificate that the maintenance
    /// examined. A restart applies only if OpenVPN still uses it.
    pub checked_server_not_after: Option<i64>,
}

/// Run the jobs that are due, then renew the server certificate if necessary.
pub(super) fn run_jobs(conn: &Connection, paths: &Paths, due: Due, now: i64) -> Report {
    let mut report = Report {
        checked_server_not_after: due.running_server_not_after,
        ..Report::default()
    };
    if due.crl {
        match profiles::rebuild_crl(conn, paths) {
            Ok(()) => {
                report.crl_written = true;
                debug!("signed a new CRL");
            }
            Err(e) => error!("maintenance: cannot write the CRL: {e:#}"),
        }
    }
    if due.purge {
        match db::sessions_purge(conn, now - SESSION_HISTORY_SECS) {
            Ok(n) => {
                report.purged = true;
                debug!(deleted = n, "deleted old sessions");
            }
            Err(e) => error!("maintenance: cannot delete old sessions: {e:#}"),
        }
    }
    if let Err(e) = renew_server_cert(conn) {
        error!("maintenance: cannot renew the server certificate: {e:#}");
    }
    // Try again to remove deleted keys, if an earlier checkpoint failed.
    db::checkpoint(conn);
    match restart_due(conn, due.running_server_not_after, now) {
        Ok(restart) => report.restart = restart,
        Err(e) => error!("maintenance: cannot examine the server certificate: {e:#}"),
    }
    report
}

/// Make a new server certificate if the current one expires in 30 days or less.
/// Return true if a new certificate was made.
pub(super) fn renew_server_cert(conn: &Connection) -> Result<bool> {
    let row = db::pki_require(conn)?;
    if row.server_not_after - crate::now() > pki::SERVER_RENEW_DAYS * crate::SECS_PER_DAY {
        return Ok(false);
    }
    let srv = pki::issue_server(&row.ca_cert, &row.ca_key)?;
    db::pki_update_server(conn, &srv.cert_pem, &srv.key_pem, srv.not_after)?;
    info!("made a new server certificate; it applies at the next OpenVPN start");
    Ok(true)
}

/// True if the certificate of the running OpenVPN expires soon and the DB
/// has a newer one.
fn restart_due(conn: &Connection, running: Option<i64>, now: i64) -> Result<bool> {
    let Some(running) = running else {
        return Ok(false);
    };
    let row = db::pki_require(conn)?;
    Ok(
        running - now <= pki::SERVER_FORCE_RESTART_DAYS * crate::SECS_PER_DAY
            && row.server_not_after > running,
    )
}

impl Daemon {
    /// Expiry of the server certificate that the running OpenVPN uses.
    fn running_server_not_after(&self) -> Option<i64> {
        self.run.as_ref().map(|r| r.server_not_after)
    }

    /// Start the hourly maintenance on the DB thread, if it does not run.
    pub(super) fn start_maintenance(&mut self) {
        if self.maint_running {
            debug!("the last maintenance did not end; skipping this one");
            return;
        }
        self.maint_running = true;
        let due = Due {
            crl: self.crl.due(),
            purge: self.last_purge.is_none_or(|t| t.elapsed() >= DAY),
            running_server_not_after: self.running_server_not_after(),
        };
        let (db, paths, events) = (self.db.clone(), self.paths.clone(), self.events.clone());
        tokio::spawn(async move {
            let report = db
                .call(move |c| Ok(run_jobs(c, &paths, due, crate::now())))
                .await
                .unwrap_or_else(|e| {
                    error!("maintenance failed: {e:#}");
                    Report::default()
                });
            if events.send(Event::Maintenance(report)).await.is_err() {
                debug!("the main loop stopped; maintenance result not used");
            }
        });
    }

    /// Record the maintenance result. Return true if OpenVPN must restart.
    pub(super) fn on_maintenance_done(&mut self, report: Report) -> bool {
        self.maint_running = false;
        if report.crl_written {
            self.crl.written();
        }
        if report.purged {
            self.last_purge = Some(Instant::now());
        }
        if !report.restart {
            return false;
        }
        if report.checked_server_not_after != self.running_server_not_after() {
            debug!("the maintenance examined an earlier OpenVPN run; no restart");
            return false;
        }
        warn!(
            "the server certificate of OpenVPN expires soon; restarting OpenVPN to use the new one"
        );
        true
    }
}
