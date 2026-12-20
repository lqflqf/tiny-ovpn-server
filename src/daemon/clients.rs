//! Client events from the management interface: CONNECT, REAUTH,
//! ESTABLISHED and DISCONNECT.
//!
//! The checks of CONNECT and REAUTH run on the DB thread. Their results come
//! back to the main loop as events, and the main loop answers OpenVPN.

use anyhow::Result;
use rusqlite::Connection;
use tracing::{debug, info, warn};

use super::auth::{self, Decision, auth_decision};
use super::{AUTH_TIMEOUT, Daemon, Event};
use crate::db;
use crate::mgmt::{self, ClientEvent};

/// A DB job that runs after a check that did not end in time.
type Cleanup = Box<dyn FnOnce(&Connection) -> Result<()> + Send>;

/// A session close: a DISCONNECT event at time `at`, with the byte counts.
#[derive(Debug, Clone, Copy)]
pub(super) struct Close {
    run_id: i64,
    cid: u64,
    at: i64,
    bytes: Option<(u64, u64)>,
}

/// Result of a client check.
pub(super) enum Check<T> {
    Done(T),
    /// The DB did not answer in time, or failed.
    Unavailable(String),
}

impl Daemon {
    /// Authorize a new client and send its `data-ciphers` list
    /// ([`Daemon::write_mgmt`]). Return false if the command was not sent.
    async fn send_client_auth(&mut self, cid: u64, kid: u64, ciphers: &str) -> bool {
        let write = async |m: &mut mgmt::Connection| m.send_client_auth(cid, kid, ciphers).await;
        match self.write_mgmt(write).await {
            None => {
                debug!("no management connection; command not sent");
                false
            }
            Some(Err(e)) => {
                warn!(cid, "{e:#}; closing the management connection");
                false
            }
            Some(Ok(())) => true,
        }
    }

    /// Put a DB check of a client in the DB queue at once, so that it runs
    /// before the DB jobs of later management events. Wait for the result in
    /// a task, with a time limit, and send it to the main loop as an event.
    /// After a time limit, run `on_timeout` on the DB thread. It runs after
    /// the check.
    fn spawn_check<T, F>(
        &self,
        check: F,
        on_timeout: Option<Cleanup>,
        event: impl FnOnce(Check<T>) -> Event + Send + 'static,
    ) where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let pending = self.db.enqueue(check);
        let db = self.db.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            let mut cleanup = None;
            let result = match pending {
                Err(e) => Check::Unavailable(format!("database error: {e:#}")),
                Ok(rx) => match tokio::time::timeout(AUTH_TIMEOUT, db::worker::receive(rx)).await {
                    Ok(Ok(d)) => Check::Done(d),
                    Ok(Err(e)) => Check::Unavailable(format!("database error: {e:#}")),
                    Err(_) => {
                        cleanup = on_timeout;
                        Check::Unavailable("database timeout".into())
                    }
                },
            };
            // Send the result first: the cleanup can wait for the DB.
            if events.send(event(result)).await.is_err() {
                debug!("the main loop stopped; client check result not used");
            }
            if let Some(f) = cleanup
                && let Err(e) = db.call(f).await
            {
                warn!("cannot clean up after a database timeout: {e:#}");
            }
        });
    }

    pub(super) fn on_connect(&self, ev: ClientEvent) {
        let (run_id, cid, kid) = (self.run_id, ev.cid, ev.kid.unwrap_or(0));
        let real = addr(&ev, "untrusted_ip", "untrusted_port");
        let job = auth::Connect {
            run_id,
            cid,
            env: ev.env,
            real: real.clone(),
            at: crate::now(),
        };
        self.spawn_check(
            move |c| auth::connect_job(c, &job, crate::now()),
            // The check can open the session after the time limit. Close it
            // again: the daemon denies the client.
            Some(Box::new(move |c| {
                db::session_close(c, run_id, cid, crate::now(), None).map(|_| ())
            })),
            move |check| Event::Connect {
                run_id,
                cid,
                kid,
                real,
                check,
            },
        );
    }

    pub(super) async fn on_connect_done(
        &mut self,
        run_id: i64,
        cid: u64,
        kid: u64,
        real: Option<String>,
        check: Check<(Decision, String)>,
    ) {
        if run_id != self.run_id {
            debug!(cid, "check result of an earlier OpenVPN run; not used");
            return;
        }
        let real = real.as_deref().unwrap_or("-");
        match check {
            Check::Done((Decision::Allow { profile_name, .. }, ciphers)) => {
                if self.send_client_auth(cid, kid, &ciphers).await {
                    info!(profile = %profile_name, real, cid, %ciphers, "client connected");
                }
            }
            Check::Done((Decision::Deny(reason), _)) => {
                info!(real, %reason, "client denied");
                self.send_logged(&mgmt::cmd_client_deny(cid, kid, &reason, false))
                    .await;
            }
            Check::Unavailable(reason) => {
                warn!(%reason, "client denied for a short time");
                self.send_logged(&mgmt::cmd_client_deny(cid, kid, &reason, true))
                    .await;
            }
        }
    }

    pub(super) fn on_reauth(&self, ev: ClientEvent) {
        let (run_id, cid, kid) = (self.run_id, ev.cid, ev.kid.unwrap_or(0));
        let env = ev.env;
        self.spawn_check(
            move |c| auth_decision(c, &env, crate::now()),
            None,
            move |check| Event::Reauth {
                run_id,
                cid,
                kid,
                check,
            },
        );
    }

    pub(super) async fn on_reauth_done(
        &mut self,
        run_id: i64,
        cid: u64,
        kid: u64,
        check: Check<Decision>,
    ) {
        if run_id != self.run_id {
            debug!(cid, "check result of an earlier OpenVPN run; not used");
            return;
        }
        match check {
            Check::Done(Decision::Allow { .. }) => {
                self.send_logged(&mgmt::cmd_client_auth(cid, kid)).await;
            }
            Check::Done(Decision::Deny(reason)) => {
                info!(cid, %reason, "client denied at re-authentication");
                self.send_logged(&mgmt::cmd_client_deny(cid, kid, &reason, false))
                    .await;
                self.send_logged(&mgmt::cmd_client_kill(cid, true)).await;
            }
            Check::Unavailable(reason) => {
                // The session was authorized before. Keep it.
                warn!(cid, %reason, "cannot check the client at re-authentication; keeping the session");
                self.send_logged(&mgmt::cmd_client_auth(cid, kid)).await;
            }
        }
    }

    pub(super) fn on_established(&self, ev: &ClientEvent) {
        let (run_id, cid) = (self.run_id, ev.cid);
        let vpn_ip = ev.env("ifconfig_pool_remote_ip").map(str::to_string);
        let real = addr(ev, "trusted_ip", "trusted_port");
        debug!(
            cid,
            vpn_ip = vpn_ip.as_deref().unwrap_or("-"),
            "client established"
        );
        self.db.submit("update the session", move |c| {
            db::session_established(c, run_id, cid, vpn_ip.as_deref(), real.as_deref())
        });
    }

    pub(super) fn on_disconnect(&mut self, ev: &ClientEvent) {
        let bytes = match (
            ev.env("bytes_received").and_then(|v| v.parse().ok()),
            ev.env("bytes_sent").and_then(|v| v.parse().ok()),
        ) {
            (Some(i), Some(o)) => Some((i, o)),
            _ => None,
        };
        let close = Close {
            run_id: self.run_id,
            cid: ev.cid,
            at: crate::now(),
            bytes,
        };
        if !self.submit_close(close) {
            warn!(cid = ev.cid, "the daemon tries again to close the session");
            self.pending_closes.push(close);
        }
    }

    /// Put a session close in the DB queue. Return false if the queue is full.
    fn submit_close(&self, close: Close) -> bool {
        self.db.submit("close the session", move |c| {
            let Close {
                run_id,
                cid,
                at,
                bytes,
            } = close;
            if db::session_close(c, run_id, cid, at, bytes)? {
                info!(cid, "client disconnected");
            } else {
                debug!(cid, "disconnect of a client without a session");
            }
            Ok(())
        })
    }

    /// Try again the session closes that did not fit in the DB queue, in
    /// order. Stop at the first close that does not fit.
    pub(super) fn retry_closes(&mut self) {
        let mut pending = std::mem::take(&mut self.pending_closes).into_iter();
        while let Some(close) = pending.next() {
            // Each OpenVPN start closes all sessions of the earlier runs.
            if close.run_id != self.run_id {
                continue;
            }
            if !self.submit_close(close) {
                self.pending_closes.push(close);
                self.pending_closes.extend(pending);
                return;
            }
        }
    }
}

fn addr(ev: &ClientEvent, ip: &str, port: &str) -> Option<String> {
    let ip = ev.env(ip)?;
    Some(match ev.env(port) {
        Some(p) => format!("{ip}:{p}"),
        None => ip.to_string(),
    })
}
