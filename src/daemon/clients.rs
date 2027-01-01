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

/// A session close: a DISCONNECT event at time `at`, with the byte counts.
#[derive(Debug, Clone, Copy)]
pub(super) struct Close {
    run_id: i64,
    cid: u64,
    at: i64,
    bytes: Option<(u64, u64)>,
    /// Number of times that the DB could not close the session.
    failures: u32,
}

/// Try to close a session this number of times. The next OpenVPN start
/// closes all sessions that are still open.
const MAX_CLOSE_FAILURES: u32 = 10;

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
    fn spawn_check<T, F>(&self, check: F, event: impl FnOnce(Check<T>) -> Event + Send + 'static)
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let pending = self.db.enqueue(check);
        let events = self.events.clone();
        tokio::spawn(async move {
            let result = match pending {
                Err(e) => Check::Unavailable(format!("database error: {e:#}")),
                Ok(rx) => match tokio::time::timeout(AUTH_TIMEOUT, db::worker::receive(rx)).await {
                    Ok(Ok(d)) => Check::Done(d),
                    Ok(Err(e)) => Check::Unavailable(format!("database error: {e:#}")),
                    Err(_) => Check::Unavailable("database timeout".into()),
                },
            };
            if events.send(event(result)).await.is_err() {
                debug!("the main loop stopped; client check result not used");
            }
        });
    }

    pub(super) fn on_connect(&self, ev: ClientEvent) {
        let Some(run_id) = self.run_id() else { return };
        let (cid, kid) = (ev.cid, ev.kid.unwrap_or(0));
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
        if Some(run_id) != self.run_id() {
            debug!(cid, "check result of an earlier OpenVPN run; not used");
            return;
        }
        let real = real.as_deref().unwrap_or("-");
        match check {
            Check::Done((Decision::Allow { profile_name, .. }, ciphers)) => {
                if self.send_client_auth(cid, kid, &ciphers).await {
                    info!(profile = %profile_name, real, cid, %ciphers, "client authorized");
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
                // The check can open the session after the time limit. Close
                // it again. This DB job runs after the check.
                self.close_session(cid, None);
            }
        }
    }

    pub(super) fn on_reauth(&self, ev: ClientEvent) {
        let Some(run_id) = self.run_id() else { return };
        let (cid, kid) = (ev.cid, ev.kid.unwrap_or(0));
        let env = ev.env;
        self.spawn_check(
            move |c| auth_decision(c, &env, crate::now()),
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
        if Some(run_id) != self.run_id() {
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
        let Some(run_id) = self.run_id() else { return };
        let cid = ev.cid;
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
        // Without final byte counts, use the last sample.
        let sample = self.run.as_mut().and_then(|r| r.take_client_counts(ev.cid));
        self.close_session(ev.cid, bytes.or(sample));
    }

    /// Close a session of the current OpenVPN run. If this fails, try again.
    fn close_session(&mut self, cid: u64, bytes: Option<(u64, u64)>) {
        let Some(run_id) = self.run_id() else { return };
        let close = Close {
            run_id,
            cid,
            at: crate::now(),
            bytes,
            failures: 0,
        };
        if !self.submit_close(close) {
            self.pending_closes.push(close);
        }
    }

    /// After an OpenVPN stop: store the byte counts and the closes that are
    /// not in the DB yet, then close all sessions, in one DB job. `last` is
    /// the number and the byte counts of the stopped run. Return the number of
    /// sessions that were still open.
    pub(super) async fn close_all_sessions(
        &mut self,
        last: Option<(i64, Vec<db::ByteCount>)>,
    ) -> Result<usize> {
        let closes = std::mem::take(&mut self.pending_closes);
        self.db
            .call(move |c| {
                if let Some((run_id, counts)) = last {
                    if let Err(e) = db::sessions_bytes(c, run_id, &counts) {
                        warn!("cannot store the last byte counts: {e:#}");
                    }
                    for s in closes.iter().filter(|s| s.run_id == run_id) {
                        if let Err(e) = db::session_close(c, run_id, s.cid, s.at, s.bytes) {
                            warn!(cid = s.cid, "cannot close the session: {e:#}");
                        }
                    }
                }
                db::sessions_close_all(c, crate::now())
            })
            .await
    }

    /// Put a session close in the DB queue. Return false if the queue is
    /// full. If the DB cannot close the session, the main loop gets an
    /// [`Event::CloseFailed`].
    fn submit_close(&self, close: Close) -> bool {
        let cid = close.cid;
        let pending = self.db.enqueue(move |c| {
            if db::session_close(c, close.run_id, cid, close.at, close.bytes)? {
                info!(cid, "client disconnected");
            } else {
                debug!(cid, "disconnect of a client without a session");
            }
            Ok(())
        });
        let rx = match pending {
            Ok(rx) => rx,
            Err(e) => {
                warn!(cid, "cannot close the session: {e:#}");
                return false;
            }
        };
        let events = self.events.clone();
        tokio::spawn(async move {
            if let Err(e) = db::worker::receive(rx).await {
                warn!(cid, "cannot close the session: {e:#}");
                if events.send(Event::CloseFailed(close)).await.is_err() {
                    debug!("the main loop stopped; the session close is not done again");
                }
            }
        });
        true
    }

    /// Keep a session close that failed for the next retry.
    pub(super) fn on_close_failed(&mut self, mut close: Close) {
        close.failures += 1;
        if close.failures < MAX_CLOSE_FAILURES {
            self.pending_closes.push(close);
        } else {
            warn!(
                cid = close.cid,
                "the session stays open in the DB until the next OpenVPN start"
            );
        }
    }

    /// Try again the session closes that failed, in order. Stop at the first
    /// close that does not fit in the DB queue.
    pub(super) fn retry_closes(&mut self) {
        let mut pending = std::mem::take(&mut self.pending_closes).into_iter();
        while let Some(close) = pending.next() {
            // Each OpenVPN start closes all sessions of the earlier runs.
            if Some(close.run_id) != self.run_id() {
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
