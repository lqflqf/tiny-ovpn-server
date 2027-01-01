//! Control requests. Each request runs in its own task, so that the main loop
//! continues to answer OpenVPN. A task that must send management commands
//! gives an [`Outcome`] back to the main loop.

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::oneshot;

use tracing::{debug, error, info, warn};

use super::{Daemon, Event, Run, dco};

use crate::control::{Incoming, ProfileChangeResult, Request, Response, StatusInfo};
use crate::db::{self, DbWorker, Profile, Session};
use crate::logging;
use crate::openvpn::DcoState;
use crate::paths::Paths;
use crate::settings::{self, Apply};
use crate::{dnsmasq, mgmt, pki, profiles};

/// What a control task needs.
#[derive(Clone)]
pub(super) struct Ctx {
    pub db: DbWorker,
    pub paths: Paths,
    pub openvpn: String,
    pub dnsmasq: dnsmasq::Control,
    pub log: logging::Handle,
    /// Only one setting change applies at a time, so that the last value
    /// in the DB is the value that applies. The check of the tunnel DNS also
    /// holds it, so that a reload does not disturb a dnsmasq restart.
    pub settings_lock: Arc<tokio::sync::Mutex<()>>,
    /// The current OpenVPN run. After a crash of the daemon, the DB can have
    /// open sessions of an earlier run until OpenVPN starts again.
    pub run_id: Option<i64>,
}

/// Result of a control task.
pub(super) enum Outcome {
    /// Send this response.
    Reply(Response),
    /// A profile changed and the change is committed. Disconnect `sessions`
    /// with HALT, then send a [`crate::control::ProfileChangeResult`].
    /// `sessions` is the result of the session lookup and `crl` is the result
    /// of the CRL write. Both run after the commit, so their errors do not
    /// stop the operation.
    ProfileChanged {
        profile: Profile,
        sessions: std::result::Result<Vec<Session>, String>,
        crl: std::result::Result<(), String>,
    },
    /// Disconnect this session without HALT.
    KillSession(Session),
}

/// The state of the OpenVPN run that the status shows. The default is for a
/// stopped OpenVPN.
#[derive(Default)]
pub(super) struct Snapshot {
    openvpn_running: bool,
    dco: DcoState,
    server_not_after: Option<i64>,
    /// Tunnel address of the server.
    server_ip: Option<Ipv4Addr>,
}

impl Snapshot {
    fn new(run: &Run) -> Self {
        Self {
            openvpn_running: run.is_up(),
            dco: run.dco.clone(),
            server_not_after: Some(run.server_not_after),
            server_ip: Some(run.server_ip),
        }
    }
}

/// Run a request. The main loop handles `status` and `server_restart`.
pub(super) async fn run(ctx: Ctx, req: Request) -> Result<Outcome> {
    let reply = |data| Ok(Outcome::Reply(data));
    match req {
        Request::Status | Request::ServerRestart => {
            bail!("the main loop handles this request")
        }
        Request::SettingChanged(key) => {
            setting_changed(&ctx, &key).await?;
            reply(Response::ok(json!({ "key": key })))
        }
        Request::ProfileAdd {
            name,
            expires_days,
            note,
        } => {
            let req = profiles::AddRequest {
                name,
                days: expires_days,
                note,
            };
            let p = profiles::add(&ctx.db, &ctx.paths, &ctx.openvpn, req).await?;
            info!(id = p.id, profile = %p.name, "profile added");
            reply(Response::ok(&p))
        }
        Request::ProfileRenew { id, expires_days } => {
            let (p, old) =
                profiles::renew(&ctx.db, &ctx.paths, &ctx.openvpn, id, expires_days).await?;
            info!(id, profile = %p.name, "profile renewed");
            let paths = ctx.paths;
            ctx.db
                .call(move |conn| {
                    after_crl_change(conn, &paths, p, |conn| {
                        let mut out = Vec::new();
                        for serial in &old {
                            out.extend(db::sessions_open(conn, None, Some(serial))?);
                        }
                        Ok(out)
                    })
                })
                .await
        }
        Request::ProfileDeactivate { id } => {
            change(
                ctx,
                id,
                profiles::deactivate,
                "profile deactivated",
                move |c| db::sessions_open(c, Some(id), None),
            )
            .await
        }
        Request::ProfileActivate { id } => {
            change(ctx, id, profiles::activate, "profile activated", |_| {
                Ok(Vec::new())
            })
            .await
        }
        Request::ProfileDelete { id } => {
            change(ctx, id, profiles::delete, "profile deleted", |_| {
                Ok(Vec::new())
            })
            .await
        }
        Request::SessionList { profile } => {
            let sessions = ctx
                .db
                .call(move |conn| {
                    if let Some(id) = profile {
                        profiles::get(conn, id)?;
                    }
                    let mut open = db::sessions_open(conn, profile, None)?;
                    open.retain(|s| Some(s.run_id) == ctx.run_id);
                    Ok(open)
                })
                .await?;
            reply(Response::ok(sessions))
        }
        Request::SessionKill { id } => {
            let s = ctx
                .db
                .call(move |conn| db::session_by_id(conn, id))
                .await?
                .with_context(|| format!("no session {id}"))?;
            Ok(Outcome::KillSession(s))
        }
    }
}

/// Change a profile with `f`, then write the CRL and find the sessions to
/// disconnect, all in one DB job.
async fn change(
    ctx: Ctx,
    id: i64,
    f: fn(&Connection, i64) -> Result<Profile>,
    done: &'static str,
    sessions: impl FnOnce(&Connection) -> Result<Vec<Session>> + Send + 'static,
) -> Result<Outcome> {
    let paths = ctx.paths;
    ctx.db
        .call(move |conn| {
            let p = f(conn, id)?;
            info!(id, profile = %p.name, "{done}");
            after_crl_change(conn, &paths, p, sessions)
        })
        .await
}

/// After a DB change that changes the CRL: write the CRL and find the
/// sessions to disconnect.
///
/// An error of the CRL write or of the session lookup does not stop the
/// operation: the DB change is committed, and the client-auth check uses the
/// DB. The main loop disconnects the sessions that it found and reports the
/// errors.
fn after_crl_change(
    conn: &Connection,
    paths: &Paths,
    profile: Profile,
    sessions: impl FnOnce(&Connection) -> Result<Vec<Session>>,
) -> Result<Outcome> {
    let crl = profiles::rebuild_crl(conn, paths).map_err(|e| format!("{e:#}"));
    Ok(Outcome::ProfileChanged {
        profile,
        sessions: sessions(conn).map_err(|e| format!("{e:#}")),
        crl,
    })
}

async fn setting_changed(ctx: &Ctx, key: &str) -> Result<()> {
    let _applying = ctx.settings_lock.lock().await;
    let read = |key: &'static str| ctx.db.call(move |conn| db::get_setting(conn, key));
    match key {
        settings::LOG_LEVEL => {
            let level = read(settings::LOG_LEVEL).await?;
            ctx.log.set_level(&level)?;
            info!(%level, "log level changed");
        }
        settings::DNS_UPSTREAMS => {
            let upstreams = read(settings::DNS_UPSTREAMS).await?;
            // The write waits for the disk, so do not block the runtime.
            let paths = ctx.paths.clone();
            let upstreams = tokio::task::spawn_blocking(move || {
                dnsmasq::write_servers(&paths, &upstreams).map(|()| upstreams)
            })
            .await??;
            ctx.dnsmasq.reload().await?;
            info!(%upstreams, "DNS upstream servers changed");
        }
        _ => match settings::find(key).map(|d| d.apply) {
            Some(Apply::NewConnections) => {
                info!(key, "setting changed; it applies to new connections");
            }
            Some(Apply::NextStart) => {
                info!(key, "setting changed; it applies at the next OpenVPN start");
            }
            Some(Apply::NextExport) => {
                debug!(
                    key,
                    "setting changed; it applies at the next profile export"
                );
            }
            Some(Apply::Now { .. }) => bail!("the daemon cannot apply the setting '{key}'"),
            None => bail!("unknown setting '{key}'"),
        },
    }
    Ok(())
}

/// Get the server status.
pub(super) async fn status(ctx: Ctx, snap: Snapshot) -> Result<StatusInfo> {
    let (stored_not_after, ca_cert, sessions, public_host) = ctx
        .db
        .call(move |conn| {
            let row = db::pki_require(conn)?;
            Ok((
                row.server_not_after,
                row.ca_cert,
                db::sessions_open_total(conn, ctx.run_id)?,
                db::get_setting(conn, settings::PUBLIC_HOST)?,
            ))
        })
        .await?;
    let dnsmasq = ctx.dnsmasq.state().await;
    let dns_listening = match snap.server_ip {
        Some(ip) => ctx.dnsmasq.listens_on(ip).await,
        None => false,
    };
    let running = snap.server_not_after.filter(|_| snap.openvpn_running);
    Ok(StatusInfo {
        version: crate::version().to_string(),
        openvpn_running: snap.openvpn_running,
        dco: snap.dco,
        dnsmasq,
        dns_listening,
        sessions,
        server_cert_not_after: running.unwrap_or(stored_not_after),
        next_server_cert_not_after: running
            .filter(|r| *r != stored_not_after)
            .map(|_| stored_not_after),
        ca_not_after: pki::cert_not_after(&ca_cert)?,
        public_host,
        healthy: snap.openvpn_running && dnsmasq == dnsmasq::ServiceState::Up && dns_listening,
    })
}

/// Number of sessions that a disconnect command was sent to, or not.
#[derive(Debug, Default, Clone, Copy)]
struct Kills {
    sent: usize,
    failed: usize,
}

impl Daemon {
    /// Send `client-kill` to the sessions of the current OpenVPN run.
    // ohmyrust:allow RAW_BOOL_PARAM reason="private method; halt adds the HALT keyword of client-kill"
    async fn kill_sessions(&mut self, sessions: &[Session], halt: bool) -> Kills {
        let mut kills = Kills::default();
        let run_id = self.run_id();
        for s in sessions.iter().filter(|s| Some(s.run_id) == run_id) {
            match self.send(&mgmt::cmd_client_kill(s.mgmt_cid, halt)).await {
                Ok(()) => kills.sent += 1,
                Err(e) => {
                    warn!(session = s.id, "cannot disconnect the session: {e:#}");
                    kills.failed += 1;
                }
            }
        }
        kills
    }

    /// Disconnect one session without HALT.
    async fn kill_session(&mut self, s: &Session) -> Result<()> {
        if s.disconnected_at.is_some() || Some(s.run_id) != self.run_id() {
            bail!("session {} is not active", s.id);
        }
        self.send(&mgmt::cmd_client_kill(s.mgmt_cid, false))
            .await
            .with_context(|| format!("cannot disconnect session {}", s.id))?;
        info!(session = s.id, profile = %s.profile_name, "disconnect command sent");
        Ok(())
    }

    fn ctl_ctx(&self) -> Ctx {
        Ctx {
            db: self.db.clone(),
            paths: self.paths.clone(),
            openvpn: self.tools.openvpn.clone(),
            dnsmasq: self.dnsmasq_control(),
            log: self.log.clone(),
            settings_lock: Arc::clone(&self.settings_lock),
            run_id: self.run_id(),
        }
    }

    /// Start a control request. Return true if OpenVPN must restart.
    pub(super) fn on_ctl(&mut self, inc: Incoming) -> bool {
        debug!(request = %inc.request, "control request");
        match inc.request {
            Request::ServerRestart => {
                self.disable_dco = false;
                self.dco_failures = dco::Failures::default();
                send_reply(inc.reply, Response::ok(json!({"restarting": true})));
                return true;
            }
            Request::Status => {
                let snap = self.run.as_ref().map(Snapshot::new).unwrap_or_default();
                let ctx = self.ctl_ctx();
                tokio::spawn(async move {
                    let response = match status(ctx, snap).await {
                        Ok(s) => Response::ok(s),
                        Err(e) => Response::err(format!("{e:#}")),
                    };
                    send_reply(inc.reply, response);
                });
            }
            request => {
                self.ctl_pending += 1;
                let ctx = self.ctl_ctx();
                let events = self.events.clone();
                tokio::spawn(async move {
                    let result = run(ctx, request).await;
                    let reply = inc.reply;
                    if events.send(Event::Ctl { reply, result }).await.is_err() {
                        debug!("the main loop stopped; control result not used");
                    }
                });
            }
        }
        false
    }

    pub(super) async fn on_ctl_done(&mut self, result: Result<Outcome>) -> Response {
        match result {
            Err(e) => Response::err(format!("{e:#}")),
            Ok(Outcome::Reply(r)) => r,
            Ok(Outcome::KillSession(s)) => match self.kill_session(&s).await {
                Ok(()) => Response::ok(json!({ "killed": s.id })),
                Err(e) => Response::err(format!("{e:#}")),
            },
            Ok(Outcome::ProfileChanged {
                profile,
                sessions,
                crl,
            }) => {
                if let Err(e) = &crl {
                    error!("cannot write the CRL: {e}; the daemon tries again in one hour");
                    self.crl_failed = true;
                } else {
                    self.last_crl = Instant::now();
                    self.crl_failed = false;
                }
                // Disconnect the sessions also if the CRL write failed: the
                // DB change is committed, and the client check uses the DB.
                let kills = match &sessions {
                    Ok(s) => self.kill_sessions(s, true).await,
                    Err(e) => {
                        error!("cannot find the sessions to disconnect: {e}");
                        Kills::default()
                    }
                };
                change_response(profile, kills, sessions.err(), crl.err())
            }
        }
    }
}

/// The response to a committed profile change. `lookup` is the error of the
/// session lookup and `crl` is the error of the CRL write.
fn change_response(
    profile: Profile,
    kills: Kills,
    lookup: Option<String>,
    crl: Option<String>,
) -> Response {
    let mut problems = Vec::new();
    if let Some(e) = lookup {
        problems.push(format!(
            "it cannot find the sessions to disconnect: {e}. \
             Run `tovpn server restart` to disconnect all sessions"
        ));
    }
    if let Some(e) = crl {
        problems.push(format!(
            "it cannot write the CRL: {e}. It tries again in one hour"
        ));
    }
    if problems.is_empty() {
        return Response::ok(ProfileChangeResult {
            profile,
            disconnected: kills.sent,
            not_disconnected: kills.failed,
        });
    }
    Response::err(format!(
        "the change is saved and the daemon sent a disconnect command to {} session(s), but {}",
        kills.sent,
        problems.join("; and ")
    ))
}

pub(super) fn send_reply(reply: oneshot::Sender<Response>, response: Response) {
    if reply.send(response).is_err() {
        debug!("the control client closed the connection before the reply");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::tests::pki_db;

    fn profile(conn: &Connection) -> Profile {
        let id = db::profile_insert(
            conn,
            &db::NewProfile {
                name: "alice",
                created_at: 0,
                expires_at: i64::MAX,
                note: None,
            },
        )
        .unwrap();
        profiles::get(conn, id).unwrap()
    }

    #[test]
    fn lookup_error_keeps_the_committed_change() {
        let (conn, _) = pki_db();
        let p = profile(&conn);
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::with_roots(dir.path(), dir.path());
        std::fs::create_dir_all(&paths.crl_dir).unwrap();
        let outcome = after_crl_change(&conn, &paths, p, |_| anyhow::bail!("boom")).unwrap();
        let Outcome::ProfileChanged { sessions, crl, .. } = outcome else {
            panic!("not a profile change");
        };
        assert_eq!(sessions.unwrap_err(), "boom");
        assert!(crl.is_ok());
        assert!(paths.crl().exists());
    }

    #[test]
    fn change_response_reports_each_problem() {
        let (conn, _) = pki_db();
        let p = profile(&conn);
        let kills = Kills { sent: 2, failed: 0 };
        let ok = change_response(p.clone(), kills, None, None);
        assert!(ok.ok);
        let err = change_response(p, kills, Some("boom".into()), Some("disk full".into()));
        let msg = err.error.unwrap();
        assert!(msg.starts_with("the change is saved"), "{msg}");
        assert!(
            msg.contains("cannot find the sessions to disconnect: boom"),
            "{msg}"
        );
        assert!(msg.contains("cannot write the CRL: disk full"), "{msg}");
    }
}
