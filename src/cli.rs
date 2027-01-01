//! CLI commands for the settings (`tovpn config`), the server operation
//! (`tovpn server`), the profiles (`tovpn profile`) and the sessions
//! (`tovpn session`).
//!
//! The `config` commands read and write the `settings` table directly. After a
//! change, they tell the daemon through the control socket. If the daemon does
//! not run, the value stays in the DB and applies at the next start.
//!
//! `profile list`, `profile show` and `profile export` read the DB directly.
//! All other profile and session commands send a request to the daemon.
//!
//! `server backup` also reads the DB directly.
//!
//! Only the daemon makes the DB, so the CLI does not make a new DB.

mod config;
mod format;
mod profile;
mod server;
mod session;

use std::io;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use config::*;
pub use profile::*;
pub use server::*;
pub use session::*;

use crate::control::{self, Request};
use crate::db;
use crate::paths::Paths;

/// Maximum time to wait for an answer from the daemon.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Open the DB for a CLI command. The daemon must have made the DB.
pub fn open_db(paths: &Paths) -> Result<Connection> {
    crate::fsutil::set_umask(0o077);
    db::open_existing(&paths.db())
}

/// Result of a request to the daemon.
#[derive(Debug, PartialEq)]
pub enum Reply {
    /// The daemon did the request. Contains the response data.
    Done(Value),
    /// The daemon does not run.
    DaemonDown,
}

/// Send a request to the daemon.
///
/// Return [`Reply::DaemonDown`] if the control socket is missing or nobody
/// listens on it. Return an error if the daemon cannot do the request.
pub async fn send(paths: &Paths, req: &Request) -> Result<Reply> {
    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, control::request(&paths.ctl_sock(), req))
        .await
    {
        Err(_) => {
            return Err(anyhow!(
                "the daemon did not answer in {} s",
                REQUEST_TIMEOUT.as_secs()
            ));
        }
        Ok(Err(e)) if daemon_down(&e) => return Ok(Reply::DaemonDown),
        Ok(r) => r?,
    };
    if resp.ok {
        Ok(Reply::Done(resp.data.unwrap_or(Value::Null)))
    } else {
        Err(anyhow!(
            "{}",
            resp.error
                .unwrap_or_else(|| "the daemon gave an error".to_string())
        ))
    }
}

fn daemon_down(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            )
        })
    })
}

/// Send a request that needs the daemon. Return the response data.
async fn request<T: DeserializeOwned>(paths: &Paths, req: &Request) -> Result<T> {
    match send(paths, req).await? {
        Reply::Done(v) => serde_json::from_value(v).context("invalid response from the daemon"),
        Reply::DaemonDown => Err(anyhow!("the daemon does not run. Start the server first")),
    }
}

#[cfg(test)]
mod tests;
