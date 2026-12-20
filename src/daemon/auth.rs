//! Client checks: the decisions for CONNECT and REAUTH.

use std::collections::HashMap;

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::{db, pki, settings};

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
    if cert.status != db::CertStatus::Active {
        return Ok(Decision::Deny(format!("certificate is {}", cert.status)));
    }
    if cert.not_after <= now {
        return Ok(Decision::Deny("certificate has expired".into()));
    }
    let Some(profile) = db::profile_by_id(conn, cert.profile_id)? else {
        return Ok(Decision::Deny("unknown profile".into()));
    };
    if profile.status != db::ProfileStatus::Active {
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

/// Check a new client ([`auth_decision`]) and get its `data-ciphers` list
/// from `server.data_cipher`. A stored value that is not valid is an error,
/// so the daemon denies the client for a short time.
pub fn connect_decision(
    conn: &Connection,
    env: &HashMap<String, String>,
    now: i64,
) -> Result<(Decision, String)> {
    let preferred = db::get_setting(conn, settings::DATA_CIPHER)?;
    let ciphers = settings::data_ciphers(&preferred)
        .with_context(|| format!("invalid value of {}", settings::DATA_CIPHER))?;
    Ok((auth_decision(conn, env, now)?, ciphers))
}

/// A CONNECT event for the DB thread.
pub(super) struct Connect {
    pub run_id: i64,
    pub cid: u64,
    pub env: HashMap<String, String>,
    pub real: Option<String>,
    /// Time of the CONNECT event. The session starts at this time, also if
    /// the DB job runs later.
    pub at: i64,
}

/// Check a new client ([`connect_decision`]). If the client is allowed, open
/// its session in the same DB job, so that the session exists before the
/// daemon sends `client-auth`. The checks use `now`, the time of the job.
pub(super) fn connect_job(conn: &Connection, c: &Connect, now: i64) -> Result<(Decision, String)> {
    let (decision, ciphers) = connect_decision(conn, &c.env, now)?;
    if let Decision::Allow {
        profile_id, serial, ..
    } = &decision
    {
        db::session_open(
            conn,
            c.run_id,
            c.cid,
            *profile_id,
            serial,
            c.real.as_deref(),
            c.at,
        )
        .context("cannot store the session")?;
    }
    Ok((decision, ciphers))
}
