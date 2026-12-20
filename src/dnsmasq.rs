//! dnsmasq control through s6.

use std::path::Path;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::paths::Paths;

/// Write the `servers` file (0644, not secret).
pub fn write_servers(paths: &Paths, upstreams: &str) -> Result<()> {
    let ips = crate::settings::parse_upstreams(upstreams);
    let text = crate::render::dnsmasq_servers(&ips);
    crate::fsutil::atomic_write(&paths.dnsmasq_servers(), text.as_bytes(), 0o644)
}

/// Tell dnsmasq to read the `servers` file again (SIGHUP through s6).
pub async fn reload(service: &Path) -> Result<()> {
    let out = Command::new("s6-svc")
        .arg("-h")
        .arg(service)
        .output()
        .await
        .context("cannot run s6-svc")?;
    if !out.status.success() {
        bail!(
            "s6-svc -h failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// State of an s6 service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    Up,
    Down,
    /// The state is not known. A newer daemon can send a state that this CLI
    /// does not know: it is also `Unknown`.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Display for ServiceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServiceState::Up => "up",
            ServiceState::Down => "down",
            ServiceState::Unknown => "unknown",
        })
    }
}

/// dnsmasq state from `s6-svstat`.
pub async fn state(service: &Path) -> ServiceState {
    match Command::new("s6-svstat")
        .args(["-o", "up"])
        .arg(service)
        .output()
        .await
    {
        Ok(out) => parse_state(out.status.success(), &out.stdout),
        Err(_) => ServiceState::Unknown,
    }
}

/// The state from the result of `s6-svstat -o up`. If the command failed,
/// the state is not known.
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool is the success of the command, with the same name"
fn parse_state(success: bool, stdout: &[u8]) -> ServiceState {
    if !success {
        return ServiceState::Unknown;
    }
    match String::from_utf8_lossy(stdout).trim() {
        "true" => ServiceState::Up,
        "false" => ServiceState::Down,
        _ => ServiceState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_from_s6_svstat() {
        assert_eq!(parse_state(true, b"true\n"), ServiceState::Up);
        assert_eq!(parse_state(true, b"false\n"), ServiceState::Down);
        assert_eq!(parse_state(true, b""), ServiceState::Unknown);
        assert_eq!(parse_state(false, b"false\n"), ServiceState::Unknown);
    }

    #[test]
    fn state_json_is_lowercase() {
        let json = serde_json::to_string(&ServiceState::Up).unwrap();
        assert_eq!(json, "\"up\"");
        let s: ServiceState = serde_json::from_str("\"restarting\"").unwrap();
        assert_eq!(s, ServiceState::Unknown);
    }
}
