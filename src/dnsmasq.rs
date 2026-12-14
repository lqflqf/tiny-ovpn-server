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

/// dnsmasq state from `s6-svstat`: `up`, `down` or `unknown`.
pub async fn state(service: &Path) -> &'static str {
    match Command::new("s6-svstat")
        .args(["-o", "up"])
        .arg(service)
        .output()
        .await
    {
        Ok(out) => parse_state(out.status.success(), &out.stdout),
        Err(_) => "unknown",
    }
}

/// The state from the result of `s6-svstat -o up`. If the command failed,
/// the state is not known.
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool is the success of the command, with the same name"
fn parse_state(success: bool, stdout: &[u8]) -> &'static str {
    if !success {
        return "unknown";
    }
    match String::from_utf8_lossy(stdout).trim() {
        "true" => "up",
        "false" => "down",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_from_s6_svstat() {
        assert_eq!(parse_state(true, b"true\n"), "up");
        assert_eq!(parse_state(true, b"false\n"), "down");
        assert_eq!(parse_state(true, b""), "unknown");
        assert_eq!(parse_state(false, b"false\n"), "unknown");
    }
}
