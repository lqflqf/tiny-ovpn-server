//! dnsmasq control through s6.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::Command;
use tracing::{debug, error, info, warn};

use crate::paths::Paths;

const DNS_PORT: u16 = 53;
/// Maximum time of an `s6-svc` or `s6-svstat` command.
const SVC_TIMEOUT: Duration = Duration::from_secs(2);
/// After the start of the tunnel, dnsmasq listens in much less than this time.
const SETTLE_TIME: Duration = Duration::from_secs(1);
/// Wait this long for dnsmasq after a restart. s6 can wait 1 s before it
/// starts a service again.
const RESTART_TIME: Duration = Duration::from_secs(3);
const MAX_RESTARTS: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Write the main configuration (0644, not secret).
pub fn write_conf(paths: &Paths) -> Result<()> {
    let text = crate::render::dnsmasq_conf(paths);
    crate::fsutil::atomic_write(&paths.dnsmasq_conf(), text.as_bytes(), 0o644)
}

/// Write the `servers` file (0644, not secret).
pub fn write_servers(paths: &Paths, upstreams: &str) -> Result<()> {
    let ips = crate::settings::parse_upstreams(upstreams);
    let text = crate::render::dnsmasq_servers(&ips);
    crate::fsutil::atomic_write(&paths.dnsmasq_servers(), text.as_bytes(), 0o644)
}

/// Control of the dnsmasq service.
#[derive(Debug, Clone)]
pub struct Control {
    /// The `s6-svc` program.
    pub s6_svc: String,
    /// The `s6-svstat` program.
    pub s6_svstat: String,
    /// The s6 service directory.
    pub service: PathBuf,
    /// The directory with the socket tables `udp` and `tcp`.
    pub proc_net: PathBuf,
}

impl Control {
    /// Tell dnsmasq to read the `servers` file again (SIGHUP through s6).
    pub async fn reload(&self) -> Result<()> {
        self.svc("-h").await
    }

    async fn svc(&self, action: &str) -> Result<()> {
        let output = Command::new(&self.s6_svc)
            .arg(action)
            .arg(&self.service)
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(SVC_TIMEOUT, output)
            .await
            .with_context(|| format!("s6-svc {action}: timeout"))?
            .context("cannot run s6-svc")?;
        if !out.status.success() {
            bail!(
                "s6-svc {action} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// The state of the service from `s6-svstat`. If there is no answer in
    /// [`SVC_TIMEOUT`], the state is not known.
    pub async fn state(&self) -> ServiceState {
        let output = Command::new(&self.s6_svstat)
            .args(["-o", "up"])
            .arg(&self.service)
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(SVC_TIMEOUT, output).await {
            Ok(Ok(out)) => parse_state(out.status.success(), &out.stdout),
            Ok(Err(e)) => {
                debug!("cannot run s6-svstat: {e}");
                ServiceState::Unknown
            }
            Err(_) => {
                warn!("s6-svstat: timeout");
                ServiceState::Unknown
            }
        }
    }

    /// True if a process listens on port 53 of `ip`, on UDP and on TCP.
    pub async fn listens_on(&self, ip: Ipv4Addr) -> bool {
        for (table, state) in [("udp", UDP_OPEN), ("tcp", TCP_LISTEN)] {
            let path = self.proc_net.join(table);
            match tokio::fs::read_to_string(&path).await {
                Ok(text) if has_socket(&text, ip, state) => {}
                Ok(_) => return false,
                Err(e) => {
                    debug!(path = %path.display(), error = %e, "cannot read the socket table");
                    return false;
                }
            }
        }
        true
    }

    async fn wait_listening(&self, ip: Ipv4Addr, time: Duration) -> bool {
        let poll = async {
            while !self.listens_on(ip).await {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        };
        tokio::time::timeout(time, poll).await.is_ok()
    }

    /// Make sure that dnsmasq listens on `ip`, the tunnel address of the
    /// server. With `bind-dynamic`, dnsmasq sometimes does not see the new
    /// address after an OpenVPN start, and only a restart repairs that.
    pub async fn ensure_listening(&self, ip: Ipv4Addr) {
        if self.wait_listening(ip, SETTLE_TIME).await {
            debug!(%ip, "dnsmasq listens on the tunnel address");
            return;
        }
        for _ in 0..MAX_RESTARTS {
            warn!(%ip, "dnsmasq does not listen on the tunnel address; restarting it");
            // If the service is down, s6-svc does nothing and s6 starts it.
            if let Err(e) = self.svc("-r").await {
                warn!("cannot restart dnsmasq: {e:#}");
            }
            if self.wait_listening(ip, RESTART_TIME).await {
                info!(%ip, "dnsmasq listens on the tunnel address now");
                return;
            }
        }
        error!(
            %ip,
            "dnsmasq does not listen on the tunnel address, so DNS in the tunnel does not work; run `tovpn server restart` to try again"
        );
    }
}

/// Socket states in the kernel tables (`TCP_CLOSE` and `TCP_LISTEN`).
const UDP_OPEN: &str = "07";
const TCP_LISTEN: &str = "0A";

/// True if the table (`/proc/net/udp` or `/proc/net/tcp`) has a socket on
/// port 53 of `ip` in this state.
fn has_socket(table: &str, ip: Ipv4Addr, state: &str) -> bool {
    // The kernel writes the address as a number in the native byte order.
    let local = format!("{:08X}:{DNS_PORT:04X}", u32::from_ne_bytes(ip.octets()));
    table.lines().skip(1).any(|line| {
        let mut fields = line.split_whitespace().skip(1);
        fields.next() == Some(local.as_str()) && fields.nth(1) == Some(state)
    })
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
    fn socket_tables() {
        let ip = Ipv4Addr::new(10, 13, 20, 1);
        let addr = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
        let table = |local: &str, state: &str| {
            format!(
                "  sl  local_address rem_address   st tx_queue rx_queue\n   \
                 0: 0100007F:0035 00000000:0000 {state} 00000000:00000000\n   \
                 1: {local} 00000000:0000 {state} 00000000:00000000\n"
            )
        };
        let here = format!("{}:0035", addr(ip));
        assert!(has_socket(&table(&here, "07"), ip, UDP_OPEN));
        assert!(has_socket(&table(&here, "0A"), ip, TCP_LISTEN));
        // A connection is not a listener.
        assert!(!has_socket(&table(&here, "01"), ip, TCP_LISTEN));
        let other_port = format!("{}:0036", addr(ip));
        assert!(!has_socket(&table(&other_port, "07"), ip, UDP_OPEN));
        let other_ip = format!("{}:0035", addr(Ipv4Addr::new(10, 13, 20, 2)));
        assert!(!has_socket(&table(&other_ip, "07"), ip, UDP_OPEN));
        assert!(!has_socket("", ip, UDP_OPEN));
    }

    /// The real kernel table has the format that `has_socket` reads.
    #[test]
    fn kernel_table_format() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let table = std::fs::read_to_string("/proc/net/udp").unwrap();
        let table = table.replace(&format!(":{port:04X} "), ":0035 ");
        assert!(has_socket(&table, Ipv4Addr::LOCALHOST, UDP_OPEN));
    }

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
