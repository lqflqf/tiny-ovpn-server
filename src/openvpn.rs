//! OpenVPN process helpers.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

/// OpenVPN binary (found through `PATH`).
pub const OPENVPN_BIN: &str = "openvpn";

/// Number of recent OpenVPN log lines kept for failure analysis.
const RECENT_LINES: usize = 64;

/// Log line from OpenVPN when the kernel has no DCO module.
const DCO_MISSING_NOTE: &str = "Kernel support for ovpn-dco missing";

/// A running OpenVPN process.
pub struct Child {
    pub pid: u32,
    /// `Some(status text)` when the process has stopped.
    pub exited: watch::Receiver<Option<String>>,
    /// Recent log lines.
    pub recent: Arc<Mutex<VecDeque<String>>>,
}

impl Child {
    /// Copy of the recent log lines.
    pub fn recent_lines(&self) -> Vec<String> {
        self.recent
            .lock()
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Return true if the process has stopped.
    pub fn has_exited(&self) -> bool {
        self.exited.borrow().is_some()
    }

    /// Wait until the process stops. Return false on timeout.
    pub async fn wait_exit(&mut self, timeout: Duration) -> bool {
        let wait = self.exited.wait_for(Option::is_some);
        matches!(tokio::time::timeout(timeout, wait).await, Ok(Ok(_)))
    }

    /// Send a signal to the process.
    pub fn signal(&self, sig: libc::c_int) {
        if let Ok(pid) = libc::pid_t::try_from(self.pid) {
            // SAFETY: kill has no memory safety requirements.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }
}

/// Start OpenVPN with a configuration file. Each output line is written to
/// stdout with the prefix `openvpn`.
pub fn spawn(openvpn: &str, conf: &Path) -> Result<Child> {
    let mut child = Command::new(openvpn)
        .arg("--config")
        .arg(conf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("cannot start {openvpn}"))?;
    let pid = child.id().context("OpenVPN has no process ID")?;
    let recent = Arc::new(Mutex::new(VecDeque::with_capacity(RECENT_LINES)));
    if let Some(out) = child.stdout.take() {
        tokio::spawn(forward_lines(out, recent.clone()));
    }
    if let Some(err) = child.stderr.take() {
        tokio::spawn(forward_lines(err, recent.clone()));
    }
    let (tx, exited) = watch::channel(None);
    tokio::spawn(async move {
        let text = match child.wait().await {
            Ok(status) => describe(status),
            Err(e) => format!("wait failed: {e}"),
        };
        let _ = tx.send(Some(text));
    });
    Ok(Child {
        pid,
        exited,
        recent,
    })
}

fn describe(status: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit code {code}"),
        (None, Some(sig)) => format!("signal {sig}"),
        _ => "unknown status".into(),
    }
}

async fn forward_lines(r: impl AsyncRead + Unpin, recent: Arc<Mutex<VecDeque<String>>>) {
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "openvpn {line}");
        }
        if let Ok(mut r) = recent.lock() {
            if r.len() == RECENT_LINES {
                r.pop_front();
            }
            r.push_back(line);
        }
    }
}

/// Return true if the log lines show a DCO error.
pub fn has_dco_error(lines: &[String]) -> bool {
    lines.iter().any(|l| {
        let l = l.to_ascii_lowercase();
        (l.contains("dco") || l.contains("netlink"))
            && (l.contains("error") || l.contains("fail") || l.contains("cannot"))
            && !l.contains(&DCO_MISSING_NOTE.to_ascii_lowercase())
    })
}

/// DCO state of the running OpenVPN.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DcoState {
    pub active: bool,
    pub reason: String,
}

impl Default for DcoState {
    fn default() -> Self {
        Self {
            active: false,
            reason: "OpenVPN is not running".into(),
        }
    }
}

/// Find the DCO state: wait until the interface exists, then read its type.
pub async fn detect_dco(
    dev: &str,
    recent: Arc<Mutex<VecDeque<String>>>,
    disabled: bool,
) -> DcoState {
    let sys = Path::new("/sys/class/net").join(dev);
    for _ in 0..150 {
        if sys.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let kind = link_kind(dev).await;
    let recent: Vec<String> = recent
        .lock()
        .map(|r| r.iter().cloned().collect())
        .unwrap_or_default();
    if kind.as_deref() == Some("ovpn") {
        return DcoState {
            active: true,
            reason: "kernel module ovpn in use".into(),
        };
    }
    let reason = if disabled {
        "turned off after DCO failures; run `tovpn server restart` to try again".to_string()
    } else if recent.iter().any(|l| l.contains(DCO_MISSING_NOTE)) {
        "kernel module ovpn is missing on the host".to_string()
    } else if kind.is_none() {
        format!("interface {dev} not found")
    } else {
        format!("OpenVPN uses a {} interface", kind.unwrap_or_default())
    };
    DcoState {
        active: false,
        reason,
    }
}

async fn link_kind(dev: &str) -> Option<String> {
    let out = Command::new("ip")
        .args(["-d", "-j", "link", "show", "dev", dev])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let kind = v.get(0)?.get("linkinfo")?.get("info_kind")?.as_str()?;
    Some(kind.to_string())
}

/// Delete a network interface if it exists.
pub async fn delete_iface(dev: &str) -> Result<()> {
    if !Path::new("/sys/class/net").join(dev).exists() {
        return Ok(());
    }
    let out = Command::new("ip")
        .args(["link", "delete", dev])
        .output()
        .await
        .context("cannot run ip")?;
    if !out.status.success() {
        bail!(
            "cannot delete interface {dev}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Stop an OpenVPN process that a previous daemon started (orphan).
///
/// The PID comes from the OpenVPN pid file. Only a process named `openvpn` is
/// stopped: SIGTERM, wait up to 5 s, then SIGKILL.
pub fn kill_orphan(pid_file: &Path) -> Result<bool> {
    let Ok(text) = std::fs::read_to_string(pid_file) else {
        return Ok(false);
    };
    let _ = std::fs::remove_file(pid_file);
    let Ok(pid) = text.trim().parse::<libc::pid_t>() else {
        return Ok(false);
    };
    if pid <= 1 || !is_openvpn(pid) {
        return Ok(false);
    }
    tracing::warn!(pid, "stopping an orphaned OpenVPN process");
    // SAFETY: kill has no memory safety requirements.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    for _ in 0..50 {
        if !is_openvpn(pid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: as above.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    for _ in 0..20 {
        if !is_openvpn(pid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("cannot stop the orphaned OpenVPN process {pid}")
}

fn is_openvpn(pid: libc::pid_t) -> bool {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // A zombie (state Z) is already stopped.
    let zombie = state
        .rsplit_once(')')
        .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'));
    comm.trim() == "openvpn" && !zombie
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dco_error_detection() {
        let missing = vec![
            "Note: Kernel support for ovpn-dco missing, disabling data channel offload."
                .to_string(),
        ];
        assert!(!has_dco_error(&missing));
        let err = vec!["ERROR: Cannot create DCO interface ovpn0: netlink error".to_string()];
        assert!(has_dco_error(&err));
        let bind = vec!["TCP/UDP: Socket bind failed on local address [AF_INET]0.0.0.0:1194: Address already in use".to_string()];
        assert!(!has_dco_error(&bind));
    }

    #[test]
    fn orphan_pid_file_for_other_process_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("openvpn.pid");
        std::fs::write(&pid_file, std::process::id().to_string()).unwrap();
        // This test process is not named "openvpn", so it is not stopped.
        assert!(!kill_orphan(&pid_file).unwrap());
        assert!(!pid_file.exists());
        assert!(!kill_orphan(&pid_file).unwrap());
    }
}
