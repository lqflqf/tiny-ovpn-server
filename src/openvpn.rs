//! OpenVPN process helpers.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::{Path, PathBuf};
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

/// After OpenVPN stops, wait at most this long for its last output lines.
const LOG_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// The last [`RECENT_LINES`] log lines of OpenVPN. Clones share the lines.
#[derive(Debug, Clone, Default)]
pub struct RecentLines(Arc<Mutex<VecDeque<String>>>);

impl RecentLines {
    fn push(&self, line: String) {
        if let Ok(mut r) = self.0.lock() {
            if r.len() == RECENT_LINES {
                r.pop_front();
            }
            r.push_back(line);
        }
    }

    /// Copy of the lines, oldest first.
    pub fn snapshot(&self) -> Vec<String> {
        self.0
            .lock()
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// A running OpenVPN process.
pub struct Child {
    pub pid: u32,
    /// `Some(status text)` when the process has stopped.
    pub exited: watch::Receiver<Option<String>>,
    /// Recent log lines.
    pub recent: RecentLines,
    /// True when the stdout and stderr of the process have ended.
    output_ended: watch::Receiver<bool>,
}

impl Child {
    /// The recent log lines after the output of the stopped process has
    /// ended. Wait at most [`LOG_DRAIN_TIMEOUT`] for the end, because the
    /// last lines can arrive after the exit.
    pub async fn final_lines(&mut self) -> Vec<String> {
        let wait = self.output_ended.wait_for(|ended| *ended);
        if !matches!(
            tokio::time::timeout(LOG_DRAIN_TIMEOUT, wait).await,
            Ok(Ok(_))
        ) {
            tracing::debug!("the OpenVPN output did not end in time");
        }
        self.recent.snapshot()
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
            send_signal(pid, sig);
        }
    }
}

/// Send a signal to a process. Errors are ignored: the process can be gone.
pub fn send_signal(pid: libc::pid_t, sig: libc::c_int) {
    // SAFETY: kill has no memory safety requirements.
    unsafe {
        libc::kill(pid, sig);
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
    let recent = RecentLines::default();
    let mut forwarders = Vec::new();
    if let Some(out) = child.stdout.take() {
        forwarders.push(tokio::spawn(forward_lines(out, recent.clone())));
    }
    if let Some(err) = child.stderr.take() {
        forwarders.push(tokio::spawn(forward_lines(err, recent.clone())));
    }
    let (ended_tx, output_ended) = watch::channel(false);
    tokio::spawn(async move {
        for f in forwarders {
            if let Err(e) = f.await {
                tracing::debug!("OpenVPN output task failed: {e}");
            }
        }
        ended_tx.send_replace(true);
    });
    let (tx, exited) = watch::channel(None);
    tokio::spawn(async move {
        let text = match child.wait().await {
            Ok(status) => describe(status),
            Err(e) => format!("wait failed: {e}"),
        };
        tx.send_replace(Some(text));
    });
    Ok(Child {
        pid,
        exited,
        recent,
        output_ended,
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

async fn forward_lines(r: impl AsyncRead + Unpin, recent: RecentLines) {
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "openvpn {line}");
        }
        recent.push(line);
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
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool is the disable-dco state of the daemon, with the same name"
pub async fn detect_dco(links: &Links, dev: &str, recent: RecentLines, disabled: bool) -> DcoState {
    for _ in 0..150 {
        if links.exists(dev) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let kind = links.kind(dev).await;
    let recent = recent.snapshot();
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

/// The network interfaces of the container.
#[derive(Debug, Clone)]
pub struct Links {
    /// The `ip` program.
    pub ip: String,
    /// The directory that has an entry for each interface.
    pub sys_net: PathBuf,
}

impl Links {
    fn exists(&self, dev: &str) -> bool {
        self.sys_net.join(dev).exists()
    }

    async fn kind(&self, dev: &str) -> Option<String> {
        let out = Command::new(&self.ip)
            .args(["-d", "-j", "link", "show", "dev", dev])
            .kill_on_drop(true)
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
    pub async fn delete(&self, dev: &str) -> Result<()> {
        if !self.exists(dev) {
            return Ok(());
        }
        let out = Command::new(&self.ip)
            .args(["link", "delete", dev])
            .kill_on_drop(true)
            .output()
            .await
            .with_context(|| format!("cannot run {}", self.ip))?;
        if !out.status.success() {
            bail!(
                "cannot delete interface {dev}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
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
        let bind = vec!["TCP/UDP: Socket bind failed on local address [AF_INET]0.0.0.0:443: Address already in use".to_string()];
        assert!(!has_dco_error(&bind));
    }

    #[test]
    fn recent_lines_keep_the_last_lines() {
        let recent = RecentLines::default();
        for i in 0..RECENT_LINES + 3 {
            recent.clone().push(i.to_string());
        }
        let lines = recent.snapshot();
        assert_eq!(lines.len(), RECENT_LINES);
        assert_eq!(lines.first().map(String::as_str), Some("3"));
    }

    /// `final_lines` has the last output lines. The script stops before its
    /// last line arrives.
    #[tokio::test]
    async fn exit_is_known_after_the_last_lines() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("openvpn");
        std::fs::write(
            &script,
            "#!/bin/sh\n(sleep 0.2; echo 'ERROR: cannot create DCO interface') &\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = spawn(script.to_str().unwrap(), Path::new("/dev/null")).unwrap();
        assert!(child.wait_exit(Duration::from_secs(10)).await);
        assert!(has_dco_error(&child.final_lines().await));
    }
}
