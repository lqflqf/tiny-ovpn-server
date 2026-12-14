//! Stop an OpenVPN process that a previous daemon did not stop.
//!
//! This code is synchronous. The daemon calls it at start-up, or with
//! `spawn_blocking`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};

/// Stop an OpenVPN process that a previous daemon started (orphan).
///
/// The PID comes from the OpenVPN pid file. Only a process named `openvpn` is
/// stopped: SIGTERM, wait up to 3 s, then SIGKILL and wait up to 1 s. The s6
/// `finish` script runs this through `tovpn cleanup`, and s6 gives that script
/// 8 s (`timeout-finish`).
pub fn kill_orphan(pid_file: &Path) -> Result<bool> {
    let Ok(text) = std::fs::read_to_string(pid_file) else {
        return Ok(false);
    };
    crate::fsutil::remove_file_logged(pid_file);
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
    for _ in 0..30 {
        if !is_openvpn(pid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: kill has no memory safety requirements. `pid` is a positive pid_t
    // from the PID file, and is_openvpn() showed that it is an OpenVPN process.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    for _ in 0..10 {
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
