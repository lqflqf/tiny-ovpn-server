//! Stop an OpenVPN process that a previous daemon did not stop, and delete the
//! temporary files that it did not delete.
//!
//! This code is synchronous. The daemon calls it at start-up, or with
//! `spawn_blocking`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};

use crate::openvpn::send_signal;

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
    for (sig, tries) in [(libc::SIGTERM, 30), (libc::SIGKILL, 10)] {
        send_signal(pid, sig);
        if wait_gone(pid, tries) {
            return Ok(true);
        }
    }
    bail!("cannot stop the orphaned OpenVPN process {pid}")
}

/// Wait until `pid` is not an OpenVPN process. Examine it `tries` times,
/// each 100 ms. Return false if it is still there.
fn wait_gone(pid: libc::pid_t, tries: u32) -> bool {
    for _ in 0..tries {
        if !is_openvpn(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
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

/// Delete the temporary files that a killed daemon did not delete. They can
/// contain keys. Call this only when no control request runs.
pub fn remove_temp_files(run_dir: &Path) {
    let entries = match std::fs::read_dir(run_dir) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!("cannot read {}: {e}", run_dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(crate::pki::TEMP_KEY_PREFIX) || crate::fsutil::is_temp_name(&name) {
            crate::fsutil::remove_file_logged(&entry.path());
        }
    }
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

    #[test]
    fn temp_files_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let keep = ["server.key", "ctl.sock", ".hidden"];
        let temp = [
            ".tc2-server.7.key",
            ".tc2-srv.7.0a1b2c3d.key",
            "..tc2-srv.7.0a1b2c3d.key.tmp.7.0",
            ".server.key.tmp.7.3",
        ];
        for name in keep.iter().chain(&temp) {
            std::fs::write(dir.path().join(name), "K").unwrap();
        }
        remove_temp_files(dir.path());
        for name in keep {
            assert!(dir.path().join(name).exists(), "{name}");
        }
        for name in temp {
            assert!(!dir.path().join(name).exists(), "{name}");
        }
    }
}
