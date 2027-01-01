//! File system helpers.

use std::fs::{self, FileTimes, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

/// `f_type` of a tmpfs file system (see statfs(2)).
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Write a file atomically: write a temp file in the same directory, then rename it.
pub fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    atomic_write_with(path, contents, mode, None)
}

/// Write a file atomically and make sure that its mtime (in seconds) is later
/// than the mtime of the file that it replaces. OpenVPN reloads the CRL only
/// if the size or the mtime changed.
pub fn atomic_write_newer(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let now = SystemTime::now();
    let mtime = match fs::metadata(path).and_then(|m| m.modified()) {
        Ok(prev) => newer_mtime(prev, now),
        Err(_) => newer_mtime(UNIX_EPOCH, now),
    };
    atomic_write_with(path, contents, mode, Some(mtime))
}

fn newer_mtime(prev: SystemTime, now: SystemTime) -> SystemTime {
    let secs = |t: SystemTime| t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let candidate = secs(now).max(secs(prev) + 1);
    UNIX_EPOCH + Duration::from_secs(candidate)
}

/// True if `name` is the name of a temp file of [`atomic_write`].
pub fn is_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp.")
}

fn atomic_write_with(
    path: &Path,
    contents: &[u8],
    mode: u32,
    mtime: Option<SystemTime>,
) -> Result<()> {
    let dir = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .with_context(|| format!("{} has no file name", path.display()))?;
    // The counter makes the name unique also for two writes at the same time.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".{}.tmp.{}.{}",
        name.to_string_lossy(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        // The umask can remove bits from `mode`, so set the mode again.
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(contents)?;
        if let Some(t) = mtime {
            file.set_times(FileTimes::new().set_modified(t))?;
        }
        file.sync_all()?;
        fs::rename(&tmp, path)
            .with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        remove_file_logged(&tmp);
    }
    result
}

/// Delete a file. A file that does not exist is not an error. Log other
/// errors with the path only, because the file can contain a secret.
pub fn remove_file_logged(path: &Path) {
    log_remove_error(path, fs::remove_file(path));
}

/// Log the result of a file deletion, as [`remove_file_logged`] does.
pub fn log_remove_error(path: &Path, result: std::io::Result<()>) {
    if let Err(e) = result
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %e, "cannot delete a file");
    }
}

/// Create a directory (and its parents) and set its mode.
pub fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot set the mode of {}", path.display()))?;
    Ok(())
}

/// Set the mode of a file if it exists.
pub fn chmod_if_exists(path: &Path, mode: u32) -> Result<()> {
    match fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot set the mode of {}", path.display())),
    }
}

/// Delete a file. A missing file is not an error.
pub fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot delete {}", path.display())),
    }
}

/// Rename a file, but do not replace `to`: then the error kind is
/// `AlreadyExists`.
pub fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: the two paths are valid C strings. This is not
    // `libc::renameat2`, because musl does not have that function.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn c_path(path: &Path) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(std::ffi::CString::new(path.as_os_str().as_bytes())?)
}

/// Return true if `path` is on a tmpfs file system.
pub fn is_tmpfs(path: &Path) -> Result<bool> {
    let c_path = c_path(path).with_context(|| format!("invalid path {}", path.display()))?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c_path` is a valid C string and `st` is a valid buffer for statfs.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statfs {}", path.display()));
    }
    // SAFETY: statfs returned 0, so `st` is initialized.
    let st = unsafe { st.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type of f_type is different on each target, and the cast is necessary on some targets"
    )]
    Ok(st.f_type as i64 == TMPFS_MAGIC)
}

/// Do not write a core dump if this process stops with a panic: the memory can
/// contain private keys. The child processes do not inherit this.
pub fn disable_core_dumps() -> std::io::Result<()> {
    // SAFETY: prctl with PR_SET_DUMPABLE only sets a flag of this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Set the process umask.
pub fn set_umask(mask: u32) {
    // SAFETY: umask has no failure mode.
    unsafe {
        libc::umask(mask as libc::mode_t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_sets_mode_and_content() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        atomic_write(&p, b"abc", 0o644).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"abc");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn newer_write_always_increases_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("crl.pem");
        atomic_write_newer(&p, b"one", 0o644).unwrap();
        let first = fs::metadata(&p).unwrap().modified().unwrap();
        // Same size, same second: the mtime must still change.
        atomic_write_newer(&p, b"two", 0o644).unwrap();
        let second = fs::metadata(&p).unwrap().modified().unwrap();
        assert!(second.duration_since(first).unwrap() >= Duration::from_secs(1));
    }

    #[test]
    fn newer_mtime_uses_now_when_later() {
        let prev = UNIX_EPOCH + Duration::from_secs(100);
        let now = UNIX_EPOCH + Duration::from_secs(500);
        assert_eq!(newer_mtime(prev, now), now);
        assert_eq!(
            newer_mtime(now, prev),
            UNIX_EPOCH + Duration::from_secs(501)
        );
    }
}
