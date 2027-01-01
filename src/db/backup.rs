//! Backup of the DB while the daemon runs.
//!
//! The copy contains all private keys. Thus the work file must not stay on the
//! disk if the backup is killed. The backup holds a lock (flock) on its work
//! file, and the kernel releases the lock when the process ends. [`clean_up`]
//! deletes the work files that have no lock. It runs at each backup and when
//! the daemon starts.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};

use crate::fsutil;

/// A work file has the name `.tovpn-backup-<16 hex digits>.tmp`.
const WORK_PREFIX: &str = ".tovpn-backup-";
const WORK_SUFFIX: &str = ".tmp";
const WORK_ID_BYTES: usize = 8;
/// Try to make a work file this number of times.
const CREATE_TRIES: u32 = 5;

/// Write a copy of the DB to the new file `dest` (mode 0600).
///
/// `VACUUM INTO` reads one consistent state of the DB, with the data that is
/// only in the WAL file. The copy is one complete file. It gets the name
/// `dest` only after it is examined and on the disk.
pub fn backup(conn: &Connection, dest: &Path) -> Result<()> {
    let name = dest
        .file_name()
        .with_context(|| format!("{} has no file name", dest.display()))?;
    if is_work_name(&name.to_string_lossy()) {
        bail!(
            "{} is the name of a temporary file. Give a different file name",
            dest.display()
        );
    }
    if dest.symlink_metadata().is_ok() {
        return Err(dest_exists(dest));
    }
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    clean_up(dir);
    let work = WorkFile::create(dir)?;
    write(conn, &work.file, &work.path)?;
    publish(&work.path, dest)?;
    // Delete the name of the work file before the sync of the directory.
    drop(work);
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn dest_exists(dest: &Path) -> anyhow::Error {
    anyhow::anyhow!("{} exists. Give a different file name", dest.display())
}

/// A work file with a lock. A drop deletes it.
struct WorkFile {
    path: PathBuf,
    /// The lock continues until this file is closed.
    file: File,
}

impl WorkFile {
    fn create(dir: &Path) -> Result<Self> {
        for _ in 0..CREATE_TRIES {
            let work = Self::try_create(dir)?;
            // The clean-up of a different backup can find and delete the file
            // before it has the lock. With the lock, it cannot.
            if work.file.metadata()?.nlink() > 0 {
                return Ok(work);
            }
        }
        bail!("other backups deleted the temporary file. Try again")
    }

    fn try_create(dir: &Path) -> Result<Self> {
        let id = crate::pki::random_hex(WORK_ID_BYTES)?;
        let path = dir.join(format!("{WORK_PREFIX}{id}{WORK_SUFFIX}"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        // A file system without locks is not an error: `clean_up` cannot get
        // the lock there, so it does not delete the file.
        if let Err(e) = file.lock() {
            tracing::debug!("cannot lock {}: {e}", path.display());
        }
        Ok(Self { path, file })
    }
}

impl Drop for WorkFile {
    fn drop(&mut self) {
        remove_work_file(&self.path);
    }
}

fn is_work_name(name: &str) -> bool {
    name.strip_prefix(WORK_PREFIX)
        .and_then(|n| n.strip_suffix(WORK_SUFFIX))
        .is_some_and(|id| {
            id.len() == 2 * WORK_ID_BYTES && id.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// Delete a work file and its SQLite journal. Delete the journal first: without
/// the work file, nothing finds the journal.
fn remove_work_file(path: &Path) {
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    fsutil::remove_file_logged(Path::new(&journal));
    fsutil::remove_file_logged(path);
}

/// Delete the work files of the backups that were killed. A work file with a
/// lock is of a backup that runs: keep it.
pub fn clean_up(dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!("cannot read {}: {e}", dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        if !is_work_name(&entry.file_name().to_string_lossy())
            || !entry.file_type().is_ok_and(|t| t.is_file())
        {
            continue;
        }
        let path = entry.path();
        let Ok(file) = File::open(&path) else {
            continue;
        };
        if file.try_lock().is_ok() {
            tracing::warn!("deleting the temporary file of a stopped backup");
            remove_work_file(&path);
        }
    }
}

/// Give the complete copy the name `dest`. This is one step, and it does not
/// replace a file, also if a different backup made `dest` now.
fn publish(work: &Path, dest: &Path) -> Result<()> {
    let result = match fs::hard_link(work, dest) {
        // Some file systems, for example FAT, have no hard links.
        Err(e) if e.kind() != ErrorKind::AlreadyExists => fsutil::rename_new(work, dest),
        result => result,
    };
    match result {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(dest_exists(dest)),
        result => result.with_context(|| format!("cannot create {}", dest.display())),
    }
}

fn write(conn: &Connection, file: &File, work: &Path) -> Result<()> {
    let path = work.to_str().context("the file name is not valid UTF-8")?;
    // SQLite accepts a file that exists if it is empty.
    conn.execute("VACUUM INTO ?1", params![path])
        .context("cannot copy the DB")?;
    check(work).context("the copy of the DB is not correct")?;
    file.sync_all()?;
    Ok(())
}

/// Make sure that the copy is complete, has the correct schema and has the CA.
fn check(path: &Path) -> Result<()> {
    let copy = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let result: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if result != "ok" {
        bail!("{result}");
    }
    if super::schema_version(&copy)? != super::SCHEMA_VERSION {
        bail!("wrong schema version");
    }
    super::pki_require(&copy)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::db;

    fn work_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(WORK_PREFIX))
            .collect()
    }

    /// The clean-up deletes only the work files of backups that do not run.
    #[test]
    fn clean_up_keeps_the_files_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let stopped = dir.path().join(".tovpn-backup-0123456789abcdef.tmp");
        let mut journal = stopped.clone().into_os_string();
        journal.push("-journal");
        let journal = PathBuf::from(journal);
        let others = [
            "tovpn-backup-2027-01-01-000000.db",
            ".tovpn-backup-0123.tmp",
            ".tovpn-backup-0123456789abcdef.tmp.db",
            ".other.tmp",
        ]
        .map(|n| dir.path().join(n));
        for p in others.iter().chain([&stopped, &journal]) {
            fs::write(p, "K").unwrap();
        }
        let running = WorkFile::create(dir.path()).unwrap();
        clean_up(dir.path());
        assert!(!stopped.exists() && !journal.exists());
        assert!(running.path.exists());
        assert!(others.iter().all(|p| p.exists()));

        let path = running.path.clone();
        drop(running);
        assert!(!path.exists());
    }

    /// Backups at the same time do not delete the work files of each other.
    #[test]
    fn clean_up_during_other_backups() {
        let dir = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let work = WorkFile::create(dir.path()).unwrap();
                        clean_up(dir.path());
                        assert!(work.path.exists());
                    }
                });
            }
        });
        assert!(work_files(dir.path()).is_empty());
    }

    /// The two methods to publish do not replace a file, and they leave no
    /// incomplete file.
    #[test]
    fn publish_does_not_replace_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let (work, dest) = (dir.path().join("work"), dir.path().join("dest"));
        let methods: [fn(&Path, &Path) -> bool; 2] = [
            |w, d| publish(w, d).is_ok(),
            |w, d| fsutil::rename_new(w, d).is_ok(),
        ];
        for method in methods {
            fs::write(&work, "new").unwrap();
            fs::write(&dest, "old").unwrap();
            assert!(!method(&work, &dest));
            assert_eq!(fs::read(&dest).unwrap(), b"old");
            fs::remove_file(&dest).unwrap();
            assert!(method(&work, &dest));
            assert_eq!(fs::read(&dest).unwrap(), b"new");
            fs::remove_file(&dest).unwrap();
        }
    }

    /// The copy has the data that is only in the WAL file, and the daemon can
    /// open it. A file that exists is not replaced.
    #[test]
    fn backup_of_an_open_db() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tovpn.db");
        let conn = db::open(&live, &[], || None).unwrap().conn;
        let dest = dir.path().join("copy.db");

        // Without a CA, there is nothing to back up.
        assert!(backup(&conn, &dest).is_err());
        assert!(!dest.exists() && work_files(dir.path()).is_empty());
        // The clean-up would delete a backup with such a name.
        let work_name = dir.path().join(".tovpn-backup-0123456789abcdef.tmp");
        assert!(backup(&conn, &work_name).is_err());
        let row = db::PkiRow {
            ca_cert: "CA".into(),
            ca_key: "KEY".to_string().into(),
            server_cert: "C".into(),
            server_key: "K".to_string().into(),
            server_not_after: 1,
            tls_crypt_v2_server_key: "T".to_string().into(),
            crl_number: 0,
        };
        db::pki_insert(&conn, &row).unwrap();
        backup(&conn, &dest).unwrap();
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(backup(&conn, &dest).is_err());
        assert!(work_files(dir.path()).is_empty());

        let restored = db::open(&dest, &[], || None).unwrap();
        assert!(!restored.created);
        let pki = db::pki_require(&restored.conn).unwrap();
        assert_eq!(pki.ca_key.as_str(), "KEY");
    }
}
