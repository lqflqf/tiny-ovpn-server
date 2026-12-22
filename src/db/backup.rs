//! Backup of the DB while the daemon runs.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};

/// Write a copy of the DB to the new file `dest` (mode 0600).
///
/// `VACUUM INTO` reads one consistent state of the DB, with the data that is
/// only in the WAL file. The copy is one complete file. It gets the name
/// `dest` only after it is examined and on the disk.
pub fn backup(conn: &Connection, dest: &Path) -> Result<()> {
    if dest.symlink_metadata().is_ok() {
        bail!("{} exists. Give a different file name", dest.display());
    }
    let name = dest
        .file_name()
        .with_context(|| format!("{} has no file name", dest.display()))?;
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let file = create_new(&tmp)?;
    let result = write(conn, &file, &tmp).and_then(|()| {
        // Make `dest` first: this fails if a different backup made it now. A
        // rename alone would replace that backup.
        create_new(dest)?;
        fs::rename(&tmp, dest).with_context(|| format!("cannot create {}", dest.display()))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    });
    if result.is_err() {
        crate::fsutil::remove_file_logged(&tmp);
    }
    result
}

fn create_new(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

fn write(conn: &Connection, file: &File, tmp: &Path) -> Result<()> {
    let path = tmp.to_str().context("the file name is not valid UTF-8")?;
    // SQLite accepts a file that exists if it is empty.
    conn.execute("VACUUM INTO ?1", params![path])
        .context("cannot copy the DB")?;
    check(tmp).context("the copy of the DB is not correct")?;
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

    /// The copy has the data that is only in the WAL file, and the daemon can
    /// open it. A file that exists is not replaced.
    #[test]
    fn backup_of_an_open_db() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tovpn.db");
        let conn = db::open_with(&live, &[], || None).unwrap().conn;
        let dest = dir.path().join("copy.db");

        // Without a CA, there is nothing to back up.
        assert!(backup(&conn, &dest).is_err());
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
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(names.is_empty(), "{names:?}");

        let restored = db::open_with(&dest, &[], || None).unwrap();
        assert!(!restored.created);
        let pki = db::pki_require(&restored.conn).unwrap();
        assert_eq!(pki.ca_key.as_str(), "KEY");
    }
}
