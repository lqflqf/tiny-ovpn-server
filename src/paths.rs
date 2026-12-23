//! File system paths.

use std::path::{Path, PathBuf};

/// Default data directory.
pub const DEFAULT_DATA_DIR: &str = "/data";

/// All paths that the daemon and the CLI use.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Data directory (volume). Contains the DB.
    pub data_dir: PathBuf,
    /// Secret runtime directory (tmpfs, 0700).
    pub run_dir: PathBuf,
    /// Directory for the CRL (0755). OpenVPN reads it as `nobody`.
    pub crl_dir: PathBuf,
    /// Directory for the dnsmasq files (0755).
    pub dnsmasq_dir: PathBuf,
    /// s6 service directory of dnsmasq.
    pub dnsmasq_service: PathBuf,
}

impl Paths {
    /// Paths for production. Only `TOVPN_DATA_DIR` can change the data directory.
    pub fn from_env() -> Self {
        let data_dir = std::env::var_os("TOVPN_DATA_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
        Self::with_roots(data_dir, Path::new("/run"))
    }

    /// Paths with a different `/run` root. Tests use this.
    pub fn with_roots(data_dir: impl Into<PathBuf>, run_root: &Path) -> Self {
        Self {
            data_dir: data_dir.into(),
            run_dir: run_root.join("tovpn"),
            crl_dir: run_root.join("openvpn"),
            dnsmasq_dir: run_root.join("dnsmasq"),
            dnsmasq_service: run_root.join("service").join("dnsmasq"),
        }
    }

    pub fn db(&self) -> PathBuf {
        self.data_dir.join("tovpn.db")
    }
    pub fn server_conf(&self) -> PathBuf {
        self.run_dir.join("server.conf")
    }
    pub fn ca_cert(&self) -> PathBuf {
        self.run_dir.join("ca.crt")
    }
    pub fn server_cert(&self) -> PathBuf {
        self.run_dir.join("server.crt")
    }
    pub fn server_key(&self) -> PathBuf {
        self.run_dir.join("server.key")
    }
    pub fn tls_crypt_v2_server_key(&self) -> PathBuf {
        self.run_dir.join("tls-crypt-v2-server.key")
    }
    pub fn mgmt_sock(&self) -> PathBuf {
        self.run_dir.join("mgmt.sock")
    }
    pub fn ctl_sock(&self) -> PathBuf {
        self.run_dir.join("ctl.sock")
    }
    pub fn pid_file(&self) -> PathBuf {
        self.run_dir.join("openvpn.pid")
    }
    pub fn crl(&self) -> PathBuf {
        self.crl_dir.join("crl.pem")
    }
    pub fn dnsmasq_conf(&self) -> PathBuf {
        self.dnsmasq_dir.join("dnsmasq.conf")
    }
    pub fn dnsmasq_servers(&self) -> PathBuf {
        self.dnsmasq_dir.join("servers")
    }
}
