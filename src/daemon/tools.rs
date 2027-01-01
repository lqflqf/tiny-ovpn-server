//! The external programs and the kernel files that the daemon uses.

use std::path::PathBuf;

use crate::openvpn;

/// External programs that the daemon runs. Tests use other programs.
#[derive(Debug, Clone)]
pub(super) struct Tools {
    pub openvpn: String,
    pub nft: String,
    pub s6_svc: String,
    pub s6_svstat: String,
    pub links: openvpn::Links,
    /// Directory of the kernel socket tables.
    pub proc_net: PathBuf,
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            openvpn: openvpn::OPENVPN_BIN.to_string(),
            nft: "nft".to_string(),
            s6_svc: "s6-svc".to_string(),
            s6_svstat: "s6-svstat".to_string(),
            links: openvpn::Links {
                ip: "ip".to_string(),
                sys_net: PathBuf::from("/sys/class/net"),
            },
            proc_net: PathBuf::from("/proc/net"),
        }
    }
}
