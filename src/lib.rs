//! Core of tiny-ovpn-server: the `tovpn serve` daemon and the shared modules
//! that the CLI commands use.

pub mod cli;
pub mod control;
pub mod daemon;
pub mod db;
pub mod dnsmasq;
pub mod error;
pub mod fsutil;
pub mod logging;
pub mod mgmt;
pub mod openvpn;
pub mod orphan;
pub mod paths;
pub mod pki;
pub mod profiles;
pub mod publicip;
pub mod render;
pub mod settings;

/// Name of the tunnel interface.
pub const TUN_DEV: &str = "ovpn0";
/// Tunnel subnet (fixed).
pub const TUN_NETWORK: &str = "10.13.20.0";
/// Netmask of the tunnel subnet.
pub const TUN_NETMASK: &str = "255.255.255.0";
/// Tunnel subnet in CIDR notation.
pub const TUN_CIDR: &str = "10.13.20.0/24";
/// Server IP address in the tunnel. dnsmasq listens on this address.
pub const TUN_SERVER_IP: &str = "10.13.20.1";
/// Port that OpenVPN listens on inside the container (UDP and TCP).
pub const LISTEN_PORT: u16 = 443;
/// Number of client addresses in the pool.
pub const MAX_CLIENTS: u32 = 253;
/// Common name of the server certificate.
pub const SERVER_CN: &str = "tiny-ovpn-server";
/// Data channel ciphers that the server accepts (`settings::CIPHERS`). For
/// each new client, the daemon sends the order from `server.data_cipher`.
pub const DATA_CIPHERS: &str = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305";

/// Version string. The image build sets `TOVPN_VERSION` (for example `2.7.10-r1`).
pub fn version() -> &'static str {
    option_env!("TOVPN_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// Format a Unix time as a UTC date `YYYY-MM-DD`.
pub fn format_date(ts: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(ts) {
        Ok(t) => t.date().to_string(),
        Err(_) => ts.to_string(),
    }
}

/// Current time in seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Helpers for the tests.
#[cfg(test)]
pub(crate) mod test_util {
    /// All 256 byte values.
    pub fn all_bytes() -> Vec<u8> {
        (0..=u8::MAX).collect()
    }

    /// Call `f` for each valid UTF-8 string of 0 to `max_len` bytes from
    /// `alphabet`. The tests use this to examine all inputs up to a length.
    pub fn each_str(alphabet: &[u8], max_len: usize, mut f: impl FnMut(&str)) {
        fn walk(alphabet: &[u8], buf: &mut Vec<u8>, max_len: usize, f: &mut dyn FnMut(&str)) {
            match std::str::from_utf8(buf) {
                Ok(s) => f(s),
                // No longer string with this prefix is valid UTF-8.
                Err(e) if e.error_len().is_some() => return,
                // An incomplete character at the end: a longer string can be valid.
                Err(_) => {}
            }
            if buf.len() == max_len {
                return;
            }
            for &b in alphabet {
                buf.push(b);
                walk(alphabet, buf, max_len, f);
                buf.pop();
            }
        }
        walk(alphabet, &mut Vec::with_capacity(max_len), max_len, &mut f);
    }
}
