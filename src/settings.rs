//! Settings registry.
//!
//! All configuration is in the SQLite `settings` table. This module defines
//! the keys, their default values and their validators.

use std::ffi::OsString;
use std::net::Ipv4Addr;

use tracing::level_filters::LevelFilter;

/// Prefix of the environment variables of the daemon.
const ENV_PREFIX: &str = "TOVPN_";

/// Type of a setting value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    String,
    Int,
    Bool,
    List,
}

impl ValueType {
    pub fn as_str(self) -> &'static str {
        match self {
            ValueType::String => "string",
            ValueType::Int => "int",
            ValueType::Bool => "bool",
            ValueType::List => "list",
        }
    }
}

/// When a changed value applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// The daemon applies the value at once.
    Now(Action),
    /// At the next OpenVPN start.
    NextStart,
    /// To new connections.
    NewConnections,
    /// At the next profile export.
    NextExport,
}

/// What the daemon does to apply a value at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    SetLogLevel,
    ReloadDnsmasq,
}

impl Action {
    /// Tell the user that the value applies now.
    pub fn done(self) -> &'static str {
        match self {
            Action::SetLogLevel => "The daemon uses the new log level now.",
            Action::ReloadDnsmasq => "dnsmasq uses the new DNS servers now.",
        }
    }
}

/// Definition of one setting.
#[derive(Debug)]
pub struct SettingDef {
    pub key: &'static str,
    pub default: &'static str,
    pub value_type: ValueType,
    pub description: &'static str,
    pub apply: Apply,
    /// Check a trimmed value. Return it in normal form, or the reason why it
    /// is not valid.
    check: fn(&str) -> Result<String, String>,
}

pub const PUBLIC_HOST: &str = "server.public_host";
pub const UDP_PORT: &str = "server.udp_port";
pub const TCP_PORT: &str = "server.tcp_port";
pub const DATA_CIPHER: &str = "server.data_cipher";
pub const DNS_UPSTREAMS: &str = "dns.upstreams";
pub const LOG_LEVEL: &str = "log.level";
pub const VPN_SUBNET: &str = "vpn.subnet";
pub const VPN_MTU: &str = "vpn.mtu";

/// All settings.
pub const SETTINGS: &[SettingDef] = &[
    SettingDef {
        key: PUBLIC_HOST,
        default: "",
        value_type: ValueType::String,
        description: "Public host name or IPv4 address of the server. Used in exported profiles.",
        apply: Apply::NextExport,
        check: check_public_host,
    },
    SettingDef {
        key: UDP_PORT,
        default: "443",
        value_type: ValueType::Int,
        description: "Host UDP port (compose port map). Used in exported profiles.",
        apply: Apply::NextExport,
        check: check_port,
    },
    SettingDef {
        key: TCP_PORT,
        default: "443",
        value_type: ValueType::Int,
        description: "Host TCP port (compose port map). Used in exported profiles.",
        apply: Apply::NextExport,
        check: check_port,
    },
    SettingDef {
        key: DATA_CIPHER,
        default: "AES-128-GCM",
        value_type: ValueType::String,
        description: "Preferred data cipher: AES-128-GCM, AES-256-GCM or CHACHA20-POLY1305. Applies to new connections.",
        apply: Apply::NewConnections,
        check: check_cipher,
    },
    SettingDef {
        key: DNS_UPSTREAMS,
        default: "1.1.1.1,1.0.0.1",
        value_type: ValueType::List,
        description: "IPv4 addresses of the upstream DNS servers that dnsmasq uses.",
        apply: Apply::Now(Action::ReloadDnsmasq),
        check: check_upstreams,
    },
    SettingDef {
        key: VPN_SUBNET,
        default: "10.13.20.0/24",
        value_type: ValueType::String,
        description: "Tunnel subnet: a private IPv4 /24 network. Applies at the next OpenVPN start.",
        apply: Apply::NextStart,
        check: check_subnet,
    },
    SettingDef {
        key: VPN_MTU,
        default: "1420",
        value_type: ValueType::Int,
        description: "MTU of the tunnel, 1280 to 1500. The server pushes it to the clients. Applies at the next OpenVPN start.",
        apply: Apply::NextStart,
        check: check_mtu,
    },
    SettingDef {
        key: LOG_LEVEL,
        default: "info",
        value_type: ValueType::String,
        description: "Log level of the daemon: error, warn, info, debug or trace.",
        apply: Apply::Now(Action::SetLogLevel),
        check: check_log_level,
    },
];

/// Data channel ciphers that the server accepts, in the order of the fallback.
/// For each new client, the daemon sends the order from `server.data_cipher`.
pub const CIPHERS: &[&str] = &["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];

/// Maximum number of upstream DNS servers.
const MAX_UPSTREAMS: usize = 8;

/// A setting value is not valid.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SettingError {
    #[error("unknown setting '{0}'")]
    UnknownKey(String),
    #[error("invalid value for {key}: {reason}")]
    InvalidValue { key: String, reason: String },
}

/// Find the definition of a setting.
pub fn find(key: &str) -> Option<&'static SettingDef> {
    SETTINGS.iter().find(|d| d.key == key)
}

/// Check a value and return it in normal form.
pub fn validate(key: &str, value: &str) -> Result<String, SettingError> {
    let def = find(key).ok_or_else(|| SettingError::UnknownKey(key.to_string()))?;
    (def.check)(value.trim()).map_err(|reason| SettingError::InvalidValue {
        key: key.to_string(),
        reason,
    })
}

fn check_public_host(value: &str) -> Result<String, String> {
    if value.is_empty() || value.parse::<Ipv4Addr>().is_ok() || is_hostname(value) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("use a host name or an IPv4 address".into())
    }
}

fn check_port(value: &str) -> Result<String, String> {
    match value.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p.to_string()),
        _ => Err("use a port from 1 to 65535".into()),
    }
}

fn check_upstreams(value: &str) -> Result<String, String> {
    Upstreams::parse(value).map(|u| u.to_string())
}

fn check_cipher(value: &str) -> Result<String, String> {
    parse_cipher(value)
        .map(str::to_string)
        .ok_or_else(|| "use AES-128-GCM, AES-256-GCM or CHACHA20-POLY1305".into())
}

fn check_subnet(value: &str) -> Result<String, String> {
    Subnet::parse(value).map(|s| s.to_string()).ok_or_else(|| {
        "use a private IPv4 /24 network, for example 10.13.20.0/24, \
         in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10"
            .into()
    })
}

fn check_mtu(value: &str) -> Result<String, String> {
    Mtu::parse(value)
        .map(|m| m.to_string())
        .ok_or_else(|| format!("use an MTU from {} to {}", Mtu::MIN, Mtu::MAX))
}

fn check_log_level(value: &str) -> Result<String, String> {
    let v = value.to_ascii_lowercase();
    match parse_log_level(&v) {
        Some(_) => Ok(v),
        None => Err("use error, warn, info, debug or trace".into()),
    }
}

/// Parse a `log.level` value in normal form.
pub fn parse_log_level(value: &str) -> Option<LevelFilter> {
    match value {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

/// The upstream DNS servers (`dns.upstreams`). The default has no servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Upstreams(Vec<Ipv4Addr>);

impl Upstreams {
    /// Parse a list of 1 to [`MAX_UPSTREAMS`] IPv4 addresses with `,` between
    /// them. The error is the reason why the list is not valid.
    pub fn parse(value: &str) -> Result<Self, String> {
        let addrs = value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|_| format!("'{s}' is not an IPv4 address"))
            })
            .collect::<Result<Vec<Ipv4Addr>, String>>()?;
        if addrs.is_empty() {
            return Err("give at least one IPv4 address".into());
        }
        if addrs.len() > MAX_UPSTREAMS {
            return Err(format!("give at most {MAX_UPSTREAMS} addresses"));
        }
        Ok(Self(addrs))
    }

    pub fn addrs(&self) -> &[Ipv4Addr] {
        &self.0
    }
}

impl std::fmt::Display for Upstreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, ip) in self.0.iter().enumerate() {
            let separator = if i == 0 { "" } else { "," };
            write!(f, "{separator}{ip}")?;
        }
        Ok(())
    }
}

/// The tunnel subnet (`vpn.subnet`): a private IPv4 /24 network. The server
/// has the first address. The clients get addresses from the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet(Ipv4Addr);

impl Subnet {
    /// Netmask of a /24 network.
    pub const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

    /// Parse `a.b.c.0/24`. The network must be in 10.0.0.0/8,
    /// 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10.
    pub fn parse(value: &str) -> Option<Self> {
        let (addr, prefix) = value.trim().split_once('/')?;
        let addr: Ipv4Addr = addr.parse().ok()?;
        let [a, b, _, host] = addr.octets();
        let shared = a == 100 && (b & 0xc0) == 64;
        (prefix == "24" && host == 0 && (addr.is_private() || shared)).then_some(Self(addr))
    }

    /// The network address.
    pub fn network(self) -> Ipv4Addr {
        self.0
    }

    /// The address of the server in the tunnel. dnsmasq listens on it.
    pub fn server_ip(self) -> Ipv4Addr {
        let [a, b, c, _] = self.0.octets();
        Ipv4Addr::new(a, b, c, 1)
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/24", self.0)
    }
}

/// The MTU of the tunnel (`vpn.mtu`). The minimum is 1280 because Linux
/// disables IPv6 on an interface with a smaller MTU, and the server pushes an
/// IPv6 address to the clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mtu(u16);

impl Mtu {
    pub const MIN: u16 = 1280;
    pub const MAX: u16 = 1500;

    /// Parse a decimal MTU from [`Mtu::MIN`] to [`Mtu::MAX`].
    pub fn parse(value: &str) -> Option<Self> {
        let mtu: u16 = value.trim().parse().ok()?;
        (Self::MIN..=Self::MAX).contains(&mtu).then_some(Self(mtu))
    }

    /// The largest TCP MSS that fits in the tunnel: the MTU minus the IPv6
    /// header (40 bytes) and the TCP header (20 bytes). The value is also
    /// correct for IPv4, which has a smaller header.
    pub fn tcp_mss(self) -> u16 {
        self.0 - 60
    }
}

impl std::fmt::Display for Mtu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Find a data cipher. The value is not case-sensitive. Return the normal form.
pub fn parse_cipher(value: &str) -> Option<&'static str> {
    CIPHERS
        .iter()
        .copied()
        .find(|c| c.eq_ignore_ascii_case(value.trim()))
}

/// The `data-ciphers` list for a client: the preferred cipher first, then
/// the other ciphers in the order of [`CIPHERS`]. Return `None` if the
/// preferred cipher is not valid.
pub fn data_ciphers(preferred: &str) -> Option<String> {
    let first = parse_cipher(preferred)?;
    let list: Vec<&str> = std::iter::once(first)
        .chain(CIPHERS.iter().copied().filter(|c| *c != first))
        .collect();
    Some(list.join(":"))
}

/// Name of the environment variable that gives the first value of a
/// setting: `TOVPN_`, then the key in uppercase with `_` for `.`. For
/// example, `server.udp_port` gives `TOVPN_SERVER_UDP_PORT`.
pub fn env_name(key: &str) -> String {
    format!("{ENV_PREFIX}{}", key.to_ascii_uppercase().replace('.', "_"))
}

/// The variable names with the prefix `TOVPN_` that the daemon does not read,
/// in alphabetical order. They are usually typing errors.
pub fn unknown_env_names(names: impl IntoIterator<Item = OsString>) -> Vec<String> {
    let mut out: Vec<String> = names
        .into_iter()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with(ENV_PREFIX) && !SETTINGS.iter().any(|def| env_name(def.key) == *name)
        })
        .collect();
    out.sort();
    out
}

/// The first values of the settings from the environment ([`env_name`]).
/// `get` reads one variable. An empty variable is ignored. Return the values
/// in normal form, in registry order.
pub fn seeds_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(&'static str, String)>, SettingError> {
    let mut out = Vec::new();
    for def in SETTINGS {
        let name = env_name(def.key);
        let Some(value) = get(&name).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        let value = validate(def.key, &value).map_err(|e| match e {
            SettingError::InvalidValue { reason, .. } => SettingError::InvalidValue {
                key: name.clone(),
                reason,
            },
            other => other,
        })?;
        out.push((def.key, value));
    }
    Ok(out)
}

fn is_hostname(s: &str) -> bool {
    if s.len() > 253 {
        return false;
    }
    // A label has only ASCII bytes, so split the bytes at `.`.
    s.as_bytes().split(|b| *b == b'.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-')
            && label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{all_bytes, each_str};

    /// The hostname rules, written with `str` and chars.
    fn hostname_spec(s: &str) -> bool {
        s.len() <= 253
            && s.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
    }

    /// `is_hostname` agrees with the rules for all inputs up to 3 bytes, and
    /// for longer inputs from the characters that the rules examine.
    #[test]
    fn hostname_agrees_with_rules() {
        let check = |s: &str| assert_eq!(is_hostname(s), hostname_spec(s), "{s:?}");
        each_str(&all_bytes(), 3, check);
        each_str(b"aZ0-._ \xc3\xa9", 6, check);
    }

    /// The limits are 63 bytes for a label and 253 bytes for the name.
    #[test]
    fn hostname_length_limits() {
        let label = |n: usize| "a".repeat(n);
        assert!(is_hostname(&label(63)) && is_hostname(&format!("x.{}", label(63))));
        assert!(!is_hostname(&label(64)) && !is_hostname(&format!("x.{}", label(64))));
        // Four labels: 63 + 63 + 63 + 61 bytes and three dots are 253 bytes.
        let name = |last: usize| format!("{0}.{0}.{0}.{1}", label(63), label(last));
        assert!(is_hostname(&name(61)));
        assert!(!is_hostname(&name(62)));
    }

    #[test]
    fn seeds_from_the_environment() {
        assert_eq!(env_name(UDP_PORT), "TOVPN_SERVER_UDP_PORT");
        assert_eq!(env_name(DNS_UPSTREAMS), "TOVPN_DNS_UPSTREAMS");
        let env = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |name: &str| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        assert_eq!(seeds_from(env(&[])).unwrap(), Vec::new());
        assert_eq!(
            seeds_from(env(&[
                ("TOVPN_LOG_LEVEL", "DEBUG"),
                ("TOVPN_SERVER_PUBLIC_HOST", "VPN.example.com"),
                ("TOVPN_SERVER_TCP_PORT", " "),
            ]))
            .unwrap(),
            vec![
                (PUBLIC_HOST, "vpn.example.com".to_string()),
                (LOG_LEVEL, "debug".to_string()),
            ]
        );
        let err = seeds_from(env(&[("TOVPN_SERVER_UDP_PORT", "0")])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid value for TOVPN_SERVER_UDP_PORT: use a port from 1 to 65535"
        );
    }

    #[test]
    fn unknown_environment_names() {
        let unknown = |names: &[&str]| unknown_env_names(names.iter().map(OsString::from));
        let known: Vec<String> = SETTINGS.iter().map(|d| env_name(d.key)).collect();
        let known: Vec<&str> = known.iter().map(String::as_str).collect();
        assert!(unknown(&known).is_empty());
        assert!(unknown(&["PATH", "MY_TOVPN_X", "TOVPN"]).is_empty());
        assert_eq!(
            unknown(&["TOVPN_UDP_PORT", "TOVPN_LOG_LEVEL", "TOVPN_PUBLIC_HOST"]),
            ["TOVPN_PUBLIC_HOST", "TOVPN_UDP_PORT"]
        );
    }

    #[test]
    fn unknown_environment_name_that_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let name = OsString::from_vec(b"TOVPN_\xff".to_vec());
        assert_eq!(unknown_env_names([name]), ["TOVPN_\u{fffd}"]);
    }

    #[test]
    fn defaults_are_valid() {
        for def in SETTINGS {
            assert_eq!(validate(def.key, def.default).unwrap(), def.default);
        }
    }

    #[test]
    fn public_host() {
        assert_eq!(
            validate(PUBLIC_HOST, "VPN.Example.com").unwrap(),
            "vpn.example.com"
        );
        assert_eq!(validate(PUBLIC_HOST, "203.0.113.5").unwrap(), "203.0.113.5");
        assert!(validate(PUBLIC_HOST, "2001:db8::1").is_err());
        assert!(validate(PUBLIC_HOST, "bad_host").is_err());
        assert!(validate(PUBLIC_HOST, "-a.example").is_err());
    }

    #[test]
    fn ports() {
        assert_eq!(validate(TCP_PORT, " 443 ").unwrap(), "443");
        assert!(validate(UDP_PORT, "0").is_err());
        assert!(validate(UDP_PORT, "65536").is_err());
        assert!(validate(UDP_PORT, "abc").is_err());
    }

    /// The default port map in docker-compose.yml publishes the default host
    /// ports of the settings on the container port.
    #[test]
    fn compose_port_map() {
        let compose = include_str!("../docker-compose.yml");
        let maps: Vec<&str> = compose
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("- \""))
            .filter_map(|l| l.strip_suffix('"'))
            .filter(|l| l.ends_with("/udp") || l.ends_with("/tcp"))
            .collect();
        let default = |key| find(key).unwrap().default;
        let port = crate::LISTEN_PORT;
        assert_eq!(
            maps,
            [
                format!("{}:{port}/udp", default(UDP_PORT)),
                format!("{}:{port}/tcp", default(TCP_PORT)),
            ]
        );
    }

    #[test]
    fn upstreams() {
        assert_eq!(
            validate(DNS_UPSTREAMS, "9.9.9.9, 149.112.112.112,").unwrap(),
            "9.9.9.9,149.112.112.112"
        );
        assert!(validate(DNS_UPSTREAMS, "").is_err());
        assert!(validate(DNS_UPSTREAMS, "2001:4860:4860::8888").is_err());
        assert!(validate(DNS_UPSTREAMS, "1.1.1.1,example.com").is_err());
        assert!(validate(DNS_UPSTREAMS, &["1.1.1.1"; 8].join(",")).is_ok());
        assert!(validate(DNS_UPSTREAMS, &["1.1.1.1"; 9].join(",")).is_err());
    }

    #[test]
    fn data_cipher() {
        assert_eq!(
            validate(DATA_CIPHER, " chacha20-poly1305 ").unwrap(),
            "CHACHA20-POLY1305"
        );
        let err = validate(DATA_CIPHER, "AES-256-CBC")
            .unwrap_err()
            .to_string();
        assert!(err.contains("AES-128-GCM, AES-256-GCM or CHACHA20-POLY1305"));
        assert!(validate(DATA_CIPHER, "").is_err());
    }

    #[test]
    fn data_ciphers_order() {
        assert_eq!(
            data_ciphers("AES-128-GCM").unwrap(),
            "AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305"
        );
        assert_eq!(
            data_ciphers("aes-256-gcm").unwrap(),
            "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
        );
        assert_eq!(
            data_ciphers("CHACHA20-POLY1305").unwrap(),
            "CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM"
        );
        assert_eq!(data_ciphers("BF-CBC"), None);
    }

    #[test]
    fn vpn_subnet() {
        for ok in [
            "10.13.20.0/24",
            " 192.168.77.0/24 ",
            "172.31.255.0/24",
            "100.64.0.0/24",
            "100.127.1.0/24",
        ] {
            assert_eq!(validate(VPN_SUBNET, ok).unwrap(), ok.trim(), "{ok}");
        }
        for bad in [
            "10.13.20.1/24",
            "10.13.20.0/16",
            "10.13.20.0",
            "8.8.8.0/24",
            "172.32.0.0/24",
            "100.128.0.0/24",
            "10.13.20.0/24/24",
            "fd00::/64",
            "",
        ] {
            assert!(validate(VPN_SUBNET, bad).is_err(), "{bad}");
        }
        let s = Subnet::parse("192.168.77.0/24").unwrap();
        assert_eq!(s.network(), Ipv4Addr::new(192, 168, 77, 0));
        assert_eq!(s.server_ip(), Ipv4Addr::new(192, 168, 77, 1));
        assert_eq!(s.to_string(), "192.168.77.0/24");
    }

    #[test]
    fn vpn_mtu() {
        for (ok, normal) in [("1420", "1420"), (" 1280 ", "1280"), ("1500", "1500")] {
            assert_eq!(validate(VPN_MTU, ok).unwrap(), normal, "{ok}");
        }
        for bad in ["1279", "1501", "0", "-1420", "1420.0", "", "abc", "65536"] {
            assert!(validate(VPN_MTU, bad).is_err(), "{bad}");
        }
        assert_eq!(Mtu::parse("1420").unwrap().tcp_mss(), 1360);
        assert_eq!(Mtu::parse("1280").unwrap().tcp_mss(), 1220);
    }

    #[test]
    fn log_level_and_unknown_key() {
        assert_eq!(validate(LOG_LEVEL, "DEBUG").unwrap(), "debug");
        assert!(validate(LOG_LEVEL, "verbose").is_err());
        assert_eq!(
            validate("server.max_clients", "10"),
            Err(SettingError::UnknownKey("server.max_clients".into()))
        );
    }
}
