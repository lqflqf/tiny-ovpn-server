//! Settings registry.
//!
//! All configuration is in the SQLite `settings` table. This module defines
//! the keys, their default values and their validators.

use std::net::Ipv4Addr;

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

/// Definition of one setting.
#[derive(Debug)]
pub struct SettingDef {
    pub key: &'static str,
    pub default: &'static str,
    pub value_type: ValueType,
    pub description: &'static str,
}

pub const PUBLIC_HOST: &str = "server.public_host";
pub const UDP_PORT: &str = "server.udp_port";
pub const TCP_PORT: &str = "server.tcp_port";
pub const DNS_UPSTREAMS: &str = "dns.upstreams";
pub const LOG_LEVEL: &str = "log.level";

/// All settings.
pub const SETTINGS: &[SettingDef] = &[
    SettingDef {
        key: PUBLIC_HOST,
        default: "",
        value_type: ValueType::String,
        description: "Public host name or IPv4 address of the server. Used in exported profiles.",
    },
    SettingDef {
        key: UDP_PORT,
        default: "1194",
        value_type: ValueType::Int,
        description: "Public UDP port (compose port map). Used in exported profiles.",
    },
    SettingDef {
        key: TCP_PORT,
        default: "443",
        value_type: ValueType::Int,
        description: "Public TCP port (compose port map). Used in exported profiles.",
    },
    SettingDef {
        key: DNS_UPSTREAMS,
        default: "1.1.1.1,1.0.0.1",
        value_type: ValueType::List,
        description: "IPv4 addresses of the upstream DNS servers that dnsmasq uses.",
    },
    SettingDef {
        key: LOG_LEVEL,
        default: "info",
        value_type: ValueType::String,
        description: "Log level of the daemon: error, warn, info, debug or trace.",
    },
];

/// Log levels that `log.level` accepts.
pub const LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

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
    let invalid = |reason: &str| SettingError::InvalidValue {
        key: key.to_string(),
        reason: reason.to_string(),
    };
    let value = value.trim();
    match key {
        PUBLIC_HOST => {
            if value.is_empty() || value.parse::<Ipv4Addr>().is_ok() || is_hostname(value) {
                Ok(value.to_ascii_lowercase())
            } else {
                Err(invalid("use a host name or an IPv4 address"))
            }
        }
        UDP_PORT | TCP_PORT => match value.parse::<u16>() {
            Ok(p) if p > 0 => Ok(p.to_string()),
            _ => Err(invalid("use a port from 1 to 65535")),
        },
        DNS_UPSTREAMS => {
            let items: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if items.is_empty() {
                return Err(invalid("give at least one IPv4 address"));
            }
            if items.len() > MAX_UPSTREAMS {
                return Err(invalid("give at most 8 addresses"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let ip: Ipv4Addr = item
                    .parse()
                    .map_err(|_| invalid(&format!("'{item}' is not an IPv4 address")))?;
                out.push(ip.to_string());
            }
            Ok(out.join(","))
        }
        LOG_LEVEL => {
            let v = value.to_ascii_lowercase();
            if LOG_LEVELS.contains(&v.as_str()) {
                Ok(v)
            } else {
                Err(invalid("use error, warn, info, debug or trace"))
            }
        }
        _ => Err(SettingError::UnknownKey(key.to_string())),
    }
}

/// Parse the `dns.upstreams` value.
pub fn parse_upstreams(value: &str) -> Vec<Ipv4Addr> {
    value
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}

fn is_hostname(s: &str) -> bool {
    if s.len() > 253 {
        return false;
    }
    // Split the bytes, not the str: `str::split` uses an aligned memchr, and
    // Kani is very slow on it. The result is the same, because `.` is one byte.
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

    #[test]
    fn upstreams() {
        assert_eq!(
            validate(DNS_UPSTREAMS, "9.9.9.9, 149.112.112.112,").unwrap(),
            "9.9.9.9,149.112.112.112"
        );
        assert!(validate(DNS_UPSTREAMS, "").is_err());
        assert!(validate(DNS_UPSTREAMS, "2001:4860:4860::8888").is_err());
        assert!(validate(DNS_UPSTREAMS, "1.1.1.1,example.com").is_err());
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

#[cfg(kani)]
mod verification {
    use super::*;
    use crate::kani_util::any_str;

    /// No panic. If the result is true, each label has 1 to 63 bytes, has
    /// only letters, digits and `-`, and does not start or end with `-`.
    #[kani::proof]
    #[kani::unwind(7)]
    fn hostname_labels() {
        let bytes: [u8; 5] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let ok = is_hostname(s);
        if ok {
            for label in s.as_bytes().split(|b| *b == b'.') {
                assert!(!label.is_empty() && label.len() <= 63);
                assert!(label.first() != Some(&b'-') && label.last() != Some(&b'-'));
                assert!(
                    label
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                );
            }
        }
        kani::cover!(ok && s == "a-b.c");
        kani::cover!(!ok && s.as_bytes().last() == Some(&b'-'));
    }

    /// The label length limit is 63 bytes, for one label and for the last
    /// label. The inputs are fixed: Kani is slow on `split` with an
    /// arbitrary length of more than 60 bytes.
    #[kani::proof]
    #[kani::unwind(67)]
    fn hostname_label_length_limit() {
        const L63: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const L64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const HOST63: &str = "x.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const HOST64: &str = "x.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(is_hostname(L63) && is_hostname(HOST63));
        assert!(!is_hostname(L64) && !is_hostname(HOST64));
    }
}
