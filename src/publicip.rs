//! Find the public IPv4 address of the host.
//!
//! When the daemon creates the DB, it uses this address as the value and the
//! default value of `server.public_host`.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

/// Service that returns the public IP address of the caller as plain text.
pub const URL: &str = "https://ifconfig.me/ip";
const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest IPv4 address has 15 characters. Allow some white space.
const MAX_BODY: u64 = 64;

/// Ask ifconfig.me for the public IPv4 address. Connect through IPv4 only,
/// because ifconfig.me returns the address of the connection.
pub fn detect() -> Result<Ipv4Addr> {
    // ring has no post-quantum key exchange. The request sends no secrets, so
    // this is acceptable, and ring needs no C toolchain (aws-lc-rs does).
    #[allow(
        deprecated,
        reason = "ring has no post-quantum key exchange, but it needs no C toolchain (see above)"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .ip_family(ureq::config::IpFamily::Ipv4Only)
        .https_only(true)
        .timeout_global(Some(TIMEOUT))
        .tls_config(tls)
        .build()
        .into();
    let body = agent
        .get(URL)
        .call()
        .with_context(|| format!("cannot get {URL}"))?
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .with_context(|| format!("cannot read the response from {URL}"))?;
    parse(&body)
}

fn parse(body: &str) -> Result<Ipv4Addr> {
    let body = body.trim();
    body.parse()
        .with_context(|| format!("{URL} did not return an IPv4 address: '{body}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_response() {
        assert_eq!(
            parse("203.0.113.7\n").unwrap(),
            Ipv4Addr::new(203, 0, 113, 7)
        );
        assert!(parse("2001:db8::1").is_err());
        assert!(parse("<html></html>").is_err());
        assert!(parse("").is_err());
    }

    /// Needs internet access: `cargo test -- --ignored public_ip`.
    #[test]
    #[ignore]
    fn public_ip_from_ifconfig_me() {
        let ip = detect().unwrap();
        assert!(!ip.is_private() && !ip.is_loopback(), "{ip}");
    }
}
