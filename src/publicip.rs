//! Find the public IPv4 address of the host.
//!
//! When the daemon creates the DB, it uses this address as the value and the
//! default value of `server.public_host`.

use std::io::Read;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// Service that returns the public IP address of the caller as plain text.
/// The host name has no IPv6 address. Thus the connection always uses IPv4,
/// and the service returns an IPv4 address. BusyBox `wget` has no option for
/// this.
pub const URL: &str = "https://ipv4.icanhazip.com";
const TIMEOUT_SECS: &str = "10";
/// The longest IPv4 address has 15 characters. Allow some white space.
const MAX_BODY: u64 = 64;

/// Ask icanhazip.com for the public IPv4 address. Use the `wget` of BusyBox,
/// which is part of the Alpine image and examines the TLS certificate. It
/// follows redirects, also to plain HTTP, and has no option to prevent this.
pub fn detect() -> Result<Ipv4Addr> {
    // `wget -T` has no effect on the DNS query. Thus `timeout` sets the limit
    // for the full request.
    // `-Y off`: do not use a proxy. BusyBox wget sends an HTTPS request to the
    // proxy as plain text, so the proxy can give a false address. Also, its
    // error messages can show the password in the proxy URL.
    let mut child = Command::new("timeout")
        .args([
            TIMEOUT_SECS,
            "wget",
            "-Y",
            "off",
            "-T",
            TIMEOUT_SECS,
            "-q",
            "-O",
            "-",
            URL,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // Do not capture stderr. After a timeout, the TLS helper of wget can
        // keep the pipe open, and the daemon would wait for it.
        .stderr(Stdio::inherit())
        .spawn()
        .context("cannot run wget")?;
    let mut body = String::new();
    let read = match child.stdout.take() {
        Some(stdout) => stdout.take(MAX_BODY + 1).read_to_string(&mut body),
        None => Ok(0),
    };
    let status = child.wait().context("cannot wait for wget")?;
    if !status.success() {
        bail!("cannot get {URL}: wget stopped with {status}");
    }
    read.with_context(|| format!("cannot read the response from {URL}"))?;
    parse(&body)
}

fn parse(body: &str) -> Result<Ipv4Addr> {
    if body.len() as u64 > MAX_BODY {
        bail!("the response from {URL} is longer than {MAX_BODY} bytes");
    }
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

    #[test]
    fn long_response_is_an_error() {
        let max = usize::try_from(MAX_BODY).unwrap();
        assert!(parse(&format!("{:max$}", "203.0.113.7")).is_ok());
        // White space only, so that only the length makes the response wrong.
        assert!(parse(&format!("{:1$}", "203.0.113.7", max + 1)).is_err());
    }

    /// Needs internet access: `cargo test -- --ignored public_ip`.
    #[test]
    #[ignore]
    fn public_ip_from_icanhazip() {
        let ip = detect().unwrap();
        assert!(!ip.is_private() && !ip.is_loopback(), "{ip}");
    }
}
