//! nftables rules of the daemon.

use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::render;
use crate::settings::{Mtu, Subnet};

/// Load the ruleset ([`render::nft_ruleset`]) with the `nft` program.
pub async fn apply(nft: &str, subnet: Subnet, mtu: Mtu) -> Result<()> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("cannot run {nft}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(render::nft_ruleset(subnet, mtu).as_bytes())
            .await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}
