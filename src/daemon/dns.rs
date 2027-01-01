//! The check of the tunnel DNS after an OpenVPN start.

use std::pin::Pin;
use std::sync::Arc;

use super::Daemon;
use crate::dnsmasq;

/// A check that runs ([`dnsmasq::Control::ensure_listening`]). A drop cancels it.
pub(super) type Check = Pin<Box<dyn Future<Output = ()> + Send>>;

impl Daemon {
    pub(super) fn dnsmasq_control(&self) -> dnsmasq::Control {
        dnsmasq::Control {
            s6_svc: self.tools.s6_svc.clone(),
            s6_svstat: self.tools.s6_svstat.clone(),
            service: self.paths.dnsmasq_service.clone(),
            proc_net: self.tools.proc_net.clone(),
        }
    }

    pub(super) fn dns_check(&self) -> Option<Check> {
        let ip = self.run.as_ref()?.server_ip;
        let dnsmasq = self.dnsmasq_control();
        let lock = Arc::clone(&self.settings_lock);
        Some(Box::pin(async move {
            let _applying = lock.lock().await;
            dnsmasq.ensure_listening(ip).await;
        }))
    }
}

/// Run the check to its end. Without a check, wait forever.
pub(super) async fn run(check: &mut Option<Check>) {
    match check {
        Some(check) => check.await,
        None => std::future::pending().await,
    }
}
