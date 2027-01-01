//! The DCO state of the running OpenVPN, and the DCO failures of the last hour.

use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::debug;

use super::tools::Tools;
use crate::openvpn::{self, DcoState, RecentLines};

/// Turn off DCO after this number of failures in [`WINDOW`].
pub(super) const MAX_FAILURES: usize = 3;
/// Older failures do not count. A server that runs for months can have some
/// separate failures and must keep DCO.
const WINDOW: Duration = Duration::from_secs(3600);

/// The times of the last DCO failures.
#[derive(Debug, Default)]
pub(super) struct Failures(Vec<Instant>);

impl Failures {
    /// Add a failure. Return the number of failures in the window.
    pub(super) fn add(&mut self, now: Instant) -> usize {
        self.0
            .retain(|t| now.saturating_duration_since(*t) < WINDOW);
        self.0.push(now);
        self.0.len()
    }
}

/// Find the DCO state in a task. The receiver gets it one time.
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool is the disable-dco state of the daemon, with the same name"
pub(super) fn detect(
    tools: &Tools,
    recent: RecentLines,
    disabled: bool,
) -> mpsc::Receiver<DcoState> {
    let (tx, rx) = mpsc::channel(1);
    let links = tools.links.clone();
    tokio::spawn(async move {
        let state = openvpn::detect_dco(&links, crate::TUN_DEV, recent, disabled).await;
        if tx.send(state).await.is_err() {
            debug!("the DCO result has no receiver, because OpenVPN restarted");
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_failures_in_the_window_count() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        // A failure every 25 minutes: the first one is out of the window at
        // the fourth.
        let mut f = Failures::default();
        assert_eq!(f.add(at(0)), 1);
        assert_eq!(f.add(at(1500)), 2);
        assert_eq!(f.add(at(3000)), 3);
        assert_eq!(f.add(at(4500)), 3);
        assert_eq!(f.add(at(90_000)), 1);
    }
}
