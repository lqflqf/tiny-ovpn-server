//! Fatal errors.
//!
//! A fatal error stops the daemon with exit code [`EXIT_FATAL`]. The s6
//! `finish` script of the `tovpn` service then stops the container, so that
//! the daemon does not restart in a loop.

/// Exit code for fatal errors.
pub const EXIT_FATAL: i32 = 100;

/// An error that must stop the container.
#[derive(Debug, thiserror::Error)]
#[error("fatal: {0}")]
pub struct Fatal(pub String);

/// Make an [`anyhow::Error`] that is fatal.
pub fn fatal(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Fatal(msg.into()))
}

/// Return true if the error chain contains a [`Fatal`] error.
pub fn is_fatal(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<Fatal>().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatal_is_found_through_context() {
        let err = fatal("no tmpfs").context("start failed");
        assert!(is_fatal(&err));
        assert!(!is_fatal(&anyhow::anyhow!("other")));
    }
}
