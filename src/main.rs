//! `tovpn`: command line entry point.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tiny_ovpn_server::{daemon, error, logging, paths::Paths};

#[derive(Parser)]
#[command(name = "tovpn", version = tiny_ovpn_server::version(), about = "Small OpenVPN Community server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon (container entry point, started by s6).
    Serve {
        /// File descriptor for the s6 readiness notification.
        /// Default: 3 if it is an open pipe.
        #[arg(long)]
        notify_fd: Option<i32>,
    },
    /// Stop an orphaned OpenVPN and delete the key files (s6 finish script).
    #[command(hide = true)]
    Cleanup,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let log = logging::init();
    match cli.command {
        Command::Serve { notify_fd } => serve(notify_fd.or_else(default_notify_fd), log),
        Command::Cleanup => match daemon::cleanup(&Paths::from_env()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!("{e:#}");
                ExitCode::FAILURE
            }
        },
    }
}

fn serve(notify_fd: Option<i32>, log: logging::Handle) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opts = daemon::Options { notify_fd };
    match runtime.block_on(daemon::run(opts, log)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if error::is_fatal(&e) => {
            tracing::error!("{e:#}");
            ExitCode::from(error::EXIT_FATAL as u8)
        }
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

/// s6 gives the readiness pipe as file descriptor 3.
fn default_notify_fd() -> Option<i32> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: fstat writes into `st` only. A closed descriptor gives -1.
    let rc = unsafe { libc::fstat(3, st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: fstat returned 0, so `st` is initialized.
    let st = unsafe { st.assume_init() };
    (st.st_mode & libc::S_IFMT == libc::S_IFIFO).then_some(3)
}
