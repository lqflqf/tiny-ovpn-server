//! `tovpn`: command line entry point.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tiny_ovpn_server::{cli, daemon, error, logging, paths::Paths};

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
    /// Show and change the server settings.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Operate the server.
    Server {
        #[command(subcommand)]
        command: ServerCommand,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Show all settings with their values, defaults and descriptions.
    List,
    /// Show the value of one setting.
    Get { key: String },
    /// Change the value of one setting.
    Set { key: String, value: String },
    /// Set one setting back to its default value.
    Reset { key: String },
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Restart OpenVPN. All sessions are disconnected.
    Restart,
    /// Show the server state. The exit code is 0 only if the server is healthy.
    Status,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { notify_fd } => {
            serve(notify_fd.or_else(default_notify_fd), logging::init())
        }
        Command::Cleanup => {
            logging::init();
            match daemon::cleanup(&Paths::from_env()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    tracing::error!("{e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Config { command } => client(config(command)),
        Command::Server { command } => client(server(command)),
    }
}

/// Run a client command. Write errors to stderr.
fn client(cmd: impl Future<Output = anyhow::Result<ExitCode>>) -> ExitCode {
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(cmd));
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn config(command: ConfigCommand) -> anyhow::Result<ExitCode> {
    let paths = Paths::from_env();
    let conn = cli::open_db(&paths)?;
    let (key, value) = match command {
        ConfigCommand::List => {
            print!("{}", cli::config_list(&conn)?);
            return Ok(ExitCode::SUCCESS);
        }
        ConfigCommand::Get { key } => {
            println!("{}", cli::config_get(&conn, &key)?);
            return Ok(ExitCode::SUCCESS);
        }
        ConfigCommand::Set { key, value } => {
            let value = cli::config_set(&conn, &key, &value)?;
            (key, value)
        }
        ConfigCommand::Reset { key } => {
            let value = cli::config_reset(&conn, &key)?;
            (key, value)
        }
    };
    drop(conn);
    println!("{key} = {value}");
    for note in cli::change_notes(&key, &value) {
        println!("{note}");
    }
    match cli::notify_change(&paths, &key).await {
        Ok(Some(msg)) => println!("{msg}"),
        Ok(None) => {}
        Err(e) => {
            eprintln!("error: the value is saved, but the daemon cannot apply it: {e:#}");
            return Ok(ExitCode::FAILURE);
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn server(command: ServerCommand) -> anyhow::Result<ExitCode> {
    let paths = Paths::from_env();
    match command {
        ServerCommand::Restart => {
            cli::server_restart(&paths).await?;
            println!("OpenVPN restarts now. All sessions are disconnected.");
            Ok(ExitCode::SUCCESS)
        }
        ServerCommand::Status => {
            let status = cli::server_status(&paths).await?;
            print!("{}", status.text);
            Ok(if status.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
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
