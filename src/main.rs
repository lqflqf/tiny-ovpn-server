//! `tovpn`: command line entry point.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tiny_ovpn_server::cli::ProfileChange;
use tiny_ovpn_server::render::Protocol;
use tiny_ovpn_server::{cli, daemon, db, error, fsutil, logging, paths::Paths, profiles};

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
        #[arg(long)]
        notify_fd: Option<i32>,
    },
    /// Stop an orphaned OpenVPN and delete the key files. The s6 finish script runs this.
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
    /// Manage the connection profiles.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Show and disconnect the VPN sessions.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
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
    /// Write a copy of the database to a new file. The server continues to run.
    /// The file contains all private keys.
    Backup {
        /// The new file [default: tovpn-backup-<time>.db in the data directory].
        file: Option<PathBuf>,
    },
    /// Show the server state. The exit code is 0 only if the server is healthy.
    Status,
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// Add a profile. The command shows the ID of the new profile.
    Add {
        /// Name of the profile: 1 to 64 characters a-z, 0-9, '.', '_' or '-'.
        /// [default: profile-<ID>]
        #[arg(value_parser = parse_name)]
        name: Option<String>,
        /// Lifetime of the certificate, 1 to 3650 days [default: 3650d].
        #[arg(long, value_name = "DAYS", value_parser = cli::parse_days)]
        expires: Option<i64>,
        /// A note about the profile, for example the user.
        #[arg(long)]
        note: Option<String>,
    },
    /// Show all profiles.
    List,
    /// Show one profile.
    Show {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
    },
    /// Write the .ovpn file of a profile. The file contains the private key.
    Export {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
        /// Write to FILE (mode 0600), not to stdout.
        /// Without FILE: <name>.ovpn, or <name>+tcp.ovpn with --tcp.
        #[arg(short = 'o', long = "output", value_name = "FILE", num_args = 0..=1)]
        output: Option<Option<PathBuf>>,
        /// Connect over TCP (server.tcp_port), not over UDP (server.udp_port).
        #[arg(long)]
        tcp: bool,
    },
    /// Make a new certificate and key. Devices with the old file are disconnected.
    Renew {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
        /// Lifetime of the new certificate, 1 to 3650 days [default: 3650d].
        #[arg(long, value_name = "DAYS", value_parser = cli::parse_days)]
        expires: Option<i64>,
    },
    /// Stop a profile. Its sessions are disconnected and cannot connect again.
    Deactivate {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
    },
    /// Let an inactive profile connect again with the same .ovpn file.
    Activate {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
    },
    /// Delete an inactive profile, its certificates and its sessions.
    Delete {
        #[arg(value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
    },
}

#[derive(Subcommand)]
enum SessionCommand {
    /// Show the active sessions.
    List {
        /// Show only the sessions of this profile ID.
        #[arg(long, value_name = "ID", value_parser = clap::value_parser!(i64).range(1..))]
        profile: Option<i64>,
    },
    /// Disconnect a session. The client connects again after some seconds.
    Kill {
        #[arg(value_name = "SESSION_ID", value_parser = clap::value_parser!(i64).range(1..))]
        id: i64,
    },
}

fn parse_name(value: &str) -> Result<String, String> {
    profiles::validate_name(value)
        .map(|()| value.to_string())
        .map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    if let Err(e) = fsutil::disable_core_dumps() {
        eprintln!("warning: cannot turn off core dumps: {e}");
    }
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { notify_fd } => serve(notify_fd, logging::init()),
        Command::Cleanup => {
            logging::init();
            match daemon::cleanup(&Paths::production()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    tracing::error!("{e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Config { command } => client(config(command)),
        Command::Server { command } => client(server(command)),
        Command::Profile { command } => client(profile(command)),
        Command::Session { command } => client(session(command)),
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
    let paths = Paths::production();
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
    let paths = Paths::production();
    match command {
        ServerCommand::Restart => {
            cli::server_restart(&paths).await?;
            println!("OpenVPN restarts now. All sessions are disconnected.");
            Ok(ExitCode::SUCCESS)
        }
        ServerCommand::Backup { file } => {
            print!("{}", cli::server_backup(&paths, file, now())?);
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

async fn profile(command: ProfileCommand) -> anyhow::Result<ExitCode> {
    let paths = Paths::production();
    let text = match command {
        ProfileCommand::Add {
            name,
            expires,
            note,
        } => cli::profile_add(&paths, name.as_deref(), expires, note.as_deref()).await?,
        ProfileCommand::List => cli::profile_list(&cli::open_db(&paths)?, now())?,
        ProfileCommand::Show { id } => cli::profile_show(&cli::open_db(&paths)?, id, now())?,
        ProfileCommand::Export { id, output, tcp } => {
            let protocol = if tcp { Protocol::Tcp } else { Protocol::Udp };
            let (p, conf) = cli::profile_export(&cli::open_db(&paths)?, id, protocol)?;
            if p.status != db::ProfileStatus::Active {
                eprintln!(
                    "warning: profile {id} is {}. The file cannot connect until you run: tovpn profile activate {id}",
                    p.status
                );
            }
            match output {
                None => {
                    let mut out = std::io::stdout().lock();
                    out.write_all(conf.as_bytes())?;
                    out.flush()?;
                    return Ok(ExitCode::SUCCESS);
                }
                Some(path) => {
                    let path =
                        path.unwrap_or_else(|| PathBuf::from(export_file_name(&p.name, protocol)));
                    fsutil::set_umask(0o077);
                    fsutil::atomic_write(&path, conf.as_bytes(), 0o600)?;
                    format!("Profile {id} ({}) written to {}\n", p.name, path.display())
                }
            }
        }
        ProfileCommand::Renew { id, expires } => {
            let change = ProfileChange::Renew {
                expires_days: expires,
            };
            cli::profile_change(&paths, change, id).await?
        }
        ProfileCommand::Deactivate { id } => {
            cli::profile_change(&paths, ProfileChange::Deactivate, id).await?
        }
        ProfileCommand::Activate { id } => {
            cli::profile_change(&paths, ProfileChange::Activate, id).await?
        }
        ProfileCommand::Delete { id } => {
            cli::profile_change(&paths, ProfileChange::Delete, id).await?
        }
    };
    print!("{text}");
    Ok(ExitCode::SUCCESS)
}

/// Default file name of `profile export -o`. A TCP profile gets its own
/// name, so that it does not replace the UDP profile. Profile names cannot
/// contain `+`, so the TCP name cannot be the name of a different profile.
fn export_file_name(name: &str, protocol: Protocol) -> String {
    match protocol {
        Protocol::Udp => format!("{name}.ovpn"),
        Protocol::Tcp => format!("{name}+tcp.ovpn"),
    }
}

async fn session(command: SessionCommand) -> anyhow::Result<ExitCode> {
    let paths = Paths::production();
    let text = match command {
        SessionCommand::List { profile } => cli::session_list(&paths, profile).await?,
        SessionCommand::Kill { id } => cli::session_kill(&paths, id).await?,
    };
    print!("{text}");
    Ok(ExitCode::SUCCESS)
}

fn now() -> i64 {
    tiny_ovpn_server::now()
}

fn serve(notify_fd: Option<i32>, log: logging::Handle) -> ExitCode {
    // One thread is sufficient: the daemon mostly waits, and the DB has its own
    // thread. Slow work on this thread stops all tasks, so use `spawn_blocking`.
    let runtime = match tokio::runtime::Builder::new_current_thread()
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
            ExitCode::from(error::EXIT_FATAL)
        }
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("tovpn").chain(args.iter().copied()))
    }

    #[test]
    fn profile_add_arguments() {
        let cli = parse(&[
            "profile",
            "add",
            "alice",
            "--expires",
            "30d",
            "--note",
            "Alice",
        ])
        .unwrap();
        let Command::Profile {
            command:
                ProfileCommand::Add {
                    name,
                    expires,
                    note,
                },
        } = cli.command
        else {
            panic!("not profile add");
        };
        assert_eq!(name.as_deref(), Some("alice"));
        assert_eq!(expires, Some(30));
        assert_eq!(note.as_deref(), Some("Alice"));

        let Command::Profile {
            command: ProfileCommand::Add { expires, note, .. },
        } = parse(&["profile", "add", "bob"]).unwrap().command
        else {
            panic!("not profile add");
        };
        assert_eq!((expires, note), (None, None));

        let Command::Profile {
            command: ProfileCommand::Add { name, note, .. },
        } = parse(&["profile", "add", "--note", "Carol"])
            .unwrap()
            .command
        else {
            panic!("not profile add");
        };
        assert_eq!((name, note.as_deref()), (None, Some("Carol")));
        assert!(parse(&["profile", "add"]).is_ok());

        for bad in [
            &["profile", "add", "Alice"][..],
            &["profile", "add", "profile-3"],
            &["profile", "add", "a", "--cipher", "AES-128-GCM"],
            &["profile", "add", "a", "--expires", "0d"],
            &["profile", "add", "a", "--expires", "3651d"],
            &["profile", "add", "a", "b"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn profile_ids_must_be_positive_integers() {
        for cmd in [
            "show",
            "export",
            "renew",
            "deactivate",
            "activate",
            "delete",
        ] {
            assert!(parse(&["profile", cmd, "7"]).is_ok(), "{cmd}");
            for bad in ["0", "-1", "alice", "1.5"] {
                assert!(parse(&["profile", cmd, bad]).is_err(), "{cmd} {bad}");
            }
        }
        assert!(parse(&["profile", "revoke", "7"]).is_err());
        assert!(parse(&["profile", "list", "--json"]).is_err());
    }

    #[test]
    fn renew_expires_argument() {
        let expires = |args: &[&str]| match parse(args).unwrap().command {
            Command::Profile {
                command: ProfileCommand::Renew { expires, .. },
            } => expires,
            _ => panic!("not profile renew"),
        };
        assert_eq!(expires(&["profile", "renew", "7"]), None);
        assert_eq!(
            expires(&["profile", "renew", "7", "--expires", "30d"]),
            Some(30)
        );
        for bad in ["0d", "3651", "x"] {
            assert!(
                parse(&["profile", "renew", "7", "--expires", bad]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn export_output_argument() {
        let output = |args: &[&str]| match parse(args).unwrap().command {
            Command::Profile {
                command: ProfileCommand::Export { output, .. },
            } => output,
            _ => panic!("not profile export"),
        };
        assert_eq!(output(&["profile", "export", "7"]), None);
        assert_eq!(output(&["profile", "export", "7", "-o"]), Some(None));
        assert_eq!(
            output(&["profile", "export", "7", "-o", "a.ovpn"]),
            Some(Some(PathBuf::from("a.ovpn")))
        );
    }

    #[test]
    fn export_tcp_argument() {
        let export = |args: &[&str]| match parse(args).unwrap().command {
            Command::Profile {
                command: ProfileCommand::Export { output, tcp, .. },
            } => (output, tcp),
            _ => panic!("not profile export"),
        };
        assert_eq!(export(&["profile", "export", "7"]), (None, false));
        assert_eq!(export(&["profile", "export", "7", "--tcp"]), (None, true));
        assert_eq!(
            export(&["profile", "export", "7", "-o", "--tcp"]),
            (Some(None), true)
        );
        assert_eq!(
            export(&["profile", "export", "7", "--tcp", "-o", "a.ovpn"]),
            (Some(Some(PathBuf::from("a.ovpn"))), true)
        );
        assert_eq!(export_file_name("alice", Protocol::Udp), "alice.ovpn");
        assert_eq!(export_file_name("alice", Protocol::Tcp), "alice+tcp.ovpn");
    }

    #[test]
    fn session_arguments() {
        let Command::Session {
            command: SessionCommand::List { profile },
        } = parse(&["session", "list", "--profile", "7"])
            .unwrap()
            .command
        else {
            panic!("not session list");
        };
        assert_eq!(profile, Some(7));
        assert!(parse(&["session", "list", "--profile", "alice"]).is_err());
        assert!(parse(&["session", "list", "--json"]).is_err());
        assert!(parse(&["session", "kill", "42"]).is_ok());
        assert!(parse(&["session", "kill", "x"]).is_err());
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
