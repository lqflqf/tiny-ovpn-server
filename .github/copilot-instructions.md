# tiny-ovpn-server

Rust service that manages an OpenVPN Community Edition server.

## Stack
- **Language:** Rust (stable). `rustup` and `cargo` are already installed in `~/.cargo/bin`; don't reinstall them.
- **VPN:** OpenVPN Community (`openvpn` binary). The app writes its config, starts and supervises the process, and controls it through the management interface (local TCP or Unix socket).
- **Persistence:** SQLite.
- **Deployment:** Docker (`Dockerfile`, `docker-compose.yml`).
- **Interface:** CLI only; no web admin page.

## Conventions
- Set config with environment variables and keep sensible defaults.
- Don't use `unwrap()` outside tests.
- Never log keys or secrets.
- Before committing, run `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test`.
- Never commit keys, certs, `.ovpn` files or `*.db` files.
- Write docs, comments and messages in ASD-STE100 Simplified Technical English.
