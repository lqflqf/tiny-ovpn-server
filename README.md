# tiny-ovpn-server

A small OpenVPN Community server in a container. The `tovpn` program
configures and supervises OpenVPN 2.7 and dnsmasq. You manage it with a CLI.
There is no web page.

> Status: the daemon (`tovpn serve`) and its core (#1), and the CLI commands
> for settings and server operation (#3), are done. The CLI commands for
> profiles (#2) and the container image (#4) are not done yet.

## What the daemon does

- It runs one OpenVPN process that accepts clients on `1194/udp` and `1194/tcp`.
- It uses data channel offload (DCO) if the host kernel has the `ovpn` module.
  If not, OpenVPN uses a normal tun interface.
- It gives clients addresses from `10.13.20.0/24` (253 clients) and sends all
  client traffic through the VPN (full tunnel). Clients cannot reach other clients.
- It blocks client IPv6 traffic, so that IPv6 does not leak outside the VPN.
- It runs dnsmasq on `10.13.20.1` as the DNS server for the clients. It sends
  all client DNS queries on port 53 to dnsmasq.
- It checks each client certificate against the database when the client
  connects and at each re-authentication. It keeps a certificate revocation
  list (CRL).
- Security is fixed: TLS 1.3 only, tls-crypt-v2 for each profile, and the data
  ciphers `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`.

The full design is in issue #1.

## Configuration

There is one environment variable:

| Variable | Default | Use |
|---|---|---|
| `TOVPN_DATA_DIR` | `/data` | Directory of the database `tovpn.db` |

All other configuration is in the `settings` table of the database:

| Key | Default | Use |
|---|---|---|
| `server.public_host` | public IPv4 address from ifconfig.me | Public host name or IPv4 address. Exported profiles use it. |
| `server.udp_port` | `1194` | Public UDP port (compose port map). Exported profiles use it. |
| `server.tcp_port` | `443` | Public TCP port (compose port map). Exported profiles use it. |
| `dns.upstreams` | `1.1.1.1,1.0.0.1` | IPv4 addresses of the upstream DNS servers. |
| `log.level` | `info` | Daemon log level: `error`, `warn`, `info`, `debug` or `trace`. |

On the first start, the daemon makes the database, the CA, the server
certificate and the tls-crypt-v2 server key. It also gets the public IPv4
address of the host from `https://ifconfig.me/ip` (through IPv4 only). It uses
this address as the value and the default value of `server.public_host`. If the
request fails, `server.public_host` stays empty and the log shows a warning.

### Settings commands

Run the commands in the container, for example
`docker compose exec tiny-ovpn-server tovpn config list`.

```sh
tovpn config list                # key, value, default and description
tovpn config get <key>
tovpn config set <key> <value>
tovpn config reset <key>         # set the default value again
```

Check `server.public_host` after the first start. To use a host name, or if
the daemon did not find the address, set it:

```sh
tovpn config set server.public_host vpn.example.com
```

- `config set` checks the value. If the value is not valid, the command stops
  and shows the permitted values. An unknown key is an error.
- `dns.upstreams` is a comma-separated list of 1 to 8 IPv4 addresses.
- No setting needs a server restart. A change to `dns.upstreams` or
  `log.level` applies at once. VPN sessions stay connected.
- A change to `server.public_host`, `server.udp_port` or `server.tcp_port`
  applies to the next profile export. Export the profiles again.
- The container always listens on `1194/udp` and `1194/tcp`.
  `server.udp_port` and `server.tcp_port` are only the public ports. If you
  change one of them, also change the port map in `docker-compose.yml`, for
  example `"51820:1194/udp"`.
- If the daemon does not run, the value is saved and applies at the next start.
- The CLI does not make the database. Start the server first.

## Server operation

```sh
tovpn server status
tovpn server restart
```

- `server status` shows the daemon state, the OpenVPN state, the DCO state and
  its reason, the dnsmasq state, the number of sessions and the expiry dates of
  the server and CA certificates. The exit code is 0 only if the server is
  healthy: OpenVPN and dnsmasq run. The Docker `HEALTHCHECK` uses this exit code.
- `server restart` restarts OpenVPN. All sessions are disconnected. Use it to
  try DCO again after a fallback to userspace mode, for example after you
  installed the `ovpn` module on the host.

## Security of the database

The database contains **all private keys** (CA, server and clients) in plain
text. Protect `tovpn.db` like a private key:

- The daemon makes `$TOVPN_DATA_DIR` mode 0700 and the database files mode 0600.
- Keep backups of the database in a safe place.
- Do not commit `*.db` files.

`/run/tovpn` must be a tmpfs. The daemon writes the server key files there only
while OpenVPN runs. If `/run/tovpn` is not a tmpfs, the daemon stops with exit
code 100.

## Host setup for DCO

DCO needs the `ovpn` kernel module on the host:

- Linux 6.16 or later has the module. For older kernels, install `ovpn-backports`.
- Load the module at boot: put `ovpn` in `/etc/modules-load.d/ovpn.conf`.
- Do not drop the `SETPCAP` capability from the container. OpenVPN needs it to
  keep `NET_ADMIN` after it changes to the user `nobody`.

Without the module, the server works in userspace mode. `tovpn server status`
shows the DCO state and the reason.

## Supported clients

- OpenVPN 2.5 or later (built with OpenSSL 1.1.1 or later).
- OpenVPN Connect 3.x.

Older clients cannot connect, and they get no error message, because the
server drops packets without a valid tls-crypt-v2 key.

## DNS

- dnsmasq answers only queries that arrive through the tunnel.
- Port 53 redirection does not stop clients that use DNS over HTTPS (DoH) or
  DNS over TLS (DoT).
- dnsmasq does not encrypt the queries to the upstream servers.

## Logs

All logs go to the container output. Read them with
`docker compose logs -f tiny-ovpn-server`.

- Lines from the daemon start with `tovpn`.
- Lines from OpenVPN start with `openvpn`.
- Lines from dnsmasq start with `dnsmasq[<pid>]`.

`log.level` changes only the daemon log. OpenVPN always logs at `verb 3`.

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

Some tests need external tools and are ignored by default:

```sh
# tls-crypt-v2 key generation with a real OpenVPN 2.7 binary
TOVPN_TEST_OPENVPN=/path/to/openvpn cargo test -- --ignored tls_crypt_v2
# nftables syntax check, in a private network namespace
sudo unshare -n env "PATH=$PATH" TOVPN_TEST_NFT=1 cargo test -- --ignored nft_syntax
```

## License

MIT. See [LICENSE](LICENSE).
