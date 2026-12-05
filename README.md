# tiny-ovpn-server

A small OpenVPN Community server in a container. The `tovpn` program
configures and supervises OpenVPN 2.7 and dnsmasq. You manage it with a CLI.
There is no web page.

> Status: the daemon (`tovpn serve`) and its core are done (#1).
> The CLI commands for profiles (#2) and settings (#3), and the container
> image (#4), are not done yet.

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
| `server.public_host` | *(empty)* | Public host name or IPv4 address. Exported profiles use it. |
| `server.udp_port` | `1194` | Public UDP port (compose port map). Exported profiles use it. |
| `server.tcp_port` | `443` | Public TCP port (compose port map). Exported profiles use it. |
| `dns.upstreams` | `1.1.1.1,1.0.0.1` | IPv4 addresses of the upstream DNS servers. |
| `log.level` | `info` | Daemon log level: `error`, `warn`, `info`, `debug` or `trace`. |

On the first start, the daemon makes the CA, the server certificate and the
tls-crypt-v2 server key.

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

Without the module, the server works in userspace mode.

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
