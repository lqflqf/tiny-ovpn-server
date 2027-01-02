# tiny-ovpn-server

<div align="center">
<pre>
╭────────────────────────────────────────╮
│                                        │
│   ██╗ ███╗ ████╗█╗ █╗█╗  █╗███╗ █╗ █╗  │
│  █╔═█╗█╔═█╗█╔══╝██╗█║█║  █║█╔═█╗██╗█║  │
│  █║ █║███╔╝███╗ █╚██║█║  █║███╔╝█╚██║  │
│  █║ █║█╔═╝ █╔═╝ █║╚█║╚█╗█╔╝█╔═╝ █║╚█║  │
│  ╚██╔╝█║   ████╗█║ █║ ╚█╔╝ █║   █║ █║  │
│   ╚═╝ ╚╝   ╚═══╝╚╝ ╚╝  ╚╝  ╚╝   ╚╝ ╚╝  │
│                                        │
╰────────────────────────────────────────╯
</pre>
</div>

<p align="center">
  <a href="https://github.com/lqflqf/tiny-ovpn-server/actions/workflows/main.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/lqflqf/tiny-ovpn-server/main.yml?branch=main&label=build"></a>
  <a href="https://github.com/lqflqf/tiny-ovpn-server/pkgs/container/tiny-ovpn-server"><img alt="Package" src="https://img.shields.io/badge/package-ghcr.io-blue?logo=docker&logoColor=white"></a>
  <a href="https://github.com/lqflqf/tiny-ovpn-server/releases/latest"><img alt="Release" src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.github.com%2Frepos%2Flqflqf%2Ftiny-ovpn-server%2Freleases%2Flatest&query=%24.tag_name&label=release&color=blue"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/lqflqf/tiny-ovpn-server"></a>
</p>

A small OpenVPN Community 2.7 server in a container, for hosts with little
memory. One Rust program, `tovpn`, configures and supervises OpenVPN and
dnsmasq. You manage it with a CLI. There is no web page.

- **One process, two protocols.** OpenVPN accepts clients on `443/udp` and
  `443/tcp`. It uses data channel offload (DCO) if the host has the `ovpn`
  kernel module, and a tun interface if not.
- **Full tunnel.** Clients get addresses from `10.13.20.0/24` (253 clients)
  and cannot reach other clients. Client IPv6 traffic is blocked.
- **Own DNS.** dnsmasq on the first address of the subnet answers all client
  DNS queries on port 53.
- **Strict TLS.** TLS 1.3 only, tls-crypt-v2 for each profile, data ciphers
  `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`.
- **Live revocation.** The daemon checks each client certificate against the
  database at connect and at each re-authentication, and keeps a CRL.

Clients: OpenVPN 2.5 or later, and OpenVPN Connect 3.x. On macOS and
Windows, I strongly recommend [Viscosity](https://www.sparklabs.com/viscosity/).

## Light-weight by design

Light-weight solutions are my technical preference: few parts, small parts,
and no process that stays in memory without work to do. The image follows
this rule, and I recommend the same rule for the host.

### The image

Measured memory use of `2.7.10-r13` on `linux/amd64`. The process values are
RSS. They are almost the same with DCO and with tun:

| Process | Idle | 10 clients |
|---|---|---|
| `tovpn` | 3.5 MB | 3.5 MB |
| `openvpn` | 6.8 MB | 9.4 MB |
| `dnsmasq` | 1.2 MB | 1.2 MB |
| All of the container | 5 to 19 MiB | 7 to 21 MiB |

The container value is from `docker stats` and includes page cache. It is low
if the files of the image are already in the page cache of the host, and high
if the container reads them from the disk. The kernel can get this cache back
when it needs memory.

- I selected Rust, not Go, for `tovpn` to keep the memory use low. Rust does
  not need a garbage collector or a large runtime.
- `tovpn` is the daemon and the CLI. When idle, the daemon has 2 threads
  and less than 1 MB of heap and stack. The remaining RSS is the program
  file. A CLI command starts, does its work and stops.
- SQLite runs in the `tovpn` process. There is no database server, no web
  server and no script interpreter.
- One OpenVPN process serves UDP and TCP. Each client adds approximately
  0.25 MB.
- Alpine Linux and s6-overlay: the image is approximately 10 MB compressed
  and 35 MB on the disk.

### The host

| Layer | My choice | Instead of |
|---|---|---|
| OS | Alpine Linux | A general-purpose distribution |
| Containers | containerd and nerdctl | The Docker daemon |
| Upstream DNS | Unbound on the host, DNS over TLS | A public resolver in plain text |

```text
Alpine Linux host
├── containerd + nerdctl
│   └── network "tovpn" 10.4.10.0/24
│       └── tiny-ovpn-server 10.4.10.2
│           ├── tovpn     daemon, CLI and SQLite
│           ├── openvpn   443/udp and 443/tcp
│           └── dnsmasq   ──► 10.4.10.1:53
└── unbound 10.4.10.1:53  ──► DNS over TLS ──► Cloudflare or Google
```

A dedicated network gives the server a fixed address. Unbound answers only
this network and sends the queries through TLS. Make the network:

```sh
nerdctl network create --subnet 10.4.10.0/24 --gateway 10.4.10.1 tovpn
```

Add the network to the service in
[`docker-compose.yml`](docker-compose.yml). It replaces the default network:

```yaml
services:
  tiny-ovpn-server:
    networks:
      tovpn:
        ipv4_address: 10.4.10.2
networks:
  tovpn:
    external: true
```

Add an Unbound configuration file:

```text
# /etc/unbound/unbound.conf.d/tovpn.conf
server:
    interface: 10.4.10.1
    ip-freebind: yes                      # start before the bridge exists
    access-control: 10.4.10.0/24 allow
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 8.8.8.8@853#dns.google
```

After the container starts, set the upstream:

```sh
nerdctl compose exec tiny-ovpn-server tovpn config set dns.upstreams 10.4.10.1
```

This host is a recommendation, not a requirement. The image operates the
same with Docker and with public DNS servers.

## Deploy

Image: `ghcr.io/lqflqf/tiny-ovpn-server` (`linux/amd64`, `linux/arm64`).
Tags: `<OpenVPN version>-r<N>` (fixed, for example `2.7.10-r1`), `latest` and
`sha-<short commit>`. The examples use `docker`. With nerdctl, write
`nerdctl` for `docker`.

With [`docker-compose.yml`](docker-compose.yml):

```sh
docker compose up -d
docker compose exec tiny-ovpn-server tovpn server status
```

Or with `docker run`:

```sh
docker run -d --name tiny-ovpn-server --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 443:443/udp -p 443:443/tcp \
  -v "$PWD/data:/data" \
  --tmpfs /run/tovpn:mode=0700 \
  --stop-timeout 30 \
  -e TOVPN_SERVER_PUBLIC_HOST=vpn.example.com \
  ghcr.io/lqflqf/tiny-ovpn-server:latest
```

`TOVPN_SERVER_PUBLIC_HOST` is optional. Without it, the daemon gets the public
IPv4 address from `https://ipv4.icanhazip.com` on the first start. It does not
use a proxy for this. If the host needs a proxy, set the variable.

### Requirements

- `NET_ADMIN`, `/dev/net/tun` and `net.ipv4.ip_forward=1` on a bridge
  network. Host networking is not supported.
- `/run/tovpn` is a tmpfs with mode 0700. If not, the container stops with
  exit code 100.
- Keep `SETPCAP`. OpenVPN needs it to keep `NET_ADMIN` as `nobody`.
- For DCO, the host needs the `ovpn` module: Linux 6.16 or later, or
  `ovpn-backports`. Put `ovpn` in `/etc/modules-load.d/ovpn.conf`.

> [!WARNING]
> `./data/tovpn.db` contains the CA key and all client keys in plain text.
> Without it, the next start makes a new CA and all old profiles stop
> working. Make backups. Keep the database, its backups and the `.ovpn` files
> private.

### Back up and restore

Do not copy only `tovpn.db` while the server runs: the newest data is in
`tovpn.db-wal`, so the copy can be empty. Use this command. The server
continues to run:

```sh
docker compose exec tiny-ovpn-server tovpn server backup
```

The backup is one file, `./data/tovpn-backup-<time>.db`. Move it to a
different disk. As an alternative, stop the container and copy all of
`./data`.

If you stop a backup before it is complete, its temporary file
`.tovpn-backup-<id>.tmp` can stay. It contains private keys. The next backup to
the same directory deletes it. In `./data`, the next start of the server also
deletes it.

To restore a backup:

```sh
docker compose down
mv data data.old
mkdir -m 700 data
cp tovpn-backup-<time>.db data/tovpn.db
docker compose up -d
docker compose exec tiny-ovpn-server tovpn profile list
```

A backup also has the old state of the profiles. After a restore, do again
each deactivation, renewal and deletion that you did after the backup.

### Build from the source

Remove the comment characters from the `build` section of
[`docker-compose.yml`](docker-compose.yml). The build argument
`TOVPN_VERSION` is necessary. `TOVPN_BUILD_TIME` (UTC,
`YYYY-MM-DDTHH:MM:SSZ`) is optional. It is the build time in the start-up
banner:

```sh
TOVPN_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) docker compose build
```

## Settings

The settings are in the database. Use the CLI in the container
(`docker compose exec tiny-ovpn-server tovpn ...`):

```sh
tovpn config list                 # key, value, default and description
tovpn config get <key>
tovpn config set <key> <value>    # checks the value
tovpn config reset <key>          # set the default again
```

| Key | Default | Use | Applies |
|---|---|---|---|
| `server.public_host` | IPv4 from icanhazip.com | Host name or IPv4 address in exported profiles | Next export |
| `server.udp_port` | `443` | Host UDP port in exported profiles | Next export |
| `server.tcp_port` | `443` | Host TCP port in exported profiles | Next export |
| `server.data_cipher` | `AES-128-GCM` | Preferred cipher: `AES-128-GCM`, `AES-256-GCM` or `CHACHA20-POLY1305` | New connections |
| `dns.upstreams` | `1.1.1.1,1.0.0.1` | 1 to 8 upstream DNS IPv4 addresses | At once |
| `vpn.subnet` | `10.13.20.0/24` | Private IPv4 `/24` tunnel subnet | Next OpenVPN start |
| `vpn.mtu` | `1420` | Tunnel MTU, `1280` to `1500`. TCP MSS is clamped to MTU minus 60 | Next OpenVPN start |
| `log.level` | `info` | `error`, `warn`, `info`, `debug` or `trace` | At once |

- The container always listens on port 443. The port settings are only the
  host ports. If you change one, also change the port map, for example
  `-p 51820:443/udp`.
- After a change to `server.public_host` or a port, export the profiles
  again. Old profile files keep the old values.
- Databases from earlier versions keep the old UDP default `1194`. To use
  `443`, run `tovpn config reset server.udp_port`. Then change the port map
  to `443:443/udp` and export the profiles again.
- `tovpn server restart` applies `vpn.subnet` and `vpn.mtu` at once and
  disconnects all sessions.
- The server selects the first cipher in the order of `server.data_cipher`
  that the client also has. Exported files have no cipher, thus a cipher
  change needs no new export.
- If the daemon does not run, `config set` saves the value for the next
  start.
- The database is always `/data/tovpn.db` in the container. To keep it in a
  different location on the host, change the volume that you mount at `/data`.

### First values from the environment

When the daemon makes the database, `TOVPN_<KEY>` gives the first value of a
setting. `<KEY>` is the key in upper case with `_` for `.`, for example
`TOVPN_SERVER_PUBLIC_HOST` or `TOVPN_DNS_UPSTREAMS`.

- The daemon checks the variables at each start. An invalid value stops the
  container with exit code 100. An empty variable is ignored.
- If a `TOVPN_` variable is unknown, the daemon ignores it and the log shows a
  warning. Examine the name for typing errors.
- After the first start, the variables do not change the settings, and the
  log tells you. Use `tovpn config set`.
- `config reset` sets the built-in default, not the variable value. The
  exception is `server.public_host`: its default is the first value.

## Usage

```sh
tovpn server status                        # exit code 0 only if healthy (HEALTHCHECK)
tovpn server restart                       # restart OpenVPN, disconnect all sessions
tovpn server backup [FILE]                 # copy the database while the server runs

tovpn profile add [name] [--expires 3650d] [--note TEXT]
tovpn profile list
tovpn profile show <id>
tovpn profile export <id> [-o [FILE]] [--tcp]
tovpn profile renew <id> [--expires 3650d] # new keys; the old file stops working
tovpn profile deactivate <id>              # disconnect and block
tovpn profile activate <id>                # the same file works again
tovpn profile delete <id>                  # only an inactive profile

tovpn session list [--profile <id>]
tovpn session kill <session-id>            # the client connects again
```

- The server is healthy if OpenVPN and dnsmasq run, and dnsmasq listens on the
  tunnel address.
- A profile has its own certificate and tls-crypt-v2 key. Many devices can
  use one profile at the same time.
- IDs are never used again. The name is optional (default `profile-<ID>`):
  1 to 64 characters `a-z`, `0-9`, `.`, `_` or `-`, starting with `a-z` or
  `0-9`.
- `--expires` is 1 to 3650 days and cannot go past the CA expiry (20 years
  from the first start).
- A profile file has one protocol: UDP (`server.udp_port`) by default, TCP
  (`server.tcp_port`) with `--tcp`. For the two protocols, export two files.
  `-o` without FILE writes `<name>.ovpn` or `<name>+tcp.ovpn`.
- `profile list`, `show` and `export`, and `server backup` read the database.
  All other profile and session commands need the daemon.

Export from the host with `-T`, so that Docker does not change the line ends.
The file contains the private key: send it through a safe channel. The shell
of the host makes the file, so set `umask 077` first. If not, other users of
the host can possibly read the key. `umask` does not change the mode of a file
that exists.

```sh
umask 077
docker compose exec -T tiny-ovpn-server tovpn profile export 1 > alice.ovpn
docker compose exec -T tiny-ovpn-server tovpn profile export 1 --tcp > alice+tcp.ovpn
```

Import it in Viscosity, with *Import Profile* in OpenVPN Connect, or with
`openvpn --config alice.ovpn`.

## Logs

`docker compose logs -f tiny-ovpn-server`. Lines start with `tovpn`,
`openvpn` or `dnsmasq[<pid>]`. `log.level` changes only the `tovpn` lines.

At each start, the daemon writes a banner with the logo, the version and the
build time. It is 40 columns wide and needs a UTF-8 terminal. On a narrow
screen, add `--no-log-prefix`.

## License

MIT. See [LICENSE](LICENSE).
