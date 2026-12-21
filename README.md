# tiny-ovpn-server

```text
 ██╗ ███╗ ████╗█╗ █╗█╗  █╗███╗ █╗ █╗
█╔═█╗█╔═█╗█╔══╝██╗█║█║  █║█╔═█╗██╗█║
█║ █║███╔╝███╗ █╚██║█║  █║███╔╝█╚██║
█║ █║█╔═╝ █╔═╝ █║╚█║╚█╗█╔╝█╔═╝ █║╚█║
╚██╔╝█║   ████╗█║ █║ ╚█╔╝ █║   █║ █║
 ╚═╝ ╚╝   ╚═══╝╚╝ ╚╝  ╚╝  ╚╝   ╚╝ ╚╝
```

A small OpenVPN Community 2.7 server in a container. The `tovpn` program
configures and supervises OpenVPN and dnsmasq. You manage it with a CLI.
There is no web page.

- One OpenVPN process accepts clients on `443/udp` and `443/tcp` in the
  container. It uses data channel offload (DCO) if the host has the `ovpn`
  kernel module. If not, it uses a normal tun interface.
- Full tunnel. Clients get addresses from `10.13.20.0/24` (253 clients) and
  cannot reach other clients. Client IPv6 traffic is blocked.
- dnsmasq on the first address of the subnet is the DNS server of the clients.
  All client DNS queries on port 53 go to dnsmasq.
- TLS 1.3 only, tls-crypt-v2 for each profile, data ciphers `AES-256-GCM`,
  `AES-128-GCM` and `CHACHA20-POLY1305`.
- The daemon checks each client certificate against the database at connect
  and at each re-authentication, and keeps a CRL.

Supported clients: OpenVPN 2.5 or later, and OpenVPN Connect 3.x.

## Deploy

The image is `ghcr.io/lqflqf/tiny-ovpn-server` (`linux/amd64`, `linux/arm64`).
Tags: `<OpenVPN version>-r<N>` (for example `2.7.10-r1`, does not change),
`latest` and `sha-<short commit>`.

### Docker Compose

Copy [`docker-compose.yml`](docker-compose.yml) to the host, then:

```sh
docker compose up -d
docker compose exec tiny-ovpn-server tovpn server status
```

To build from the source, remove the comment characters from the `build`
section. The build needs the build argument `TOVPN_VERSION`. The build argument
`TOVPN_BUILD_TIME` is optional. It is the build time for the start-up banner
(UTC, `YYYY-MM-DDTHH:MM:SSZ`). Without it, the banner shows `unknown`:

```sh
TOVPN_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) docker compose build
```

### Docker run

```sh
docker run -d --name tiny-ovpn-server --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 1194:443/udp -p 443:443/tcp \
  -v "$PWD/data:/data" \
  --tmpfs /run/tovpn:mode=0700 \
  --stop-timeout 30 \
  -e TOVPN_SERVER_PUBLIC_HOST=vpn.example.com \
  ghcr.io/lqflqf/tiny-ovpn-server:latest
docker exec tiny-ovpn-server tovpn server status
```

`TOVPN_SERVER_PUBLIC_HOST` is optional. Without it, the daemon gets the public
IPv4 address from `https://ifconfig.me/ip` on the first start.

### Requirements

- `NET_ADMIN`, `/dev/net/tun` and `net.ipv4.ip_forward=1`. Use the bridge
  network. Host networking is not supported.
- `/run/tovpn` must be a tmpfs with mode 0700. If not, the container stops
  with exit code 100.
- Do not drop `SETPCAP`. OpenVPN needs it to keep `NET_ADMIN` as `nobody`.
- For DCO, the host needs the `ovpn` module: Linux 6.16 or later, or
  `ovpn-backports`. Put `ovpn` in `/etc/modules-load.d/ovpn.conf`.
- **Back up `./data`.** `tovpn.db` contains the CA key and all client keys in
  plain text. If you delete it, the next start makes a new CA and all old
  profiles stop working. Do not commit `*.db` or `.ovpn` files.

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
| `server.public_host` | IPv4 from ifconfig.me | Host name or IPv4 address in exported profiles | Next export |
| `server.udp_port` | `1194` | Host UDP port in exported profiles | Next export |
| `server.tcp_port` | `443` | Host TCP port in exported profiles | Next export |
| `server.data_cipher` | `AES-128-GCM` | Preferred cipher: `AES-128-GCM`, `AES-256-GCM` or `CHACHA20-POLY1305` | New connections |
| `dns.upstreams` | `1.1.1.1,1.0.0.1` | 1 to 8 upstream DNS IPv4 addresses | At once |
| `vpn.subnet` | `10.13.20.0/24` | Private IPv4 `/24` tunnel subnet | Next OpenVPN start |
| `vpn.mtu` | `1420` | Tunnel MTU, `1280` to `1500`. TCP MSS is clamped to MTU minus 60 | Next OpenVPN start |
| `log.level` | `info` | `error`, `warn`, `info`, `debug` or `trace` | At once |

| Variable | Default | Use |
|---|---|---|
| `TOVPN_DATA_DIR` | `/data` | Directory of `tovpn.db` |

- The container always listens on port 443. `server.udp_port` and
  `server.tcp_port` are only the host ports. If you change one, also change
  the port map, for example `-p 51820:443/udp`.
- `tovpn server restart` applies `vpn.subnet` and `vpn.mtu` at once. All
  sessions are disconnected.
- After a change to `server.public_host` or a port, export the profiles again.
- The client sends its cipher list, and the server selects the first match
  in the order of `server.data_cipher`. Exported files have no cipher, so a
  cipher change needs no new export.
- If the daemon does not run, `config set` saves the value. It applies at the
  next start.

### First values from the environment

On the first start only (when the daemon makes the database), the variable
`TOVPN_<KEY>` gives the first value of a setting. `<KEY>` is the key in upper
case with `_` for `.`, for example `TOVPN_SERVER_PUBLIC_HOST`,
`TOVPN_VPN_SUBNET` or `TOVPN_LOG_LEVEL`.

- After the first start, the log tells that the variables are not used.
  Use `tovpn config set`.
- An invalid value stops the container with exit code 100. An empty variable
  is ignored.
- `config reset` sets the built-in default, not the variable value. The
  exception is `server.public_host`: its default is the first value.

## Usage

```sh
tovpn server status                       # exit code 0 only if healthy (HEALTHCHECK)
tovpn server restart                      # restart OpenVPN, disconnect all sessions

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

- A profile has its own certificate and tls-crypt-v2 key. Many devices can
  use one profile at the same time.
- The ID is never used again. The name is optional (default `profile-<ID>`):
  1 to 64 characters `a-z`, `0-9`, `.`, `_` or `-`, starting with `a-z` or
  `0-9`.
- `--expires` is 1 to 3650 days and cannot go past the CA expiry (20 years
  from the first start).
- `export` writes a profile with one protocol. The default is UDP
  (`server.udp_port`). With `--tcp`, the profile uses TCP
  (`server.tcp_port`). A profile never has the two protocols. For TCP,
  export a second file.
- `-o` without FILE writes `<name>.ovpn`, or `<name>+tcp.ovpn` with `--tcp`.
- `list`, `show` and `export` read the database. All other profile and
  session commands need the daemon.

Export a profile from the host. Use `-T`, so that Docker does not change the
line ends. The file contains the private key: send it through a safe channel.

```sh
docker compose exec -T tiny-ovpn-server tovpn profile export 1 > alice.ovpn
docker compose exec -T tiny-ovpn-server tovpn profile export 1 --tcp > alice+tcp.ovpn
```

Import it with `openvpn --config alice.ovpn` (OpenVPN 2.5 or later) or
*Import Profile* in OpenVPN Connect.

## Logs

`docker compose logs -f tiny-ovpn-server`. Lines start with `tovpn`,
`openvpn` or `dnsmasq[<pid>]`. `log.level` changes only the `tovpn` lines.

When the daemon starts, it writes a banner before the first line. The banner
shows the version and the build time of the image (the start time of the image
build in CI). It is 40 columns wide and uses box-drawing characters, thus it
needs a UTF-8 terminal. On a narrow screen, for example a phone, use
`docker compose logs --no-log-prefix tiny-ovpn-server`. If s6 starts the
daemon again after a crash, the banner shows again.

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
ohmyrust audit --strict --min-score 100   # cargo install --locked ohmyrust --version 0.5.0

# Ignored tests that need external tools
TOVPN_TEST_OPENVPN=/path/to/openvpn cargo test -- --ignored tls_crypt_v2
sudo unshare -n env "PATH=$PATH" TOVPN_TEST_NFT=1 cargo test -- --ignored nft_syntax

# Image tests (need /dev/net/tun and internet access)
build_time=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker build --build-arg TOVPN_VERSION=test --build-arg TOVPN_BUILD_TIME="$build_time" \
  --label org.opencontainers.image.created="$build_time" -t tovpn-test .
tests/image/smoke.sh tovpn-test test 2.7.10 "$build_time"
tests/image/e2e.sh tovpn-test
```

- Production code must not use `unwrap()`, `expect()` or `panic!()`. Each
  `unsafe` block needs a `// SAFETY:` comment. Each `#[allow]` and each
  `// ohmyrust:allow` waiver needs a reason.
- Open a pull request to `main` (squash merge). CI runs only on pull requests.
  A merge to `main` that changes the image inputs makes a release
  `<OpenVPN version>-rN`. The image gets OpenVPN and the other tools from
  Alpine packages. The Dockerfile pins the base images by digest and each
  package to one version. Each week, `image-bump.yml` opens or updates a pull
  request with the newest digests and package versions. Alpine keeps only the
  newest version of a package, thus an old pin can stop the build. After a
  change of `ALPINE_VERSION` or `RUST_VERSION`, run
  `.github/scripts/image-bump.sh --edit-only`. Dependabot updates the actions
  and the Cargo dependencies each week.

## License

MIT. See [LICENSE](LICENSE).
