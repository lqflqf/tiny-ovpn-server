# tiny-ovpn-server

A small OpenVPN Community server in a container. The `tovpn` program
configures and supervises OpenVPN 2.7 and dnsmasq. You manage it with a CLI.
There is no web page.

> Status: the daemon (`tovpn serve`) and its core (#1), the CLI commands for
> settings and server operation (#3), and the CLI commands for profiles and
> sessions (#2) are done. The container image, its tests and the release
> process (#4) are done.

## What the daemon does

- It runs one OpenVPN process that accepts clients on `443/udp` and `443/tcp`
  in the container. The compose file publishes them on the host ports
  `1194/udp` and `443/tcp`.
- It uses data channel offload (DCO) if the host kernel has the `ovpn` module.
  If not, OpenVPN uses a normal tun interface.
- It gives clients addresses from `10.13.20.0/24` (253 clients) and sends all
  client traffic through the VPN (full tunnel). Clients cannot reach other
  clients. The setting `vpn.subnet` changes the subnet.
- It sets the tunnel MTU to `1420`. OpenVPN pushes it to the clients. It
  clamps the TCP MSS of forwarded traffic to the MTU minus 60. The setting
  `vpn.mtu` changes the MTU.
- It blocks client IPv6 traffic, so that IPv6 does not leak outside the VPN.
- It runs dnsmasq on `10.13.20.1` (the first address of the subnet) as the DNS
  server for the clients. It sends all client DNS queries on port 53 to
  dnsmasq.
- It checks each client certificate against the database when the client
  connects and at each re-authentication. It keeps a certificate revocation
  list (CRL).
- Security is fixed: TLS 1.3 only, tls-crypt-v2 for each profile, and the data
  ciphers `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`. The setting
  `server.data_cipher` selects the preferred data cipher.

The full design is in issue #1.

## Run with Docker Compose

The image is `ghcr.io/lqflqf/tiny-ovpn-server`, for `linux/amd64` and
`linux/arm64`. Copy [`docker-compose.yml`](docker-compose.yml) to the host and
start the container:

```sh
docker compose up -d
docker compose exec tiny-ovpn-server tovpn server status
```

- The database is in `./data` on the host. Make a backup of it: it contains
  the CA key and all client keys. If you delete it, the next start makes a new
  CA. Then old profiles cannot connect: add and export all profiles again.
- The container needs `NET_ADMIN`, `/dev/net/tun` and
  `net.ipv4.ip_forward=1`. Use the bridge network. Host networking is not
  supported.
- `/run/tovpn` must be a tmpfs with mode 0700. If not, the container stops
  with exit code 100.
- To build the image from the source, remove the comment characters from the
  `build` section in the compose file. The build needs the build argument
  `TOVPN_VERSION` (the version string of `tovpn --version`).

### Image tags

| Tag | Content |
|---|---|
| `<OpenVPN version>-r<N>`, for example `2.7.10-r1` | One release. The tag does not change. |
| `latest` | The newest release. |
| `sha-<short commit>` | The release of that commit on `main`. |

`N` starts at 1 for each OpenVPN version and increases by 1 for each new
image on the same OpenVPN version.

## Configuration

This environment variable sets the location of the database:

| Variable | Default | Use |
|---|---|---|
| `TOVPN_DATA_DIR` | `/data` | Directory of the database `tovpn.db` |

All other configuration is in the `settings` table of the database:

| Key | Default | Use |
|---|---|---|
| `server.public_host` | public IPv4 address from ifconfig.me | Public host name or IPv4 address. Exported profiles use it. |
| `server.udp_port` | `1194` | Host UDP port (compose port map). Exported profiles use it. |
| `server.tcp_port` | `443` | Host TCP port (compose port map). Exported profiles use it. |
| `server.data_cipher` | `AES-128-GCM` | Preferred data cipher: `AES-128-GCM`, `AES-256-GCM` or `CHACHA20-POLY1305`. |
| `dns.upstreams` | `1.1.1.1,1.0.0.1` | IPv4 addresses of the upstream DNS servers. |
| `vpn.subnet` | `10.13.20.0/24` | Tunnel subnet: a private IPv4 `/24` network. Applies at the next OpenVPN start. |
| `vpn.mtu` | `1420` | Tunnel MTU, `1280` to `1500`. The server pushes it to the clients. Applies at the next OpenVPN start. |
| `log.level` | `info` | Daemon log level: `error`, `warn`, `info`, `debug` or `trace`. |

On the first start, the daemon makes the database, the CA, the server
certificate and the tls-crypt-v2 server key. It also gets the public IPv4
address of the host from `https://ifconfig.me/ip` (through IPv4 only). It uses
this address as the value and the default value of `server.public_host`. If the
request fails, `server.public_host` stays empty and the log shows a warning.

### First values from the environment

An environment variable can give the first value of a setting. The name is
`TOVPN_`, then the key in uppercase with `_` for `.`:

| Variable | Setting |
|---|---|
| `TOVPN_SERVER_PUBLIC_HOST` | `server.public_host` |
| `TOVPN_SERVER_UDP_PORT` | `server.udp_port` |
| `TOVPN_SERVER_TCP_PORT` | `server.tcp_port` |
| `TOVPN_SERVER_DATA_CIPHER` | `server.data_cipher` |
| `TOVPN_DNS_UPSTREAMS` | `dns.upstreams` |
| `TOVPN_VPN_SUBNET` | `vpn.subnet` |
| `TOVPN_VPN_MTU` | `vpn.mtu` |
| `TOVPN_LOG_LEVEL` | `log.level` |

- The daemon uses these variables only when it makes the database. After
  that, the database has the values: change them with `tovpn config set`. If
  the database exists, the log tells that the variables are not used.
- With `TOVPN_SERVER_PUBLIC_HOST`, the daemon does not ask ifconfig.me. The
  value is also the default value of `server.public_host`.
- For the other settings, `config reset` sets the built-in default, not the
  value from the variable.
- The daemon checks each value as `config set` does. If a value is not valid,
  the container stops with exit code 100. An empty variable is ignored.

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
- A change to `dns.upstreams` or `log.level` applies at once. VPN sessions
  stay connected.
- A change to `vpn.subnet` applies at the next OpenVPN start. To apply it at
  once, run `tovpn server restart`: all sessions are disconnected. Use a
  subnet that is not in the networks of the host or of the clients. The
  network must be in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or
  `100.64.0.0/10`.
- A change to `vpn.mtu` applies at the next OpenVPN start. To apply it at
  once, run `tovpn server restart`: all sessions are disconnected. Exported
  profiles do not change, because OpenVPN pushes the MTU to each client that
  announces that it can change its MTU (OpenVPN 2.6 and later, OpenVPN
  Connect). OpenVPN 2.5 does not get the MTU and uses its default MTU
  (1500). The minimum is `1280`, because Linux disables IPv6 on an interface
  with a smaller MTU. The nftables rules clamp the TCP MSS to the MTU minus
  60 (`1360` for `1420`).
- A change to `server.data_cipher` applies to new connections. Connected
  sessions keep their cipher. Exported profiles do not change. See
  [Data cipher](#data-cipher).
- A change to `server.public_host`, `server.udp_port` or `server.tcp_port`
  applies to the next profile export. Export the profiles again.
- The container always listens on `443/udp` and `443/tcp`.
  `server.udp_port` and `server.tcp_port` are only the host ports. If you
  change one of them, also change the host port in the port map in
  `docker-compose.yml`, for example `"51820:443/udp"` or `"8443:443/tcp"`.
- If the daemon does not run, the value is saved and applies at the next start.
- The CLI does not make the database. Start the server first.

### Data cipher

The server selects the data cipher of each session. At each new connection,
the daemon gives OpenVPN this list. OpenVPN uses the first cipher in the list
that the client announces:

| `server.data_cipher` | Order |
|---|---|
| `AES-128-GCM` | `AES-128-GCM`, `AES-256-GCM`, `CHACHA20-POLY1305` |
| `AES-256-GCM` | `AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305` |
| `CHACHA20-POLY1305` | `CHACHA20-POLY1305`, `AES-256-GCM`, `AES-128-GCM` |

- The value is a preference. A client that does not support it uses the next
  cipher in the list that it supports. Only a client that supports none of
  the three ciphers is rejected.
- Upper case and lower case are both permitted. `config set` keeps the upper
  case form.
- `CHACHA20-POLY1305` is faster on devices without AES hardware support.
- The exported file has no `data-ciphers` line, so each client announces its
  default ciphers. OpenVPN 2.6 and later and new versions of OpenVPN Connect
  3.x announce all three if their crypto library supports them. OpenVPN 2.5 announces only `AES-256-GCM` and `AES-128-GCM`, so it
  uses AES also when the preference is `CHACHA20-POLY1305`.
- If the stored value is not valid (for example after a manual change of the
  database), the daemon denies new clients for a short time and logs an error.
  Set a valid value with `config set`.

## Server operation

```sh
tovpn server status
tovpn server restart
```

- `server status` shows the daemon state, the OpenVPN state, the DCO state and
  its reason, the dnsmasq state, the number of sessions and the expiry dates of
  the server and CA certificates. The server certificate is the one that the
  running OpenVPN uses. If the daemon made a new server certificate, the line
  `next server cert` shows its expiry: it applies at the next OpenVPN start.
  The exit code is 0 only if the server is healthy: OpenVPN and dnsmasq run.
  The Docker `HEALTHCHECK` uses this exit code.
- `server restart` restarts OpenVPN. All sessions are disconnected. Use it to
  try DCO again after a fallback to userspace mode, for example after you
  installed the `ovpn` module on the host.

## Profiles

A profile gives access to the VPN. Each profile has its own certificate and
its own tls-crypt-v2 key. One profile can connect from many devices at the
same time.

```sh
tovpn profile add [name] [--expires 3650d] [--note TEXT]
tovpn profile list
tovpn profile show <id>
tovpn profile export <id> [-o [FILE]] [--proto udp,tcp]
tovpn profile renew <id> [--expires 3650d]
tovpn profile deactivate <id>
tovpn profile activate <id>
tovpn profile delete <id>
```

- Each profile has a number (ID). `add` shows it. All other commands use the
  ID. An ID is never used again, also after `delete`.
- The name is a label. It must have 1 to 64 characters `a-z`, `0-9`, `.`,
  `_` or `-`, and start with `a-z` or `0-9`. Two profiles cannot have the same name.
  `export -o` uses the name for the file name.
- The name is optional. Without a name, the profile gets the name
  `profile-<ID>`, for example `profile-3`. Thus, names of the form
  `profile-<number>` are not permitted for `add`.
- The note is optional free text, for example the user. It must have at most
  200 characters and no control characters.
- `add`, `renew`, `deactivate`, `activate` and `delete` need the daemon,
  because the daemon makes the keys, writes the CRL and disconnects the
  sessions. `list`, `show` and `export` read the database. They also work
  when the daemon does not run.
- `list` and `show` never show keys. Only `export` writes a private key.

### Example

```console
$ tovpn profile add alice --note "Alice, laptop and phone"
Profile 1 (alice) added. It expires on 2036-12-05.
Export it with: tovpn profile export 1 -o alice.ovpn

$ tovpn profile add bob --expires 365d
Profile 2 (bob) added. It expires on 2027-12-07.
Export it with: tovpn profile export 2 -o bob.ovpn

$ tovpn profile add --note "Carol, tablet"
Profile 3 (profile-3) added. It expires on 2036-12-05.
Export it with: tovpn profile export 3 -o profile-3.ovpn

$ tovpn profile list
ID  NAME       STATUS  EXPIRES     SESSIONS  NOTE
1   alice      active  2036-12-05  2         Alice, laptop and phone
2   bob        active  2027-12-07  0         -
3   profile-3  active  2036-12-05  0         Carol, tablet
```

### Lifetime

- `--expires` sets the lifetime of the certificate: 1 to 3650 days, for
  example `365d` or `365`. The default is 3650 days (10 years). `add` and
  `renew` accept it.
- The CA is valid for 20 years from the first start. A client certificate
  cannot expire after the CA. If it would, `add` and `renew` stop and show the
  last permitted date. Then use a shorter `--expires`.
- A profile has no data cipher. The server selects it with
  `server.data_cipher` (see [Data cipher](#data-cipher)).

### Export a profile

```sh
# From the host. Use -T, so that Docker does not change the line endings.
docker compose exec -T tiny-ovpn-server tovpn profile export 1 > alice.ovpn

# In the container: -o FILE writes the file with mode 0600.
tovpn profile export 1 -o /data/alice.ovpn
tovpn profile export 1 -o            # writes alice.ovpn in the current directory

# Only TCP, for example for a network that blocks UDP.
tovpn profile export 1 -o --proto tcp
```

- The file contains the private key of the profile. Send it to the user
  through a safe channel. Do not commit `.ovpn` files.
- Set `server.public_host` before you export. If it is empty, `export` stops
  with an error.
- The file uses the public host and the host ports from the settings:
  `server.udp_port` for UDP and `server.tcp_port` for TCP. It does not use
  the container port `443`.
- `--proto` selects the protocols and their order: `udp`, `tcp`, `udp,tcp`
  (default) or `tcp,udp`. Upper case and lower case are both permitted. The
  file has one `<connection>` block for each protocol. The server always
  listens on UDP and TCP.
- OpenVPN 2.x tries the blocks in order. If the first block gets no answer in
  10 s (`server-poll-timeout 10`), it tries the next block. After a
  connection, it tries the block that worked last first. With the default,
  the client uses UDP, and uses TCP in networks that block UDP.
- OpenVPN Connect 3.x also tries the blocks in order, but it uses its own
  timeout, and the app can force a protocol.
- Use `--proto tcp` or `--proto udp` if you publish only one port. Then the
  client does not wait for a protocol that cannot work.
- The file has no data cipher. A change to `server.data_cipher` needs no new
  export.
- Export the profiles again after you change `server.public_host`,
  `server.udp_port` or `server.tcp_port`.

### Import the file on a client

- **OpenVPN 2.5 or later** (Linux, macOS, BSD):
  `sudo openvpn --config alice.ovpn`. On Windows, put the file in
  `C:\Users\<user>\OpenVPN\config` and connect from the OpenVPN GUI.
- **OpenVPN Connect 3.x** (Windows, macOS, Android, iOS): select
  *Import Profile*, then *Upload File*, and select the `.ovpn` file.

### Stop, start, replace and delete

| You want to | Command | What happens |
|---|---|---|
| Stop a profile for a time | `profile deactivate <id>` | All sessions of the profile are disconnected in some seconds and do not connect again. |
| Let it connect again | `profile activate <id>` | The same `.ovpn` file connects again. |
| Replace the keys (for example, a lost device) | `profile renew <id>` | The profile gets a new certificate and key. Sessions with the old file are disconnected, and the old file cannot connect. Export the profile again and import it on all devices. |
| Remove a profile | `profile deactivate <id>`, then `profile delete <id>` | The profile, its certificates, its keys and its sessions are deleted. The name can be used again. |

- `delete` works only for an inactive profile.
- `deactivate` and `renew` show the number of sessions that the daemon sent a
  disconnect command to. If the daemon cannot send the command (for example,
  OpenVPN restarts at that time), the output shows a warning.
- `deactivate` puts the certificate in the CRL (reason `certificateHold`) and
  `activate` removes it. The daemon also checks the profile status at each
  connection.
- `renew` puts the old certificate in the CRL (reason `superseded`). The new
  certificate has the default lifetime.

## Sessions

```sh
tovpn session list [--profile <id>]
tovpn session kill <session-id>
```

```console
$ tovpn session list
ID  PROFILE  NAME   REAL ADDRESS       VPN IP      IN        OUT        CONNECTED
41  1        alice  203.0.113.7:51820  10.13.20.2  1.2 MiB   340.5 MiB  2026-12-07 09:12 UTC
42  1        alice  198.51.100.4:443   10.13.20.3  64.0 KiB  2.0 MiB    2026-12-07 10:30 UTC

$ tovpn session kill 42
The daemon sent a disconnect command to session 42. The client connects again in a few seconds.
To stop a profile, use: tovpn profile deactivate <id>
```

- `session list` needs the daemon. `IN` is the data from the client, `OUT` is
  the data to the client. The values change each 60 s.
- `session kill` disconnects one session, but the client connects again after
  some seconds. To stop a profile, use `profile deactivate`.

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

`Cargo.toml` sets strict clippy lints. Production code must not use `unwrap()`,
`expect()` or `panic!()`. Each `unsafe` block must have a `// SAFETY:` comment,
and each `#[allow(...)]` must have a `reason`. `clippy.toml` permits panics in
tests.

### ohmyrust audit

[ohmyrust](https://github.com/agnogad/ohmyrust) is a static audit. It finds
problems that clippy does not find, for example a `Result` that `let _ = ...`
ignores. CI uses version 0.5.0. Install the same version:

```sh
cargo install --locked ohmyrust --version 0.5.0
ohmyrust audit --strict --min-score 100
```

The audit must have no findings. If a finding is a false positive, add an
inline waiver with a reason on the line before the finding:

```rust
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool adds the HALT keyword"
```

Do not use `ohmyrust waive`, because it records a waiver for a full file. The
local output (`.ohmyrust/`, `ohmyrust.sarif`) is not in the repository.

### Exhaustive tests

Some tests examine all inputs up to a fixed length. They call
`test_util::each_str` for each string of up to 3 bytes (all byte values), and
for longer strings from a small set of characters that the function examines.
`cargo test` runs them.

| Function | Property |
|---|---|
| `mgmt::quote` | The output is `"`, escaped content, `"`, with no CR or LF. The content decodes to the input without CR and LF. |
| `mgmt::parse_client_fields` | No panic. A result has a KID only for CONNECT and REAUTH. |
| `profiles::is_valid_name` | The result agrees with `^[a-z0-9][a-z0-9._-]{0,63}$`. The length limit is 64 bytes. |
| `cli::days_from_str` | No panic. A result is in `1..=3650`. Each value in the range is accepted. |
| `profiles::ca_expiry` | No overflow and the correct result for each combination of extreme times. |
| `settings::is_hostname` | The result agrees with the hostname rules. The limits are 63 bytes for a label and 253 bytes for the name. |
| `pki::normalize_hex`, `pki::normalize_fingerprint` | No panic. The result agrees with the normal form: lowercase hex digits only, and no leading zeros for `normalize_hex`. `f(f(x)) == f(x)`. |

### Branches and CI

`main` is the default branch. Only pull requests change `main`, with a squash
merge. Make a short-lived branch from `main` (for example `dev`, `fix/...` or
`issue-N-...`) and open a pull request to `main`. CI does not run on a push to
a branch. Open a draft pull request to get CI.

| Workflow | Trigger | Jobs |
|---|---|---|
| `pr.yml` | Pull request to `main` | `ci / rust`, `ci / ohmyrust`, `image-ok` |
| `main.yml` | Push to `main`, or manual | The `ci` jobs (code scanning uses this result), then the release |
| `openvpn-bump.yml` | Weekly, or manual | A pull request for a new OpenVPN release |
| `image.yml` | Called by `pr.yml`, or manual | Image build, smoke test and end-to-end test on amd64 and arm64 |

`ci.yml` contains the jobs. The `ohmyrust` job uploads its SARIF file to code
scanning, also when the audit fails.

### Release

Each merge to `main` that changes an input of the image (`Dockerfile`,
`.dockerignore`, `Cargo.toml`, `Cargo.lock`, `src/` or `docker/`) starts a
release. `main.yml` does these steps:

1. `ci`: the same checks as for a pull request.
2. `version`: make a draft GitHub release `<OpenVPN version>-rN` for the
   commit. N is one more than the highest N of the tags and the drafts.
3. `image`: build each architecture, push it by digest, and run the smoke test
   and the end-to-end test (with DCO) on that digest. Then make the index
   `candidate-<run>-<attempt>` and attest it.
4. `publish` (environment `release`, only for `main`): add the tags
   `<OpenVPN version>-rN` and `sha-<short>` to the tested index. Move `latest`
   only if the commit is newer than the commit of the current `latest`. Then
   publish the release. The release notes contain the digest.
5. `cleanup`: delete candidate images that are older than 30 days.

Runs of `main.yml` wait in a queue, so that no release is lost when you merge
quickly. Releases are immutable.

- **Failed release:** use "Re-run failed jobs". The re-run uses the same commit
  and the same tag. If the tag exists in GHCR with another digest, `publish`
  stops. Examine the tag manually.
- **Release without an image change:** run `main` with "Run workflow". This
  releases the current `main`.
- **Rejected release:** delete the draft release. Its N is then free again.
- **Release after a workflow change:** `GITHUB_TOKEN` cannot publish a release
  of a commit whose workflow files are different from `main`. If a newer merge
  changed the workflows while a release waited in the queue, `publish` fails.
  Delete the draft of that release, then run `main` with "Run workflow".
- **OpenVPN update:** `openvpn-bump.yml` runs each week. If a newer OpenVPN
  release exists, it checks the GPG signature of the tarball (key
  `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`) and opens a pull request with the
  new `OPENVPN_VERSION` and `OPENVPN_SHA256`. Approve its workflow runs,
  because `GITHUB_TOKEN` opened the pull request.
- **Dependabot:** weekly updates of the actions and the Cargo dependencies.
  All Cargo version updates are in one pull request.

### Image tests

`pr.yml` builds and tests the image only if the pull request changes an input
of the image: `Dockerfile`, `docker/`, `src/`, `Cargo.toml`, `Cargo.lock`,
`docker-compose.yml`, `tests/image/` or `image.yml`. The `image-ok` check
passes if the image tests passed or were not necessary. The tests push no
image.

To test the image locally (the test needs `/dev/net/tun` and internet access):

```sh
docker build --build-arg TOVPN_VERSION=test -t tovpn-test .
tests/image/smoke.sh tovpn-test test 2.7.10
tests/image/e2e.sh tovpn-test
```

The end-to-end test starts a server and OpenVPN clients in containers. It
checks UDP and TCP clients at the same time, DNS through the tunnel, no DNS
answer from outside the tunnel, a restart after `kill -9` of the daemon, a
container with IPv6 turned off, the stop time and the stop with exit code 100
without the tmpfs. The kernel of the GitHub-hosted runners has the `ovpn`
module, so CI sets `REQUIRE_DCO=1`: DCO must be active at start, with a UDP
and a TCP client at the same time, and after `kill -9` of the daemon.

## License

MIT. See [LICENSE](LICENSE).
