#!/usr/bin/env bash
# End-to-end test of the image on one architecture (issue #4).
# Usage: e2e.sh IMAGE
#
# The test needs Docker, /dev/net/tun and network access to the internet (for
# the DNS test). With REQUIRE_DCO=1, the host must have the `ovpn` kernel
# module, and OpenVPN must use DCO. Without it, the test only shows the state.
set -euo pipefail

image=$1
net=tovpn-e2e
subnet=172.30.0.0/24
server_ip=172.30.0.10
# A network behind the server. It has no route to other networks.
lan=tovpn-e2e-lan
lan_subnet=172.30.1.0/24
web_ip=172.30.1.10
work=$(mktemp -d)
step=0

containers=(tovpn-server tovpn-server6 tovpn-tun tovpn-restore tovpn-bad tovpn-web
    tovpn-c1 tovpn-c2 tovpn-c3 tovpn-c4 tovpn-c5 tovpn-c6 tovpn-c7 tovpn-out)
volume=tovpn-e2e-data
restore_volume=tovpn-e2e-restore

cleanup() {
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        for c in "${containers[@]}"; do
            if docker container inspect "$c" >/dev/null 2>&1; then
                echo "::group::docker logs $c"
                docker logs --tail 80 "$c" 2>&1 || true
                echo "::endgroup::"
            fi
        done
    fi
    docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
    docker network rm "$net" "$lan" >/dev/null 2>&1 || true
    docker volume rm "$volume" "$restore_volume" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$rc"
}
trap cleanup EXIT

begin() {
    step=$((step + 1))
    echo "=== $step. $*"
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# Run CMD until it succeeds, at most SECONDS seconds.
wait_for() {
    local seconds=$1
    shift
    local end=$((SECONDS + seconds))
    until "$@" >/dev/null 2>&1; do
        ((SECONDS < end)) || return 1
        sleep 2
    done
}

# Start a server container. Extra arguments go to `docker run`.
start_server() {
    local name=$1 ip=$2
    shift 2
    docker run -d --name "$name" --network "$net" --ip "$ip" \
        --cap-add NET_ADMIN --device /dev/net/tun \
        --sysctl net.ipv4.ip_forward=1 \
        --tmpfs /run/tovpn:mode=0700 \
        --stop-timeout 30 \
        "$@" "$image" >/dev/null
}

healthy() {
    docker exec "$1" tovpn server status
}

dco_active() {
    local state
    state=$(docker exec "$1" tovpn server status | sed -n 's/^dco: *//p')
    echo "dco: $state"
    [[ $state == active* ]]
}

# With REQUIRE_DCO=1, stop if DCO is not active on SERVER.
check_dco() {
    if dco_active "$1"; then
        return 0
    fi
    [[ ${REQUIRE_DCO:-0} != 1 ]] || fail "DCO is not active ($2)"
}

svc_up() {
    [[ $(docker exec "$1" s6-svstat -o up "/run/service/$2") == true ]]
}

# Start an OpenVPN client container with the profile FILE.
start_client() {
    local name=$1 file=$2
    shift 2
    docker run -d --name "$name" --network "$net" \
        --cap-add NET_ADMIN --device /dev/net/tun \
        -v "$file:/client.ovpn:ro" \
        "$@" --entrypoint sh "$image" -c '
            if [ -n "${BLOCK_UDP:-}" ]; then
                nft add table inet block
                nft add chain inet block out "{ type filter hook output priority 0; }"
                nft add rule inet block out ip daddr "$BLOCK_UDP" udp dport 443 drop
            fi
            exec openvpn --config /client.ovpn --verb 3' >/dev/null
}

# Tunnel IPv4 address of a client.
tun_ip() {
    docker exec "$1" ip -4 -o addr show dev tun0 2>/dev/null |
        awk '{ split($4, a, "/"); print a[1] }'
}

has_tun_ip() {
    [[ $(tun_ip "$1") == 10.13.20.* ]]
}

# True if the log of client NAME shows the data cipher CIPHER.
uses_cipher() {
    local log
    # Read the log first: with pipefail, `grep -q` can make `docker logs` fail.
    log=$(docker logs "$1" 2>&1)
    grep -q "Data Channel: cipher '$2'" <<<"$log"
}

# Number of completed connections in the log of client NAME.
connections() {
    local log
    log=$(docker logs "$1" 2>&1)
    grep -c 'Initialization Sequence Completed' <<<"$log" || true
}

# dnsmasq in container NAME listens on the tunnel address, and not on all
# addresses.
check_dns_sockets() {
    local proto sockets
    for proto in u t; do
        sockets=$(docker exec "$1" ss "-ln${proto}H" 'sport = :53')
        [[ $sockets == *" 10.13.20.1:53 "* ]] ||
            fail "dnsmasq does not listen on 10.13.20.1:53 (ss -$proto): $sockets"
        [[ $sockets != *" 0.0.0.0:53 "* && $sockets != *" *:53 "* ]] ||
            fail "dnsmasq listens on all addresses (ss -$proto): $sockets"
    done
}

openvpn_pid() {
    docker exec tovpn-server cat /run/tovpn/openvpn.pid
}

# Export profile ID from SERVER to a file. Print the file name. More
# arguments go to `tovpn profile export`.
export_profile() {
    local server=$1 id=$2
    shift 2
    local file="$work/$server-$id${1:-}.ovpn"
    docker exec "$server" tovpn profile export "$id" "$@" >"$file"
    chmod 0644 "$file"
    [[ $(grep -c '^remote ' "$file") -eq 1 ]] || fail "profile $id does not have one remote line"
    ! grep -q '^<connection>' "$file" || fail "profile $id has a connection block"
    ! grep -q '^data-ciphers' "$file" || fail "profile $id has a data-ciphers line"
    echo "$file"
}

# Count the SYN packets that arrive in container NAME and agree with the nft
# expression MATCH: "ok" has the MSS 1360 (vpn.mtu 1420 minus 60), "bad" has a
# different MSS.
count_mss() {
    docker exec -i "$1" nft -f - <<EOF
table inet mss
delete table inet mss
table inet mss {
    counter ok { }
    counter bad { }
    chain input {
        type filter hook input priority 0;
        $2 tcp flags syn tcp option maxseg size 1360 counter name ok
        $2 tcp flags syn tcp option maxseg size != 1360 counter name bad
    }
}
EOF
}

# Stop if container NAME did not count SYN packets, or if one has a different
# MSS. MESSAGE is the text of the failure.
check_mss() {
    local counter n
    for counter in ok bad; do
        n=$(docker exec "$1" nft list counter inet mss "$counter" |
            awk '$1 == "packets" { print $2 }')
        [[ $n =~ ^[0-9]+$ ]] || fail "$1 has no counter $counter"
        case $counter in
        ok) ((n > 0)) || fail "$2" ;;
        bad) ((n == 0)) || fail "$2" ;;
        esac
    done
}

# Send traffic from the clients through SERVER to the web container. The web
# container has no route to the tunnel subnet, so it can answer only if the
# server does NAT.
check_forwarding() {
    local server=$1 want got c route
    shift
    want=$(docker exec tovpn-web sha256sum /big | cut -d' ' -f1)
    count_mss tovpn-web "tcp dport { 8080, 8081 }"
    for c in "$@"; do
        route=$(docker exec "$c" ip route get "$web_ip")
        [[ $route == *" dev tun0 "* ]] || fail "the route of $c to $web_ip is not the tunnel"
        count_mss "$c" "iifname tun0 tcp sport { 8080, 8081 }"
        docker exec "$c" sh -c "timeout 60 nc $web_ip 8080 </dev/null >/tmp/big" ||
            fail "$c cannot download through $server"
        got=$(docker exec "$c" sha256sum /tmp/big | cut -d' ' -f1)
        [[ $got == "$want" ]] || fail "the download of $c through $server is not correct"
        got=$(docker exec "$c" sh -c "timeout 60 nc $web_ip 8081 </tmp/big" | cut -d' ' -f1)
        [[ $got == "$want" ]] || fail "the upload of $c through $server is not correct"
        check_mss "$c" "$server does not clamp the MSS of the packets to $c"
        echo "$c: download and upload through $server: OK"
    done
    check_mss tovpn-web "$server does not clamp the MSS of the packets from the clients"
}

# Client FROM gets no answer from client TO. The exit code of ping is then 1.
# All other exit codes are errors of the test.
no_ping() {
    local ip rc=0
    ip=$(tun_ip "$2")
    [[ $ip == 10.13.20.* ]] || fail "$2 has no tunnel address"
    docker exec "$1" ping -c 2 -W 2 "$ip" >/dev/null || rc=$?
    ((rc == 1)) || fail "ping from $1 to $2: exit code $rc, not 1"
}

# The server reaches the two clients, but they do not reach each other.
check_isolation() {
    local server=$1 a=$2 b=$3 c
    for c in "$a" "$b"; do
        docker exec "$server" ping -c 1 -W 2 "$(tun_ip "$c")" >/dev/null ||
            fail "$server cannot reach $c"
    done
    no_ping "$a" "$b"
    no_ping "$b" "$a"
}

docker network create --subnet "$subnet" "$net" >/dev/null
docker network create --internal --subnet "$lan_subnet" "$lan" >/dev/null
# Port 8080 sends a large file. Port 8081 receives a file and sends its hash.
docker run -d --name tovpn-web --network "$lan" --ip "$web_ip" --cap-add NET_ADMIN \
    --entrypoint sh "$image" -c '
        head -c 5000000 /dev/urandom >/big
        nc -lk -p 8080 -e cat /big &
        exec nc -lk -p 8081 -e sha256sum' >/dev/null

begin "Start the server. tovpn and dnsmasq are up."
start_server tovpn-server "$server_ip" -v "$volume:/data"
wait_for 120 healthy tovpn-server || fail "the server is not healthy"
svc_up tovpn-server tovpn || fail "the tovpn service is not up"
svc_up tovpn-server dnsmasq || fail "the dnsmasq service is not up"
docker exec tovpn-server tovpn server status
check_dco tovpn-server "at start"
check_dns_sockets tovpn-server

begin "Set the public host, add profiles and export them."
docker exec tovpn-server tovpn config set server.public_host "$server_ip"
# The clients connect to the container IP, not through a port map. The
# container listens on 443/udp, and 443 is the default of server.udp_port.
docker exec tovpn-server tovpn profile add alice
docker exec tovpn-server tovpn profile add bob
alice=$(export_profile tovpn-server 1)
grep -q '^remote .* udp4$' "$alice" || fail "the default profile has no UDP remote"
! grep -q '^remote .* tcp4-client$' "$alice" || fail "the default profile has a TCP remote"
bob=$(export_profile tovpn-server 2 --tcp)
grep -q '^remote .* tcp4-client$' "$bob" || fail "the --tcp profile has no TCP remote"
! grep -q '^remote .* udp4$\|^explicit-exit-notify$' "$bob" || fail "the --tcp profile has UDP lines"

begin "Connect a client over UDP and ping through the tunnel."
start_client tovpn-c1 "$alice"
wait_for 60 has_tun_ip tovpn-c1 || fail "client 1 got no tunnel address"
echo "client 1: $(tun_ip tovpn-c1)"
docker exec tovpn-c1 ping -c 3 -W 2 10.13.20.1
# The server pushes the tunnel MTU (vpn.mtu, default 1420) to the client.
c1_link=$(docker exec tovpn-c1 ip link show dev tun0)
grep -q ' mtu 1420 ' <<<"$c1_link" || fail "client 1 did not get the pushed MTU 1420"

begin "Resolve a public name through 10.13.20.1."
wait_for 30 docker exec tovpn-c1 nslookup -type=a github.com 10.13.20.1 ||
    fail "client 1 cannot resolve a name through 10.13.20.1"
docker exec tovpn-c1 nslookup -type=a github.com 10.13.20.1

begin "Block UDP. A client with a --tcp profile connects. A UDP client connects at the same time (DCO)."
start_client tovpn-c2 "$bob" -e BLOCK_UDP="$server_ip"
wait_for 90 has_tun_ip tovpn-c2 || fail "client 2 did not connect over TCP"
# Read the log first: with pipefail, `grep -q` can make `docker logs` fail.
c2_log=$(docker logs tovpn-c2 2>&1)
grep -q 'TCP connection established' <<<"$c2_log" || fail "client 2 did not use TCP"
echo "client 2 (TCP): $(tun_ip tovpn-c2)"
wait_for 30 docker exec tovpn-c2 nslookup -type=a github.com 10.13.20.1 ||
    fail "client 2 cannot resolve a name through 10.13.20.1"
has_tun_ip tovpn-c1 || fail "client 1 lost its tunnel address"
for c in tovpn-c1 tovpn-c2; do
    docker exec "$c" ping -c 3 -W 2 10.13.20.1
    docker exec tovpn-server ping -c 3 -W 2 "$(tun_ip "$c")"
done
check_dco tovpn-server "with a UDP and a TCP client"

begin "Traffic goes through the server over UDP and TCP. The clients cannot reach each other."
docker network connect "$lan" tovpn-server
check_forwarding tovpn-server tovpn-c1 tovpn-c2
check_isolation tovpn-server tovpn-c1 tovpn-c2

begin "The same without DCO."
# The first openvpn on PATH turns off DCO, as on a host without the module.
printf '#!/bin/sh\nexec /usr/sbin/openvpn "$@" --disable-dco\n' >"$work/openvpn"
chmod 0755 "$work/openvpn"
start_server tovpn-tun 172.30.0.12 -v "$work/openvpn:/usr/local/bin/openvpn:ro"
wait_for 120 healthy tovpn-tun || fail "the server without DCO is not healthy"
docker network connect "$lan" tovpn-tun
docker exec tovpn-tun tovpn config set server.public_host 172.30.0.12
docker exec tovpn-tun tovpn profile add erin
start_client tovpn-c6 "$(export_profile tovpn-tun 1)"
start_client tovpn-c7 "$(export_profile tovpn-tun 1 --tcp)"
for c in tovpn-c6 tovpn-c7; do
    wait_for 60 has_tun_ip "$c" || fail "$c got no tunnel address"
done
state=$(docker exec tovpn-tun tovpn server status | sed -n 's/^dco: *//p')
[[ $state == "inactive (OpenVPN uses a tun interface)" ]] || fail "wrong DCO state: $state"
check_forwarding tovpn-tun tovpn-c6 tovpn-c7
check_isolation tovpn-tun tovpn-c6 tovpn-c7
docker rm -f tovpn-c6 tovpn-c7 tovpn-tun >/dev/null

begin "server.data_cipher applies to new connections, without a restart or a new export."
for c in tovpn-c1 tovpn-c2; do
    wait_for 30 uses_cipher "$c" AES-128-GCM || fail "$c does not use AES-128-GCM"
done
pid_before=$(openvpn_pid)
c1_connections=$(connections tovpn-c1)
docker exec tovpn-server tovpn config set server.data_cipher chacha20-poly1305
[[ $(docker exec tovpn-server tovpn config get server.data_cipher) == CHACHA20-POLY1305 ]] ||
    fail "server.data_cipher is not CHACHA20-POLY1305"
# A second device with the file that was exported before the change.
start_client tovpn-c4 "$alice"
wait_for 60 has_tun_ip tovpn-c4 || fail "client 4 got no tunnel address"
wait_for 30 uses_cipher tovpn-c4 CHACHA20-POLY1305 || fail "client 4 does not use CHACHA20-POLY1305"
docker exec tovpn-c4 ping -c 3 -W 2 10.13.20.1
# A client without ChaCha20 uses the next cipher of the server list.
aes_only="$work/aes-only.ovpn"
{
    cat "$alice"
    echo "data-ciphers AES-128-GCM:AES-256-GCM"
} >"$aes_only"
start_client tovpn-c5 "$aes_only"
wait_for 60 has_tun_ip tovpn-c5 || fail "client 5 got no tunnel address"
wait_for 30 uses_cipher tovpn-c5 AES-256-GCM || fail "client 5 does not use AES-256-GCM"
[[ $(openvpn_pid) == "$pid_before" ]] || fail "OpenVPN restarted after the cipher change"
[[ $(connections tovpn-c1) == "$c1_connections" ]] || fail "client 1 connected again"
has_tun_ip tovpn-c1 || fail "client 1 lost its tunnel address"
docker exec tovpn-c1 ping -c 3 -W 2 10.13.20.1
check_dco tovpn-server "with ChaCha20 and AES clients"
docker rm -f tovpn-c4 tovpn-c5 >/dev/null

begin "DNS from outside the tunnel gets no answer."
docker run -d --name tovpn-out --network "$net" --cap-add NET_ADMIN \
    --entrypoint sleep "$image" 600 >/dev/null
docker exec tovpn-out ip route add 10.13.20.0/24 via "$server_ip"
for target in 10.13.20.1 "$server_ip"; do
    if docker exec tovpn-out timeout 10 nslookup -timeout=3 -type=a github.com "$target" \
        >/dev/null 2>&1; then
        fail "DNS to $target from outside the tunnel got an answer"
    fi
done

begin "kill -9 of the daemon. s6 starts it again, OpenVPN restarts, and DCO stays active."
old_pid=$(docker exec tovpn-server cat /run/tovpn/openvpn.pid)
docker exec tovpn-server sh -c 'kill -9 "$(pidof tovpn)"'
sleep 2
restarted() {
    local pid
    pid=$(docker exec tovpn-server cat /run/tovpn/openvpn.pid) &&
        [[ $pid != "$old_pid" ]] && healthy tovpn-server
}
wait_for 90 restarted || fail "OpenVPN did not restart after kill -9 of the daemon"
[[ $(docker exec tovpn-server pidof openvpn | wc -w) -eq 1 ]] ||
    fail "more than one OpenVPN process runs"
wait_for 120 docker exec tovpn-c1 ping -c 1 -W 2 10.13.20.1 ||
    fail "client 1 did not connect again"
check_dco tovpn-server "after kill -9 of the daemon"

begin "Restart OpenVPN 20 times. dnsmasq listens on the tunnel address each time."
# With bind-dynamic, dnsmasq does not see the new address after some starts.
# The daemon must then restart it.
for _ in {1..20}; do
    old_pid=$(openvpn_pid)
    docker exec tovpn-server tovpn server restart >/dev/null
    # `server restart` answers before OpenVPN stops, so wait for the new PID.
    wait_for 60 restarted || fail "the server is not healthy after an OpenVPN restart"
    check_dns_sockets tovpn-server
done
server_log=$(docker logs tovpn-server 2>&1)
echo "dnsmasq restarts: $(grep -c 'restarting it' <<<"$server_log" || true)"
wait_for 120 docker exec tovpn-c1 nslookup -type=a github.com 10.13.20.1 ||
    fail "client 1 cannot resolve a name after the OpenVPN restarts"

begin "IPv6 turned off in the container. The server starts and a client connects."
start_server tovpn-server6 172.30.0.11 --sysctl net.ipv6.conf.all.disable_ipv6=1
wait_for 120 healthy tovpn-server6 || fail "the server with IPv6 off is not healthy"
docker exec tovpn-server6 tovpn config set server.public_host 172.30.0.11
docker exec tovpn-server6 tovpn profile add dave
dave=$(export_profile tovpn-server6 1)
start_client tovpn-c3 "$dave"
wait_for 60 has_tun_ip tovpn-c3 || fail "the client of the server with IPv6 off got no address"
docker exec tovpn-c3 ping -c 3 -W 2 10.13.20.1
docker rm -f tovpn-c3 tovpn-server6 >/dev/null

begin "Back up the running server. A new server with the backup has the same profiles."
docker exec tovpn-server tovpn server backup /data/backup.db
docker cp tovpn-server:/data/backup.db "$work/backup.db" >/dev/null
docker run --rm -v "$restore_volume:/data" -v "$work/backup.db:/backup.db:ro" \
    --entrypoint cp "$image" /backup.db /data/tovpn.db
start_server tovpn-restore 172.30.0.13 -v "$restore_volume:/data"
wait_for 120 healthy tovpn-restore || fail "the server with the backup is not healthy"
docker exec tovpn-restore tovpn profile export 1 >"$work/restored.ovpn"
cmp "$work/restored.ovpn" "$alice" || fail "the profile from the backup is different"
docker rm -f tovpn-restore >/dev/null

begin "docker stop stops the container in the grace time."
start=$SECONDS
docker stop -t 30 tovpn-server >/dev/null
elapsed=$((SECONDS - start))
echo "stop time: ${elapsed}s"
((elapsed < 25)) || fail "docker stop took ${elapsed}s"

begin "Without the /run/tovpn tmpfs, the container stops with an error."
docker run -d --name tovpn-bad --network "$net" \
    --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
    "$image" >/dev/null
code=$(timeout 90 docker wait tovpn-bad) || fail "the container did not stop"
echo "exit code: $code"
[[ $code -eq 100 ]] || fail "the exit code is $code, not 100"
bad_log=$(docker logs tovpn-bad 2>&1)
starts=$(grep -c 'mount a tmpfs there' <<<"$bad_log" || true)
((starts == 1)) || fail "the daemon started $starts times"

echo "e2e test: PASS ($step steps)"
