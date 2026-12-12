#!/usr/bin/env bash
# Smoke test of the image: the binaries start and have the correct versions.
# Usage: smoke.sh IMAGE TOVPN_VERSION OPENVPN_VERSION
set -euo pipefail

image=$1
version=$2
openvpn_version=$3

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

run() {
    local entrypoint=$1
    shift
    docker run --rm --entrypoint "$entrypoint" "$image" "$@"
}

# openvpn --version exits with status 1, so read only the output.
openvpn_out=$(run openvpn --version || true)
first=${openvpn_out%%$'\n'*}
echo "openvpn: $first"
[[ $first == "OpenVPN $openvpn_version "* ]] || fail "openvpn is not version $openvpn_version"
[[ $first == *"[DCO]"* ]] || fail "openvpn has no DCO support"

tovpn_out=$(run tovpn --version)
echo "tovpn: $tovpn_out"
[[ $tovpn_out == "tovpn $version" ]] || fail "tovpn --version is not 'tovpn $version'"

dnsmasq_out=$(run dnsmasq --version)
dnsmasq_out=${dnsmasq_out%%$'\n'*}
echo "dnsmasq: $dnsmasq_out"
[[ $dnsmasq_out == "Dnsmasq version "* ]] || fail "dnsmasq does not start"

run sh -c 'test -x /init && command -v s6-svc s6-svstat ip nft >/dev/null' \
    || fail "s6-overlay, iproute2 or nftables is missing"

label() {
    docker image inspect --format "{{ index .Config.Labels \"$1\" }}" "$image"
}
[[ $(label org.opencontainers.image.version) == "$version" ]] || fail "wrong image version label"
[[ $(label io.openvpn.version) == "$openvpn_version" ]] || fail "wrong OpenVPN version label"

echo "smoke test: PASS"
