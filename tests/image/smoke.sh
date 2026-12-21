#!/usr/bin/env bash
# Smoke test of the image: the binaries start and have the correct versions,
# and the start-up banner shows the version and the build time.
# Usage: smoke.sh IMAGE TOVPN_VERSION OPENVPN_VERSION BUILD_TIME
set -euo pipefail

image=$1
version=$2
openvpn_version=$3
build_time=$4
banner=tovpn-smoke-$$

cleanup() {
    docker rm -f "$banner" >/dev/null 2>&1 || true
}
trap cleanup EXIT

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
[[ $build_time =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] \
    || fail "the build time '$build_time' is not YYYY-MM-DDTHH:MM:SSZ"
[[ $(label org.opencontainers.image.created) == "$build_time" ]] || fail "wrong image created label"

# The banner. Without the /run/tovpn tmpfs, the daemon writes the banner, then
# stops with an error, and the container stops. s6 can start the daemon again,
# thus the test does not count the banners.
docker run -d --name "$banner" "$image" >/dev/null
timeout 90 docker wait "$banner" >/dev/null || fail "the container did not stop"
# Read the log first: with pipefail, `grep -q` can make `docker logs` fail.
banner_log=$(docker logs "$banner" 2>&1)
has() {
    grep -qF -- "$1" <<<"$banner_log" || fail "the banner has no '$1'"
}
has "█╔═█╗█╔═█╗█╔══╝██╗█║"
has "│ ▸ version  $version "
has "│ ▸ built    $build_time "
echo "banner: OK"

# s6-overlay tells about deprecated configuration with a warning at boot. A
# future version can remove the old behaviour, so fix each such warning. The
# other s6 warnings in this log are normal, because the daemon stops. The
# prefix is the name or the path of the s6-overlay part, for example
# "/run/s6/basedir/scripts/rc.init" or "fix-attrs".
s6_deprecated=$(grep -iE '^[A-Za-z0-9/._-]+: warning: .*deprecated' <<<"$banner_log" || true)
[[ -z $s6_deprecated ]] || fail "s6-overlay deprecation warnings at boot: $s6_deprecated"
echo "s6-overlay: no deprecation warnings"

echo "smoke test: PASS"
