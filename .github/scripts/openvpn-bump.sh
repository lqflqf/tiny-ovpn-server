#!/usr/bin/env bash
# Open a pull request that updates OpenVPN in the Dockerfile, if a newer stable
# release exists. The tarball must have a valid signature from the OpenVPN
# security key. openvpn-bump.yml runs this script.
set -euo pipefail

# Primary key of "OpenVPN - Security Mailing List <security@openvpn.net>". The
# release signing subkeys belong to this key (see OpenVPN/openvpn-build,
# release/vars.example).
key_fpr=F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7
repo=${GITHUB_REPOSITORY:?}

fail() {
    echo "::error::$*" >&2
    exit 1
}

tag=$(gh api repos/OpenVPN/openvpn/releases/latest --jq .tag_name)
version=${tag#v}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "unexpected OpenVPN tag '$tag'"
current=$(sed -n 's/^ARG OPENVPN_VERSION=//p' Dockerfile)
newest=$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -n 1)
if [[ $version == "$current" || $newest != "$version" ]]; then
    echo "OpenVPN $current is up to date (latest release: $version)."
    exit 0
fi

branch="bump/openvpn-$version"
open=$(gh pr list --repo "$repo" --head "$branch" --state open --json number --jq length)
if ((open > 0)); then
    echo "A pull request for $branch is already open."
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
url="https://github.com/OpenVPN/openvpn/releases/download/$tag/openvpn-$version.tar.gz"
curl -fsSL --retry 3 -o "$work/openvpn.tar.gz" "$url"
curl -fsSL --retry 3 -o "$work/openvpn.tar.gz.asc" "$url.asc"

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
curl -fsSL --retry 3 \
    "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$key_fpr" |
    gpg --batch --import
status=$(gpg --batch --status-fd 1 --verify "$work/openvpn.tar.gz.asc" "$work/openvpn.tar.gz" 2>/dev/null) ||
    fail "the signature of openvpn-$version.tar.gz is not valid"
# VALIDSIG <key> ... <primary key>: the last field is the primary key.
primary=$(awk '$2 == "VALIDSIG" { print $NF }' <<<"$status")
[[ $primary == "$key_fpr" ]] || fail "openvpn-$version.tar.gz is signed by '$primary', not $key_fpr"
sha256=$(sha256sum "$work/openvpn.tar.gz" | cut -d' ' -f1)
echo "OpenVPN $version: good signature, SHA256 $sha256"

sed -i -e "s/^ARG OPENVPN_VERSION=.*/ARG OPENVPN_VERSION=$version/" \
    -e "s/^ARG OPENVPN_SHA256=.*/ARG OPENVPN_SHA256=$sha256/" Dockerfile
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git switch -c "$branch"
git commit -q -am "Update OpenVPN to $version"
git push -q --force origin "$branch"
gh pr create --repo "$repo" --base main --head "$branch" \
    --title "Update OpenVPN to $version" \
    --body "OpenVPN $version: https://github.com/OpenVPN/openvpn/releases/tag/$tag

- The tarball has a valid signature from a subkey of \`$key_fpr\`.
- SHA256: \`$sha256\`

The image tests run on this pull request. The merge starts the release $version-r1."
