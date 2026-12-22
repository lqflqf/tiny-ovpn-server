#!/usr/bin/env bash
# Update the digests of the base images and the versions of the apk packages
# (NAME=VERSION-rN) in the Dockerfile to the newest in Alpine ALPINE_VERSION.
# Then open or update a pull request. image-bump.yml runs this script each
# day.
#
# Usage: image-bump.sh [--edit-only]
#   --edit-only  Only change the Dockerfile. Use this after a change of
#                ALPINE_VERSION or RUST_VERSION. Needs docker buildx, curl and
#                jq.
set -euo pipefail

branch=bump/image
arches=(x86_64 aarch64)
repos=(main community)

fail() {
    echo "::error::$*" >&2
    exit 1
}

edit_only=false
case ${1:-} in
"") ;;
--edit-only) edit_only=true ;;
*) fail "unknown argument '$1'" ;;
esac

arg() {
    sed -n "s/^ARG $1=//p" Dockerfile
}

set_arg() {
    sed -i "s/^ARG $1=.*/ARG $1=$2/" Dockerfile
}

# The digest of the multi-arch index of an image.
digest() {
    local d
    d=$(docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -r .digest)
    [[ $d =~ ^sha256:[0-9a-f]{64}$ ]] || fail "no digest for $1"
    echo "$d"
}

# Escape a string for a sed basic regular expression.
escape() {
    sed 's/[][\.*^$/]/\\&/g' <<<"$1"
}

alpine=$(arg ALPINE_VERSION)
rust=$(arg RUST_VERSION)
[[ $alpine =~ ^[0-9]+\.[0-9]+$ ]] || fail "ALPINE_VERSION in the Dockerfile is not valid: '$alpine'"
[[ $rust =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "RUST_VERSION in the Dockerfile is not valid: '$rust'"

changes=()

# Base images.
for image in "ALPINE_DIGEST alpine:$alpine" "RUST_DIGEST rust:$rust-alpine$alpine"; do
    name=${image%% *}
    ref=${image#* }
    old=$(arg "$name")
    new=$(digest "$ref")
    if [[ $new != "$old" ]]; then
        set_arg "$name" "$new"
        changes+=("- \`$ref\`: \`${old:-none}\` → \`$new\`")
    fi
done

# Lines "NAME VERSION" of all packages of Alpine $alpine, one file for each
# architecture. In the APKINDEX, the line V: (version) comes after P: (name).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for arch in "${arches[@]}"; do
    for repo in "${repos[@]}"; do
        curl -fsSL --retry 3 "https://dl-cdn.alpinelinux.org/alpine/v$alpine/$repo/$arch/APKINDEX.tar.gz" |
            tar -xzO APKINDEX
    done | awk '/^P:/ { p = substr($0, 3) } /^V:/ { print p, substr($0, 3) }' >"$work/$arch"
    [[ -s $work/$arch ]] || fail "no packages for Alpine $alpine $arch"
done

version() {
    awk -v p="$2" '$1 == p { print $2 }' "$work/$1"
}

mapfile -t pins < <(grep -oE '(^|[[:space:]])[a-z0-9][a-z0-9.+_-]*=[0-9][^[:space:]"]*-r[0-9]+' Dockerfile |
    tr -d '[:blank:]' | sort -u)
((${#pins[@]} > 0)) || fail "no package versions in the Dockerfile"
for pin in "${pins[@]}"; do
    name=${pin%%=*}
    old=${pin#*=}
    new=$(version "${arches[0]}" "$name")
    [[ -n $new ]] || fail "Alpine $alpine has no package $name"
    for arch in "${arches[@]:1}"; do
        other=$(version "$arch" "$name")
        [[ $other == "$new" ]] ||
            fail "$name is $new on ${arches[0]} but '$other' on $arch. Try again when Alpine has built it for all architectures."
    done
    if [[ $new != "$old" ]]; then
        sed -i "s/\(^\|[[:space:]]\)$(escape "$pin")\([[:space:]]\|$\)/\1$name=$new\2/" Dockerfile
        changes+=("- \`$name\`: \`$old\` → \`$new\`")
    fi
    if [[ $name == openvpn ]]; then
        set_arg OPENVPN_VERSION "${new%-r*}"
    fi
done

if ((${#changes[@]} == 0)); then
    echo "The Dockerfile is up to date."
    exit 0
fi
printf '%s\n' "${changes[@]}"
if $edit_only; then
    exit 0
fi

repo=${GITHUB_REPOSITORY:?}
openvpn=$(arg OPENVPN_VERSION)
body="Updates of the image dependencies (Alpine $alpine):

$(printf '%s\n' "${changes[@]}")

The image tests run on this pull request. The merge starts a release of OpenVPN $openvpn."

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git switch -c "$branch"
git commit -q -am "Update the image dependencies"
# The branch belongs to this job: replace it with the newest updates. If it
# has the same files already, keep it, so that its checks do not run again.
if git fetch -q --depth 1 origin "refs/heads/$branch" 2>/dev/null &&
    git diff --quiet FETCH_HEAD HEAD; then
    echo "The branch $branch is up to date."
else
    git push -q --force origin "$branch"
fi
open=$(gh pr list --repo "$repo" --head "$branch" --state open --json number --jq length)
if ((open > 0)); then
    gh pr edit "$branch" --repo "$repo" --body "$body"
else
    gh pr create --repo "$repo" --base main --head "$branch" \
        --title "Update the image dependencies" --body "$body"
fi
