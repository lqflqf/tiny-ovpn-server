#!/usr/bin/env bash
# Release steps for main.yml.
#
#   release.sh version   Find or make the draft release of GITHUB_SHA and its
#                        git tag. Outputs: tag, published (true or false).
#   release.sh publish   Tag the tested candidate digest (TAG, DIGEST) and
#                        publish the release.
#   release.sh cleanup   Delete candidate images that are older than 30 days.
#
# The draft GitHub release keeps the state of a release: its tag
# (<OpenVPN version>-rN) and its target commit. A run for a commit that already
# has a release uses the same tag, so a re-run does not take a new N. The
# version step makes the git tag before the build, because GitHub can reject a
# tag that an old immutable release used. Then the step takes the next N.
set -euo pipefail

repo=${GITHUB_REPOSITORY:?}
sha=${GITHUB_SHA:?}
image="ghcr.io/${repo,,}"
output=${GITHUB_OUTPUT:-/dev/stdout}

fail() {
    echo "::error::$*" >&2
    exit 1
}

# Lines "tag<TAB>target<TAB>draft" for all releases (drafts included).
releases() {
    gh api --paginate "repos/$repo/releases" \
        --jq '.[] | [.tag_name, .target_commitish, (.draft | tostring)] | @tsv'
}

# Make the git tag TAG on this commit before the build, because the image
# contains the tag. Return 1 if GitHub does not let us use TAG: with immutable
# releases, the tag of a published release stays reserved after its release
# and its tag are deleted. GitHub then rejects the tag with "Reference update
# failed".
reserve_tag() {
    local tag=$1 out commit
    if out=$(gh api -X POST "repos/$repo/git/refs" -f "ref=refs/tags/$tag" -f "sha=$sha" 2>&1); then
        echo "Made the git tag $tag on $sha."
        return 0
    fi
    if grep -q 'Reference already exists' <<<"$out"; then
        commit=$(gh api "repos/$repo/commits/$tag" --jq .sha) ||
            fail "cannot find the commit of the git tag $tag"
        [[ $commit == "$sha" ]] || fail "the git tag $tag points to $commit, not $sha"
        return 0
    fi
    if grep -q 'Reference update failed' <<<"$out"; then
        echo "::warning::GitHub does not let us make the git tag $tag. An old immutable release possibly used it."
        return 1
    fi
    fail "cannot make the git tag $tag: $out"
}

cmd_version() {
    local openvpn all tag published max t n
    openvpn=$(sed -n 's/^ARG OPENVPN_VERSION=//p' Dockerfile)
    [[ $openvpn =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "OPENVPN_VERSION in the Dockerfile is not valid: '$openvpn'"

    all=$(releases)
    tag=$(awk -F'\t' -v sha="$sha" '$2 == sha { print $1; exit }' <<<"$all")
    if [[ -n $tag ]]; then
        echo "The release $tag of $sha exists. Resume it."
        if ! reserve_tag "$tag"; then
            [[ $(awk -F'\t' -v tag="$tag" '$1 == tag { print $3 }' <<<"$all") == true ]] ||
                fail "the release $tag is published, but GitHub rejects its git tag. Examine it manually."
            echo "Delete the draft $tag and use a new tag."
            gh release delete "$tag" --repo "$repo" --yes
            all=$(releases)
            tag=""
        fi
    fi
    if [[ -z $tag ]]; then
        # N: one more than the highest N of the git tags and the releases. Skip
        # the tags that GitHub does not let us use.
        max=0
        for t in $(git tag -l "$openvpn-r*") $(cut -f1 <<<"$all"); do
            if [[ $t =~ ^${openvpn//./\\.}-r([1-9][0-9]*)$ ]]; then
                n=${BASH_REMATCH[1]}
                if ((n > max)); then
                    max=$n
                fi
            fi
        done
        for ((n = max + 1; n <= max + 20; n++)); do
            if reserve_tag "$openvpn-r$n"; then
                tag="$openvpn-r$n"
                break
            fi
        done
        [[ -n $tag ]] || fail "GitHub does not let us use $openvpn-r$((max + 1)) to $openvpn-r$((max + 20))"
        echo "New release $tag of $sha."
        gh release create "$tag" --repo "$repo" --draft --verify-tag --target "$sha" \
            --title "$tag" --generate-notes >/dev/null
    fi

    [[ $tag =~ ^[0-9]+\.[0-9]+\.[0-9]+-r[1-9][0-9]*$ ]] || fail "invalid tag '$tag'"
    [[ $tag == "$openvpn-r"* ]] || fail "the tag $tag does not agree with OpenVPN $openvpn"

    published=$(releases | awk -F'\t' -v tag="$tag" \
        '$1 == tag { print ($3 == "false") ? "true" : "false" }')
    echo "tag=$tag" >>"$output"
    echo "published=${published:-false}" >>"$output"
}

# Print the inspect output of IMAGE:REF with FORMAT. Print nothing if the tag
# does not exist. Stop on all other errors, so that a registry error cannot look
# like a missing tag.
inspect_or_missing() {
    local ref=$1 format=$2 out
    if out=$(docker buildx imagetools inspect "$image:$ref" --format "$format" 2>&1); then
        printf '%s\n' "$out"
    elif grep -qiE 'not found|manifest unknown' <<<"$out"; then
        return 0
    else
        fail "cannot inspect $image:$ref: $out"
    fi
}

# Stop if the release TAG is not a draft of this commit, or if the git tag
# TAG points to another commit.
check_release() {
    local tag=$1 line target draft tag_commit
    line=$(releases | awk -F'\t' -v tag="$tag" '$1 == tag')
    [[ -n $line ]] || fail "the release $tag does not exist. Was the draft deleted?"
    target=$(cut -f2 <<<"$line")
    draft=$(cut -f3 <<<"$line")
    [[ $target == "$sha" ]] || fail "the release $tag targets $target, not $sha"
    [[ $draft == true ]] || fail "the release $tag is already published"
    if tag_commit=$(git rev-parse -q --verify "refs/tags/$tag^{commit}"); then
        [[ $tag_commit == "$sha" ]] || fail "the git tag $tag points to $tag_commit, not $sha"
    fi
}

cmd_publish() {
    local tag=${TAG:?} digest=${DIGEST:?} existing latest_labels latest_rev move_latest=false rc body
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "invalid digest '$digest'"
    check_release "$tag"

    existing=$(inspect_or_missing "$tag" '{{json .Manifest}}')
    if [[ -n $existing ]]; then
        existing=$(jq -er .digest <<<"$existing") || fail "no digest for $image:$tag"
        [[ $existing == "$digest" ]] ||
            fail "$image:$tag exists with the digest $existing, not $digest. Examine it manually."
    fi
    docker buildx imagetools create -t "$image:$tag" -t "$image:sha-${sha::7}" "$image@$digest"

    # Move latest only to a newer commit in the history of main. If latest does
    # not exist, this is the first release.
    latest_labels=$(inspect_or_missing latest '{{json (index .Image "linux/amd64").Config.Labels}}')
    if [[ -z $latest_labels ]]; then
        move_latest=true
    else
        latest_rev=$(jq -er '."org.opencontainers.image.revision"' <<<"$latest_labels") ||
            fail "$image:latest has no revision label"
        rc=0
        git merge-base --is-ancestor "$latest_rev" "$sha" || rc=$?
        case $rc in
        0) move_latest=true ;;
        1) echo "::warning::latest stays on $latest_rev, because $sha is not newer." ;;
        *) fail "cannot compare $latest_rev with $sha (git exit code $rc)" ;;
        esac
    fi
    if [[ $move_latest == true ]]; then
        docker buildx imagetools create -t "$image:latest" "$image@$digest"
    fi

    body=$(gh release view "$tag" --repo "$repo" --json body --jq .body)
    body+=$'\n\n'"## Image"$'\n\n'
    body+="\`$image:$tag\` (linux/amd64, linux/arm64)"$'\n\n'
    body+="Digest: \`$digest\`"$'\n\n'
    body+="CI built this digest and ran the smoke test and the end-to-end test on it,"
    body+=" with DCO active, on both architectures: ${RUN_URL:-}"
    gh release edit "$tag" --repo "$repo" --notes "$body" --draft=false \
        --latest="$move_latest" >/dev/null
    echo "Published $tag ($digest). latest moved: $move_latest"
}

cmd_cleanup() {
    local owner=${repo%%/*} package=${repo#*/} cutoff ids id
    cutoff=$(date -u -d '30 days ago' +%Y-%m-%dT%H:%M:%SZ)
    # Versions that have only candidate tags and are older than the cutoff.
    ids=$(gh api --paginate "users/$owner/packages/container/$package/versions" \
        --jq ".[] | select(.created_at < \"$cutoff\")
            | select((.metadata.container.tags | length) > 0)
            | select(all(.metadata.container.tags[]; startswith(\"candidate-\")))
            | .id")
    for id in $ids; do
        echo "Delete the candidate version $id."
        gh api -X DELETE "users/$owner/packages/container/$package/versions/$id"
    done
}

case ${1:-} in
version) cmd_version ;;
publish) cmd_publish ;;
cleanup) cmd_cleanup ;;
*) fail "usage: release.sh version|publish|cleanup" ;;
esac
