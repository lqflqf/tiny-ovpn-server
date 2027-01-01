#!/usr/bin/env bash
# Find if a git range changes an input of the image. main.yml and pr.yml run
# this script. Output: image (true or false).
#
# Usage: image-changed.sh RANGE [PATTERN]
#   RANGE    The argument of git diff, for example A...B.
#   PATTERN  An extended regular expression for more paths that count.
set -euo pipefail

range=${1:?}
# The files that change the image.
pattern='^(Dockerfile|\.dockerignore|Cargo\.toml|Cargo\.lock|src/|docker/)'
if [[ -n ${2:-} ]]; then
    pattern+="|$2"
fi

# A failed diff stops the job. It does not mean "no change".
# --no-renames: a moved file counts at its old and its new path.
files=$(git diff --no-renames --name-only "$range" --)
printf '%s\n' "$files"
image=false
if grep -qE "$pattern" <<<"$files"; then
    image=true
fi
echo "image=$image" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
