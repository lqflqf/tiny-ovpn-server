#!/usr/bin/env bash
# Run shellcheck on all shell scripts in the repository. A file is a shell
# script if its first line is a sh or bash shebang, or a "shellcheck shell="
# directive. The s6-rc up and down files are execline, thus they are not
# included. ci.yml runs this script. You can also run it locally.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

files=()
while IFS= read -r -d '' f; do
    [[ -f $f ]] || continue
    first=$(head -n 1 -- "$f")
    case $first in
    '#!/bin/sh'* | '#!/bin/bash'* | '#!/usr/bin/env sh'* | '#!/usr/bin/env bash'* | '# shellcheck shell='*)
        files+=("$f")
        ;;
    esac
done < <(git ls-files -z)

if [[ ${#files[@]} -eq 0 ]]; then
    echo "shellcheck.sh: found no shell scripts" >&2
    exit 1
fi
shellcheck --version
printf 'Check %s\n' "${files[@]}"
shellcheck -- "${files[@]}"
