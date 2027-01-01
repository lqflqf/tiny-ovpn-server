#!/usr/bin/env bash
# Run the tests and compare the coverage with the floors. ci.yml runs this
# script. You can also run it locally: it needs jq, cargo-llvm-cov and the
# llvm-tools component of rustup.
#
# When the coverage increases, increase the floors. Do not decrease them. The
# figures do not include tests.rs and *_tests.rs, but they include the test
# modules that are in the source files.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

min_lines=80
min_regions=75
# Line floors of the modules that are critical for security and for the data.
floors='{
    "src/daemon/auth.rs": 95,
    "src/settings.rs": 95,
    "src/db/pki.rs": 95,
    "src/db/certs.rs": 95,
    "src/mgmt.rs": 90,
    "src/profiles.rs": 90,
    "src/db/backup.rs": 90
}'

cargo llvm-cov --locked --fail-under-lines "$min_lines" --fail-under-regions "$min_regions"

report=$(mktemp)
trap 'rm -f "$report"' EXIT
cargo llvm-cov report --json --summary-only --output-path "$report"
# A module that is not in the report has a coverage of 0, thus a renamed file
# is an error.
jq -r --arg root "$PWD/" --argjson floors "$floors" '
    (.data[0].files
        | map({key: (.filename | ltrimstr($root)), value: .summary.lines.percent})
        | from_entries) as $lines
    | $floors | to_entries[]
    | ($lines[.key] // 0) as $now
    | [(if $now < .value then "FAIL" else "ok" end), .key, ($now * 100 | floor / 100), .value]
    | @tsv
' "$report" | awk -F '\t' '
    { printf "%-4s %s: %s%% of the lines (floor %s%%)\n", $1, $2, $3, $4 }
    $1 == "FAIL" { bad = 1 }
    END { exit bad || NR == 0 }
'
