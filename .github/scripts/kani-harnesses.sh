#!/usr/bin/env bash
# Print the Kani harnesses of the crate as a JSON array, for example
# ["mgmt::verification::quote_round_trip", ...]. A harness is a function after
# #[kani::proof] in src/<module>.rs.
set -euo pipefail
cd "$(dirname "$0")/../.."
for file in src/*.rs; do
    module=$(basename "$file" .rs)
    awk -v module="$module" '
        /#\[kani::proof\]/ { proof = 1; next }
        proof && match($0, /fn [a-z0-9_]+/) {
            print module "::verification::" substr($0, RSTART + 3, RLENGTH - 3)
            proof = 0
        }' "$file"
done | jq -R . | jq -cs .
