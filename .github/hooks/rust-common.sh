# shellcheck shell=bash
# Shared helpers for the Rust Copilot CLI hooks. Sourced, not executed.

# Fallback only: a toolchain already on PATH wins.
PATH="$PATH:${CARGO_HOME:-$HOME/.cargo}/bin"

have() {
  local c
  for c in "$@"; do command -v "$c" >/dev/null 2>&1 || return 1; done
}

# Nearest Cargo.toml at or above dir $1, not above $2.
find_manifest() {
  local d=$1 stop=$2
  while :; do
    [ -f "$d/Cargo.toml" ] && { printf '%s\n' "$d/Cargo.toml"; return 0; }
    if [ "$d" = "$stop" ] || [ "$d" = / ]; then return 1; fi
    d=$(dirname -- "$d")
  done
}

# Edition of the package owning manifest $1 (handles workspace inheritance).
crate_edition() {
  cargo metadata --no-deps --offline --format-version 1 --manifest-path "$1" 2>/dev/null |
    jq -r --arg m "$1" '.packages[] | select(.manifest_path == $m) | .edition' | head -n1
}
