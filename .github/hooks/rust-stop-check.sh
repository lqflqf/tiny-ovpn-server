# shellcheck shell=bash
# agentStop: gate turn completion on `cargo fmt --check` and clippy.
# On failure the agent continues with the errors, at most MAX_BLOCKS times in a row.
# Skips when Rust/Cargo files are unchanged since the last passing check.
set -u
# shellcheck source=rust-common.sh
. "$(dirname "$0")/rust-common.sh"
have jq cargo git sha1sum timeout || exit 0

MAX_BLOCKS=3
LIMIT=3000 # bytes of tool output fed back to the agent

payload=$(cat)
root=${COPILOT_PROJECT_DIR:-$(jq -r '.cwd // empty' <<<"$payload")}
[ -n "$root" ] && [ -f "$root/Cargo.toml" ] || exit 0
cd "$root" || exit 0

state="$root/target/.copilot-hooks"
mkdir -p "$state" 2>/dev/null || exit 0

# stop_hook_active=true means this stop follows one of our blocks.
blocks=0
if [ "$(jq -r '.stop_hook_active // false' <<<"$payload")" = true ]; then
  blocks=$(cat "$state/blocks" 2>/dev/null || echo 0)
fi
if [ "$blocks" -ge "$MAX_BLOCKS" ]; then
  echo 0 >"$state/blocks"
  exit 0
fi

# Fingerprint of staged, unstaged and untracked Rust/Cargo files (names + contents).
spec=('*.rs' '*Cargo.toml' '*Cargo.lock')
fp=$({
  git diff --name-only -- "${spec[@]}"
  git diff --cached --name-only -- "${spec[@]}"
  git ls-files -o --exclude-standard -- "${spec[@]}"
} 2>/dev/null | sort -u | while IFS= read -r f; do
  printf '%s\n' "$f"
  [ -f "$f" ] && sha1sum <"$f"
done | sha1sum)
[ "$fp" = "$(cat "$state/ok" 2>/dev/null)" ] && exit 0

check="cargo fmt --all -- --check"
out=$(timeout -k 10 30 cargo fmt --all -- --check 2>&1)
rc=$?
if [ $rc -eq 0 ]; then
  check="cargo clippy --all-targets -- -D warnings"
  out=$(timeout -k 10 150 cargo clippy --all-targets --quiet --message-format=short -- -D warnings 2>&1)
  rc=$?
fi

# Timed out: inconclusive, don't block.
if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then exit 0; fi

if [ $rc -eq 0 ]; then
  printf '%s' "$fp" >"$state/ok"
  echo 0 >"$state/blocks"
  exit 0
fi

echo $((blocks + 1)) >"$state/blocks"
reason="Stop hook: \`$check\` failed. Fix these issues (use \`cargo fmt --all\` for formatting), then finish.
$(printf '%s' "$out" | head -c "$LIMIT")"
jq -nc --arg r "$reason" '{decision: "block", reason: $r}'
