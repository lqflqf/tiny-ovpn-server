# shellcheck shell=bash
# postToolUse: rustfmt the .rs files touched by edit/create/apply_patch.
# Never blocks; silent unless a file was reformatted.
set -u
# shellcheck source=rust-common.sh
. "$(dirname "$0")/rust-common.sh"
have jq rustfmt cargo realpath || exit 0

payload=$(cat)
cwd=$(jq -r '.cwd // empty' <<<"$payload")
root=$(realpath -m -- "${COPILOT_PROJECT_DIR:-${cwd:-$PWD}}")
cwd=${cwd:-$root}

if [ "$(jq -r '.toolName' <<<"$payload")" = apply_patch ]; then
  # toolArgs is the raw patch text.
  paths=$(jq -r '.toolArgs | if type == "string" then . else (.input // .patch // "") end' <<<"$payload" |
    sed -nE 's/^\*\*\* (Add File|Update File|Move to): (.*)$/\2/p')
else
  paths=$(jq -r '.toolArgs | if type == "string" then (fromjson? // {}) else . end | .path // empty' <<<"$payload")
fi

formatted=()
while IFS= read -r p; do
  [ -n "$p" ] || continue
  case $p in /*) f=$p ;; *) f=$cwd/$p ;; esac
  f=$(realpath -m -- "$f")
  case $f in "$root"/*) ;; *) continue ;; esac
  case $f in *.rs) ;; *) continue ;; esac
  case /${f#"$root"/} in */target/*) continue ;; esac
  [ -f "$f" ] || continue

  dir=$(dirname -- "$f")
  manifest=$(find_manifest "$dir" "$root") || continue
  ed=$(crate_edition "$manifest")
  [ -n "$ed" ] || continue

  # Format via stdin so only this file changes (not its child modules);
  # unparsable mid-edit files make rustfmt fail and are left alone.
  tmp=$(mktemp) || continue
  if (cd "$dir" && rustfmt --edition "$ed" <"$f" >"$tmp" 2>/dev/null) && ! cmp -s "$tmp" "$f"; then
    cat "$tmp" >"$f" && formatted+=("${f#"$root"/}")
  fi
  rm -f "$tmp"
done <<<"$paths"

[ ${#formatted[@]} -gt 0 ] || exit 0
msg="rustfmt reformatted: ${formatted[*]}. View these files again before editing them further."
jq -nc --arg m "$msg" '{additionalContext: $m}'
