#!/usr/bin/env bash
# PostToolUse hook: keep Rust formatted and the facade index in sync after every edit.
# Exit 2 sends stderr back to the agent (e.g. a syntax error rustfmt could not parse).
set -uo pipefail
input="$(cat)"
file="$(printf '%s' "$input" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tool_input",{}).get("file_path",""))' 2>/dev/null)"
[ -n "$file" ] && [ -f "$file" ] || exit 0
root="${CLAUDE_PROJECT_DIR:-$(pwd)}"

case "$file" in
  *.rs)
    if ! out="$(rustfmt --edition 2024 "$file" 2>&1)"; then
      echo "rustfmt failed on $file:" >&2; echo "$out" >&2; exit 2
    fi
    ;;
esac

case "$file" in
  */crates/aether-facade/src/lib.rs)
    python3 "$root/scripts/gen_facade_index.py" >/dev/null 2>&1 || {
      echo "facade changed but docs/generated/FACADE_INDEX.md could not be regenerated" >&2; exit 2; }
    ;;
esac
exit 0
