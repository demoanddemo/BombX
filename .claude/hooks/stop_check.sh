#!/usr/bin/env bash
# Stop hook: if the working tree has changes but STATUS.md was not touched,
# ask the agent to record its state before stopping (AGENTS.md §5).
set -uo pipefail
input="$(cat)"
active="$(printf '%s' "$input" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("stop_hook_active", False))' 2>/dev/null)"
[ "$active" = "True" ] && exit 0          # never loop
root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
cd "$root" 2>/dev/null || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0

changed="$(git status --porcelain --untracked-files=all | awk '{print $NF}')"
[ -z "$changed" ] && exit 0
if ! printf '%s\n' "$changed" | grep -qx 'STATUS.md'; then
  cat >&2 <<'MSG'
Working tree has changes but STATUS.md was not updated.
Before stopping: update STATUS.md (current task, last gate result with exit code,
known failures, next step, open questions raised). See AGENTS.md §5.
MSG
  exit 2
fi
exit 0
