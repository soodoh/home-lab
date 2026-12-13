#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${T3CODE_CONTAINER:-t3code}"
REPO_URL="${DOTFILES_REPO_URL:-https://github.com/soodoh/dotfiles.git}"

running="$(/usr/bin/docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)"
if [ "$running" != "true" ]; then
  echo "t3code-dotfiles-sync: container $CONTAINER is not running; skipping"
  exit 0
fi

local_head="$(/usr/bin/docker exec "$CONTAINER" git -C /home/dev/.local/share/dotfiles-repo rev-parse HEAD 2>/dev/null || true)"
remote_head="$(/usr/bin/docker exec "$CONTAINER" git ls-remote "$REPO_URL" refs/heads/main 2>/dev/null | awk 'NR==1 {print $1}' || true)"

if [ -z "$remote_head" ]; then
  echo "t3code-dotfiles-sync: unable to resolve remote HEAD for $REPO_URL; skipping" >&2
  exit 0
fi

if [ -n "$local_head" ] && [ "$local_head" = "$remote_head" ]; then
  echo "t3code-dotfiles-sync: dotfiles already at $local_head"
  exit 0
fi

t3_before="$(/usr/bin/docker exec "$CONTAINER" sh -c 'mise which t3 2>/dev/null || true')"

# Sync dotfiles in place without interrupting running agent turns or terminals.
/usr/bin/docker exec "$CONTAINER" /opt/t3code/sync-dotfiles.sh

t3_after="$(/usr/bin/docker exec "$CONTAINER" sh -c 'mise which t3 2>/dev/null || true')"

workflows_changed=false
if [ -n "$local_head" ] && /usr/bin/docker exec "$CONTAINER" git -C /home/dev/.local/share/dotfiles-repo diff --quiet "$local_head" "$remote_head" -- dotfiles/personal/t3/workflows/ 2>/dev/null; then
  workflows_changed=false
elif [ -n "$local_head" ]; then
  workflows_changed=true
fi

restart_reason=""
if [ -n "$t3_before" ] && [ "$t3_before" != "$t3_after" ]; then
  restart_reason="t3 updated ($t3_before -> $t3_after)"
elif [ "$workflows_changed" = "true" ]; then
  restart_reason="T3 workflow files changed ($local_head -> $remote_head)"
fi

if [ -z "$restart_reason" ]; then
  echo "t3code-dotfiles-sync: synced dotfiles to $remote_head (t3 and workflows unchanged; no restart needed)"
  exit 0
fi

# Only restart t3code when t3 or workflow helpers changed and no agent or nvim process is active.
if /usr/bin/docker exec "$CONTAINER" pgrep -f '(^|/)(claude|pi|agy|nvim)([[:space:]]|$)' >/dev/null 2>&1; then
  echo "t3code-dotfiles-sync: $restart_reason, but an agent or nvim is active; deferring restart"
  exit 0
fi

echo "t3code-dotfiles-sync: $restart_reason and container is idle; restarting $CONTAINER"
/usr/bin/docker restart "$CONTAINER" >/dev/null
