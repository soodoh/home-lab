#!/usr/bin/env bash
set -euo pipefail

DOTFILES_REPO_URL="${DOTFILES_REPO_URL:-https://github.com/soodoh/dotfiles.git}"
DOTFILES_REPO_DIR="${DOTFILES_REPO_DIR:-$HOME/.local/share/dotfiles-repo}"
DOTFILES_PROFILE="${MISE_ENV:-personal}"
WORKFLOWS_PATH="dotfiles/personal/t3/workflows/"

mkdir -p "$HOME/.local/share" "$HOME/.config" "$HOME/Projects"

if [ -d "$DOTFILES_REPO_DIR/.git" ]; then
  if ! git -C "$DOTFILES_REPO_DIR" fetch --quiet origin main; then
    echo "t3code-sync: offline or fetch failed; keeping existing dotfiles checkout" >&2
  # Workflow changes go live only through the owner's `t3:deploy`, so hold the whole
  # checkout until then. A failed comparison holds it too.
  elif git -C "$DOTFILES_REPO_DIR" diff --quiet HEAD FETCH_HEAD -- "$WORKFLOWS_PATH"; then
    git -C "$DOTFILES_REPO_DIR" merge --ff-only --quiet FETCH_HEAD
  else
    echo "t3code-sync: T3 workflow changes await t3:deploy; keeping the current dotfiles. Waiting commits:" >&2
    git -C "$DOTFILES_REPO_DIR" log --oneline HEAD..FETCH_HEAD >&2 || true
  fi
else
  git clone --branch main --single-branch "$DOTFILES_REPO_URL" "$DOTFILES_REPO_DIR"
fi

mise trust --yes --all "$DOTFILES_REPO_DIR" >/dev/null 2>&1 || true

# Apply dotfile symlinks and merged harness settings (personal profile; mise.linux.toml loads via auto_env).
mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" dot apply --yes

# Point Claude Code at the internal CLIProxyAPI bridge when overridden by the container.
if [ -n "${CLIPROXYAPI_BASE_URL:-}" ] && [ -f "$HOME/.claude/settings.json" ]; then
  claude_base="${CLIPROXYAPI_BASE_URL%/}"
  python3 - "$HOME/.claude/settings.json" "$claude_base" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
data = json.loads(path.read_text(encoding="utf-8"))
data.setdefault("env", {})["ANTHROPIC_BASE_URL"] = sys.argv[2]
path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
fi

# Bootstrap t3 and gh first so remote access and interactive `gh auth login` work
# immediately even on a cold volume before GitHub API auth is configured.
mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" install --locked node npm:t3 aqua:cli/cli

# Install full shared + personal toolchain (harnesses, nvim, LSPs, runtimes).
# On a cold volume before `gh auth login`, unauthenticated GitHub rate limits may
# interrupt full installs; do not block `t3 serve` from booting so the operator
# can authenticate interactively in T3's terminal and restart the container.
if mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" install --locked; then
  mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" exec -- \
    nvim --headless '+Lazy! restore' +qa
  # A held checkout can still have the task's old name (before soodoh/dotfiles#808).
  docker_plugins_task=configure:docker-cli-plugins
  if ! mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" tasks info "$docker_plugins_task" >/dev/null 2>&1; then
    docker_plugins_task=configure:docker-compose-plugin
  fi
  mise --cd "$DOTFILES_REPO_DIR" --env "$DOTFILES_PROFILE" run "$docker_plugins_task"
else
  echo "t3code-sync: full mise install incomplete (run 'gh auth login' in T3 terminal and restart t3code if GitHub rate-limited)" >&2
fi
