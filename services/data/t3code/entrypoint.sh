#!/usr/bin/env bash
set -euo pipefail

read_secret() {
  local file="$1"
  if [ -r "$file" ]; then
    tr -d '\r\n' < "$file"
  fi
}

CLIPROXYAPI_API_KEY="$(read_secret /run/secrets/t3code_cli_proxy_api_key)"
CONTEXT7_API_KEY="$(read_secret /run/secrets/t3code_context7_api_key)"
YNAB_API_TOKEN="$(read_secret /run/secrets/t3code_ynab_api_token)"
BW_CLIENTID="$(read_secret /run/secrets/t3code_bw_clientid)"
BW_CLIENTSECRET="$(read_secret /run/secrets/t3code_bw_clientsecret)"
GEMINI_API_KEY="$CLIPROXYAPI_API_KEY"

export CLIPROXYAPI_API_KEY
export GEMINI_API_KEY
export CONTEXT7_API_KEY
export YNAB_API_TOKEN
export BW_CLIENTID
export BW_CLIENTSECRET

/opt/t3code/sync-dotfiles.sh

# Ensure T3 Workflows (Labs) is enabled and default project base dir is ~/Projects
# without clobbering existing user settings.
mkdir -p "$HOME/.t3/userdata"
python3 - "$HOME/.t3/userdata/settings.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
changed = False
if data.get("workflowsEnabled") is not True:
    data["workflowsEnabled"] = True
    changed = True
if not data.get("addProjectBaseDirectory"):
    data["addProjectBaseDirectory"] = "~/Projects"
    changed = True
if changed:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

exec mise --cd "$HOME/.local/share/dotfiles-repo" --env "${MISE_ENV:-personal,personal-linux}" exec -- \
  t3 serve --host "${T3CODE_HOST:-0.0.0.0}" --port "${T3CODE_PORT:-3773}"
