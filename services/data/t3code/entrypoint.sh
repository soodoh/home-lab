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

# Seed T3 Code's read-only CLIProxyAPI usage limit source authenticated with
# T3CODE_CLI_PROXY_API_KEY; T3 moves the inline key into its secret store and
# redacts settings.json on startup.
if [ -n "${CLIPROXY_USAGE_STATUS_BASE_URL:-}" ] && [ -n "${CLIPROXYAPI_API_KEY:-}" ]; then
  mkdir -p "$HOME/.t3/userdata"
  python3 - "$HOME/.t3/userdata/settings.json" "${CLIPROXY_USAGE_STATUS_BASE_URL%/}" <<'PY'
import json, os, pathlib, sys, tempfile

path = pathlib.Path(sys.argv[1])
url = sys.argv[2]
key = os.environ["CLIPROXYAPI_API_KEY"]

data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
if not isinstance(data, dict):
    data = {}
sources = data.get("usageLimitSources")
if not isinstance(sources, dict):
    sources = {}
    data["usageLimitSources"] = sources
sources["cliproxy-cli-proxy-usage-status"] = {
    "kind": "cliproxy",
    "label": "CLIProxyAPI",
    "url": url,
    "managementKey": key,
    "enabled": True,
}

fd, tmp_name = tempfile.mkstemp(prefix=".settings.", dir=str(path.parent))
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2) + "\n")
    os.replace(tmp_name, path)
except BaseException:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
fi

exec mise --cd "$HOME/.local/share/dotfiles-repo" --env "${MISE_ENV:-personal,personal-linux}" exec -- \
  t3 serve --host "${T3CODE_HOST:-0.0.0.0}" --port "${T3CODE_PORT:-3773}"
