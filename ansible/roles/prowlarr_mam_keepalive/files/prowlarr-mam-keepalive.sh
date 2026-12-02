#!/usr/bin/env bash
# Refresh Prowlarr's MyAnonamouse session cookie via a lightweight RSS search.
# Prowlarr's Test endpoint clears cached cookies; /api/v1/search reuses and refreshes them.
set -euo pipefail
umask 077

fail() {
  printf 'prowlarr_mam_keepalive=failed reason=%s\n' "$1" >&2
  exit 1
}

url=${PROWLARR_URL:-https://prowlarr.ts.diloreto.com}
url=${url%/}
key_file=${PROWLARR_API_KEY_FILE:-${CREDENTIALS_DIRECTORY:+$CREDENTIALS_DIRECTORY/prowlarr_api_key}}
key_file=${key_file:-/etc/docker-compose/credentials/prowlarr-api-key}

[[ -f $key_file && ! -L $key_file && -r $key_file ]] || fail api_key_unavailable
api_key=$(tr -d '\r\n' <"$key_file")
[[ -n $api_key && $api_key != *\"* && $api_key != *\\* ]] || fail api_key_invalid

fetch_json() {
  printf 'header = "X-Api-Key: %s"\nheader = "Accept: application/json"\n' "$api_key" |
    curl --fail --silent --show-error --globoff --noproxy '*' --proto '=http,https' \
      --max-redirs 0 --connect-timeout 10 --max-time 30 \
      --retry 2 --retry-delay 1 \
      --config - -- "$1" 2>/dev/null
}

indexers=$(fetch_json "$url/api/v1/indexer") || fail indexer_fetch_failed
jq -e 'type == "array"' <<<"$indexers" >/dev/null 2>&1 || fail invalid_indexer_list

mam_ids=()
while IFS= read -r id; do
  [[ -n $id ]] && mam_ids+=("$id")
done < <(
  jq -r '.[] | select(type == "object" and .implementation == "MyAnonamouse" and .enable == true and (.id | type == "number")) | .id | floor' <<<"$indexers"
)

if (( ${#mam_ids[@]} == 0 )); then
  printf 'prowlarr_mam_keepalive=skipped reason=no_enabled_indexer\n'
  exit 0
fi

for id in "${mam_ids[@]}"; do
  result=$(fetch_json "$url/api/v1/search?indexerIds=$id&type=search&limit=1") || fail "search_failed indexer=$id"
  jq -e 'type == "array" and length > 0' <<<"$result" >/dev/null 2>&1 || fail "empty_search_result indexer=$id"
done

printf 'prowlarr_mam_keepalive=ok indexers=%d\n' "${#mam_ids[@]}"
