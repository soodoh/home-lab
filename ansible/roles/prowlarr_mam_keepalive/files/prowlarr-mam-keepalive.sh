#!/usr/bin/env bash
# Refresh Prowlarr's MyAnonamouse session cookie via a lightweight RSS search.
# Prowlarr's Test endpoint clears cached cookies; /api/v1/search reuses and refreshes them.
set -euo pipefail
export LC_ALL=C
umask 077
SECONDS=0

fail() {
  printf 'prowlarr_mam_keepalive=failed reason=%s\n' "$1" >&2
  exit 1
}

if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  fail missing_dependencies
fi

# Leave headroom under home-lab-prowlarr-mam-keepalive.service's TimeoutStartSec=2min.
total_deadline=${PROWLARR_TOTAL_DEADLINE:-90}
[[ $total_deadline =~ ^[1-9][0-9]*$ ]] || fail invalid_deadline

url=${PROWLARR_URL:-https://prowlarr.ts.diloreto.com}
url=${url%/}
[[ $url =~ ^https?://[^[:space:]/?#]+$ ]] || fail invalid_url

if [[ -n ${PROWLARR_API_KEY_FILE:-} ]]; then
  key_file=$PROWLARR_API_KEY_FILE
elif [[ -n ${CREDENTIALS_DIRECTORY:-} ]]; then
  key_file=$CREDENTIALS_DIRECTORY/prowlarr_api_key
else
  key_file=/etc/docker-compose/credentials/prowlarr-api-key
fi

[[ -f $key_file && ! -L $key_file && -r $key_file ]] || fail api_key_unavailable
raw_bytes=$(wc -c <"$key_file")
non_nul_bytes=$(tr -d '\0' <"$key_file" | wc -c)
(( raw_bytes > 0 && raw_bytes == non_nul_bytes )) || fail api_key_invalid
api_key=$(cat "$key_file" 2>/dev/null) || fail api_key_invalid
# Refuse empty, multiline, non-ASCII, or curl-config-breaking characters.
[[ -n $api_key && $api_key =~ ^[!-~]+$ && $api_key != *\"* && $api_key != *\\* ]] || fail api_key_invalid

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/prowlarr-mam-keepalive.XXXXXX")
trap 'rm -rf -- "$tmp_dir"' EXIT

fetch_json() {
  local endpoint=$1 out=$2 attempt status rc remaining attempt_timeout
  for attempt in 1 2 3; do
    remaining=$(( total_deadline - SECONDS ))
    if (( remaining <= 0 )); then
      printf 'deadline_exceeded'
      return 1
    fi
    attempt_timeout=$(( remaining < 30 ? remaining : 30 ))
    rc=0
    status=$(
      printf 'header = "X-Api-Key: %s"\nheader = "Accept: application/json"\n' "$api_key" |
        curl --silent --show-error --globoff --noproxy '*' --proto '=http,https' \
          --max-redirs 0 --max-time "$attempt_timeout" --max-filesize 2097152 \
          --config - --output "$out" --write-out '%{http_code}' \
          -- "$endpoint" 2>/dev/null
    ) || rc=$?
    if (( rc == 63 )); then
      printf 'response_too_large'
      return 1
    fi
    if (( rc == 0 )) && [[ $status == 200 ]]; then
      if (( $(wc -c <"$out") > 2097152 )); then
        printf 'response_too_large'
        return 1
      fi
      if [[ ! -s $out ]] || ! jq empty "$out" >/dev/null 2>&1; then
        printf 'invalid_json'
        return 1
      fi
      return 0
    fi
    if (( SECONDS >= total_deadline )); then
      printf 'deadline_exceeded'
      return 1
    fi
    if (( attempt < 3 )) && { (( rc != 0 )) || [[ $status =~ ^(502|503|504)$ ]]; }; then
      remaining=$(( total_deadline - SECONDS ))
      if (( remaining <= attempt )); then
        printf 'deadline_exceeded'
        return 1
      fi
      sleep "$attempt"
      continue
    fi
    if (( rc != 0 )); then
      printf 'transport_error'
    else
      printf 'http_%s' "$status"
    fi
    return 1
  done
}

indexers_out=$tmp_dir/indexers.json
if ! err=$(fetch_json "$url/api/v1/indexer" "$indexers_out"); then
  fail "$err"
fi

jq -e 'type == "array"' "$indexers_out" >/dev/null 2>&1 || fail invalid_indexer_list
ids_raw=$(
  jq -r '.[] | select(type == "object" and .implementation == "MyAnonamouse" and .enable == true and (.id | type == "number" and . > 0 and . <= 9007199254740991 and floor == .)) | .id | floor | tostring' "$indexers_out"
) || fail invalid_indexer_list
mam_ids=()
if [[ -n $ids_raw ]]; then
  while IFS= read -r id; do
    if [[ $id =~ ^[0-9]+$ ]]; then
      mam_ids+=("$id")
    fi
  done <<<"$ids_raw"
fi

if (( ${#mam_ids[@]} == 0 )); then
  printf 'prowlarr_mam_keepalive=skipped reason=no_enabled_indexer\n'
  exit 0
fi

failures=()
for id in "${mam_ids[@]}"; do
  search_out=$tmp_dir/search-$id.json
  if ! err=$(fetch_json "$url/api/v1/search?indexerIds=$id&type=search&limit=1" "$search_out"); then
    failures+=("$err indexer=$id")
    if [[ $err == deadline_exceeded ]]; then
      break
    fi
  elif ! jq -e 'type == "array" and length > 0' "$search_out" >/dev/null 2>&1; then
    failures+=("empty_search_result indexer=$id")
  fi
done

if (( ${#failures[@]} > 0 )); then
  printf -v joined '%s; ' "${failures[@]}"
  fail "${joined%'; '}"
fi

printf 'prowlarr_mam_keepalive=ok indexers=%d\n' "${#mam_ids[@]}"
