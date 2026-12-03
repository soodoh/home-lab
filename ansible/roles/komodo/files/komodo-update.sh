#!/usr/bin/env bash
# Update the standalone Komodo bootstrap stack from Git main outside Docker so
# komodo-core, komodo-periphery, and komodo-mongo can be recreated cleanly.
set -euo pipefail
umask 077

fail() {
  printf 'komodo_update=failed reason=%s\n' "$1" >&2
  exit 1
}

deploy_dir=${KOMODO_DEPLOY_DIR:-/srv/komodo}
project_name=${KOMODO_PROJECT_NAME:-komodo}
repo_url=${KOMODO_UPDATE_REPO_URL:-https://github.com/soodoh/home-lab.git}
branch=${KOMODO_UPDATE_BRANCH:-main}
docker_bin=${KOMODO_DOCKER_BIN:-docker}

[[ -d $deploy_dir && ! -L $deploy_dir ]] || fail deploy_dir_unavailable

work=$(mktemp -d "${TMPDIR:-/tmp}/home-lab-komodo-update.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

export GIT_TERMINAL_PROMPT=0
export DOCKER_CONFIG="$work/docker-config"
mkdir -p "$DOCKER_CONFIG"

git clone --quiet --depth=1 --single-branch --branch "$branch" --no-checkout -- "$repo_url" "$work/repo" ||
  fail git_clone_failed
git -C "$work/repo" checkout --quiet HEAD -- komodo/compose.yml komodo/resources.toml ||
  fail git_checkout_failed

sha=$(git -C "$work/repo" rev-parse --short=12 HEAD) || fail git_rev_parse_failed
staged_compose="$work/repo/komodo/compose.yml"
staged_resources="$work/repo/komodo/resources.toml"

[[ -f $staged_compose && -s $staged_compose && ! -L $staged_compose ]] || fail staged_compose_invalid
[[ -f $staged_resources && -s $staged_resources && ! -L $staged_resources ]] || fail staged_resources_invalid

compose_changed=0
resources_changed=0

if [[ ! -f $deploy_dir/compose.yml ]] || ! cmp -s "$staged_compose" "$deploy_dir/compose.yml"; then
  compose_changed=1
fi
if [[ ! -f $deploy_dir/resources.toml ]] || ! cmp -s "$staged_resources" "$deploy_dir/resources.toml"; then
  resources_changed=1
fi

if (( compose_changed == 0 && resources_changed == 0 )); then
  printf 'komodo_update=noop sha=%s\n' "$sha"
  exit 0
fi

if (( compose_changed == 1 )); then
  "$docker_bin" compose --project-name "$project_name" --project-directory "$deploy_dir" \
    -f "$staged_compose" config --quiet || fail compose_config_invalid
  "$docker_bin" compose --project-name "$project_name" --project-directory "$deploy_dir" \
    -f "$staged_compose" pull --quiet || fail compose_pull_failed
fi

install_atomic() {
  local src=$1 dest=$2 tmp
  tmp=$(mktemp "$deploy_dir/.$(basename "$dest").XXXXXX")
  cp "$src" "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$dest"
}

if (( compose_changed == 1 )); then
  install_atomic "$staged_compose" "$deploy_dir/compose.yml"
fi
if (( resources_changed == 1 )); then
  install_atomic "$staged_resources" "$deploy_dir/resources.toml"
fi

if (( compose_changed == 1 )); then
  "$docker_bin" compose --project-name "$project_name" --project-directory "$deploy_dir" \
    -f "$deploy_dir/compose.yml" up -d --no-build --pull never --remove-orphans \
    --wait --wait-timeout 180 || fail compose_up_failed
fi

if (( resources_changed == 1 )); then
  "$docker_bin" compose --project-name "$project_name" --project-directory "$deploy_dir" \
    -f "$deploy_dir/compose.yml" up -d --no-deps --no-build --pull never --force-recreate \
    --wait --wait-timeout 180 komodo-core || fail komodo_core_refresh_failed
fi

printf 'komodo_update=updated sha=%s compose_changed=%d resources_changed=%d\n' \
  "$sha" "$compose_changed" "$resources_changed"
