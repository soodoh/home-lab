#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
contracts_dir="$repo_root/infrastructure/policy/contracts"

cd "$repo_root"
conftest verify --strict --policy "$contracts_dir"

work=$(mktemp -d "${TMPDIR:-/tmp}/home-lab-contracts.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

jq -n \
  --rawfile omada_pem services/data/traefik-tailnet/omada.pem \
  --rawfile borgmatic_config ansible/roles/borgmatic_backup/templates/config.yaml.j2 \
  '{require_full_bundle: true, omada_pem: $omada_pem, borgmatic_config: $borgmatic_config}' >"$work/text.json"

conftest test --strict --combine \
  --policy "$contracts_dir" \
  --data "$work/text.json" \
  docker-compose.yml \
  services/*.yml \
  services/data/traefik/traefik.yml \
  services/data/traefik/routes.yml \
  services/data/traefik-tailnet/traefik.yml \
  services/data/traefik-tailnet/routes.yml \
  services/data/gost/tailscale-control.yml \
  services/data/wolf/security.json \
  infrastructure/tofu/omada/desired.json \
  infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json \
  ansible/inventory/host_vars/docker-host.yml \
  secrets/production.sops.yaml
