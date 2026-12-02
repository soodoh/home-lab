#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
contracts_dir="$repo_root/infrastructure/policy/contracts"

cd "$repo_root"
conftest verify --strict --policy "$contracts_dir"

conftest test --strict --combine \
  --policy "$contracts_dir" \
  docker-compose.yml \
  komodo/compose.yml \
  services/*.yml \
  services/data/traefik/traefik.yml \
  services/data/traefik/routes.yml \
  services/data/traefik-tailnet/traefik.yml \
  services/data/traefik-tailnet/routes.yml \
  services/credentials.json \
  services/data/wolf/security.json \
  ansible/inventory/host_vars/docker-host.yml \
  infrastructure/tofu/authentik/desired.json \
  infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json \
  infrastructure/tofu/authentik/*.sops.json \
  secrets/*.sops.yaml
