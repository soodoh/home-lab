#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
policy="$root/../../scripts/inspect-tofu-plan"
fixtures="$root/fixtures"

conftest verify --strict --policy "$root/rego"

expect_rejection() {
  local fixture=$1
  if python3 "$policy" --json "$fixtures/$fixture.json" >/dev/null 2>&1; then
    echo "expected policy rejection for $fixture" >&2
    exit 1
  fi
}

python3 "$policy" --json "$fixtures/noop.json"
python3 "$policy" --json "$fixtures/protection-enable.json"
expect_rejection tailscale-acl-update
python3 "$policy" --json "$fixtures/tailscale-acl-update.json" \
  --allow-change-file "$root/allow/tailscale.txt"
expect_rejection aws-s3-lifecycle-update
python3 "$policy" --json "$fixtures/aws-s3-lifecycle-update.json" \
  --allow-change-file "$root/allow/aws-foundation.txt"
expect_rejection import
import_allow=$(mktemp)
trap 'rm -f "$import_allow"' EXIT
printf 'example.imported\n' >"$import_allow"
python3 "$policy" --json "$fixtures/import.json" --allow-change-file "$import_allow"
rm -f "$import_allow"
trap - EXIT
for fixture in delete replace protection-disable ct-create ct-recreate root-disk-size-change network-device-change boot-order-change vm-lifecycle-change; do
  expect_rejection "$fixture"
done
python3 "$root/test-inspect-cli.py"

echo "plan policy fixtures passed"
