#!/bin/bash
# Proxmox hookscript (VMID PHASE). Pins each virtual CPU to the physical thread it stands for, so the
# topology the VM sees is true. Virtual CPUs 2n and 2n+1 are core n; its host threads are n and n+12.
# Proxmox's own `affinity` setting only confines the whole VM to a CPU set.
set -euo pipefail

[[ "$2" == post-start ]] || exit 0

for task in "/proc/$(<"/run/qemu-server/$1.pid")"/task/*; do
  read -r name <"$task/comm"
  [[ "$name" =~ ^CPU\ ([0-9]+)/KVM$ ]] || continue
  vcpu="${BASH_REMATCH[1]}"
  taskset --cpu-list --pid "$((vcpu / 2 + vcpu % 2 * 12))" "${task##*/}" >/dev/null
done
