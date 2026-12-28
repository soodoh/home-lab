#!/bin/sh
# Restart containers that are outside the network namespace they should share.
# Docker leaves them in the old one when its owner restarts, does not retry
# them when the owner was down as they started, and Compose leaves them created
# if the owner briefly fails its startup healthcheck or an unrelated service
# fails the same run and cancels their start.
#   --check  change nothing; exit 0 if any container needs a restart, else 1
set -eu

inspect() {
  docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}|{{.State.Pid}}|{{.HostConfig.NetworkMode}}|{{.Name}}|{{.State.Error}}' "$1" 2>/dev/null || true
}

ids=$(docker ps --all --quiet)
stranded=
for id in $ids; do
  IFS='|' read -r status _ pid mode name error <<EOF
$(inspect "$id")
EOF
  case $mode in container:*) ;; *) continue ;; esac
  IFS='|' read -r owner_status owner_health owner_pid _ <<EOF
$(inspect "${mode#container:}")
EOF
  # Joining before the VPN is up could fail again or bypass its firewall.
  [ "$owner_status/$owner_health" = running/healthy ] || continue
  case $status/$error in
    running/*) [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink "/proc/$owner_pid/ns/net")" ] || continue ;;
    created/ | created/"context canceled" | created/*"cannot join network of a non running container"* | created/*"is restarting, wait until the container is running"*) ;;
    exited/*"cannot join network of a non running container"* | exited/*"is restarting, wait until the container is running"*) ;;
    *) continue ;;
  esac
  stranded="$stranded ${name#/}"
done

if [ "${1-}" = --check ]; then
  [ -n "$stranded" ]
  exit
fi
[ -n "$stranded" ] || exit 0

echo "restarting to rejoin the network namespace:$stranded"
# shellcheck disable=SC2086
docker restart $stranded

# Gluetun's port hook gives up after five minutes, so repeat it for a late rejoin.
case "$stranded " in
  *" qbittorrent "*) docker exec gluetun /bin/sh /scripts/qbittorrent_port.sh ;;
esac
