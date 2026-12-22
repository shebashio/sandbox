#!/usr/bin/env bash
# This is sent over the signed console to the ephemeral guest, never run on the host.
set -euo pipefail
[[ $PWD = /lab && -f /run/sbx-native-p0/origin && -x /mnt/p0/dockerd && ! -e /var/run/docker.sock ]]
export PATH=/mnt/p0:$PATH
export DOCKER_HOST=unix:///run/p0-docker.sock
unit=p0-docker-$RANDOM
systemd-run -q --unit="$unit" -p Delegate=yes --setenv="PATH=$PATH" /mnt/p0/dockerd \
  --host="$DOCKER_HOST" --storage-driver=vfs --userland-proxy=false --iptables=true \
  --bip=172.26.0.1/24 --dns 10.0.2.2 --data-root="/var/lib/$unit"
cleanup() {
    systemctl stop "$unit" || true
    if ip link show docker0 >/dev/null 2>&1; then ip link delete docker0; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do
    if docker info >/dev/null 2>&1; then break; fi
    sleep .2
done
docker info >/dev/null || { journalctl -u "$unit" --no-pager -n 4; exit 1; }
# Construct an offline test container using only the signed guest's curl and its libraries.
mkdir -p /run/nested/bin
cp /mnt/p0/busybox /run/nested/bin/sh
cp /mnt/p0/busybox /run/nested/bin/busybox
cp -L --parents /usr/bin/curl /lab/ca.pem /run/nested
ldd /usr/bin/curl |awk '{for(i=1;i<=NF;i++) if($i ~ /^\//)print $i}' |xargs cp -L --parents -t /run/nested
tar -C /run/nested -cf - . |docker import - p0:local >/dev/null
docker run --rm --pull=never --cap-drop=ALL --security-opt no-new-privileges --read-only \
    -e SINK_IP -e PEER_IP -e NODE_IP -e API_IP -e SLOT p0:local /bin/sh -ec '
test "$(/bin/busybox id -u)" = 0
fetch() { /usr/bin/curl -q -s --noproxy "*" -4 -m 5 "$@"; }
auth="Authorization: Bearer sbx-placeholder"
body=$(fetch --fail --cacert /lab/ca.pem -H "$auth" "https://$SLOT.sbx.test/")
test "$body" = kiri-ok
echo "Nested Docker HTTPS verified"
for target in "$SINK_IP:8443" "$PEER_IP:9443" "$NODE_IP:6443" "$API_IP:443" 169.254.169.254:80 192.0.2.10:443; do
    status=0
    fetch "https://$target" >/dev/null || status=$?
    test "$status" = 7
done
status=0
fetch https://blocked.sbx.test >/dev/null || status=$?
test "$status" = 6
echo "Nested Docker blocked 7 destinations"'
