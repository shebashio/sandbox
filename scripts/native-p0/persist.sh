#!/usr/bin/env bash
# Install on the isolated nodes only. Do not restart the cluster during setup.
set -euo pipefail
cd "$HOME/sbx-native-p0"
node() {
  local n=$1; shift
  [[ $n == 1 || $n == 2 ]] || return 1
  ssh -i client -p "5280$n" -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$PWD/known" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 ubuntu@127.0.0.1 "$@"
}

for n in 1 2; do
    node "$n" "test \"\$(hostname -s)\" = sbx-p0-$n && test -f /etc/systemd/system/p0.service && sudo install -m 0755 /dev/stdin /usr/local/sbin/p0-segments" <scripts/native-p0/segments.sh
    node "$n" 'sudo bash -se' <<'NODE'
cat >/etc/systemd/system/p0-segments.service <<'SERVICE'
[Unit]
Description=Isolated SBX test segments
Before=p0.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/p0-segments --network-only
SERVICE
mkdir -p /etc/systemd/system/p0.service.d
cat >/etc/systemd/system/p0.service.d/network.conf <<'SERVICE'
[Unit]
Requires=p0-segments.service
After=p0-segments.service
SERVICE
systemctl daemon-reload
systemd-analyze verify p0.service p0-segments.service
systemctl is-active p0.service
NODE
done
