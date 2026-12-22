#!/usr/bin/env bash
# One-time enrollment on the dedicated second KVM worker only.
# stdin is the public transfer identity verified on the operator.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(hostname -s) == sbx-p0-2 && $# == 3 ]]
[[ $1 =~ ^[0-9a-f-]{36}$ && $2 =~ ^[0-9a-f-]{36}$ && $3 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
base=/var/lib/sbx-p1
home=/var/lib/sbx-peer
cd /opt/sbx-p1
[[ ! -e $base && ! -e $home && ! -e /etc/sudoers.d/sbx-peer ]]
! getent passwd sbx-peer >/dev/null || exit 1
[[ -z $(find . \( ! -user root -o -perm /022 -o -type l \) -print -quit) ]]
[[ -r peer_worker.py && -r storage.py && -r wire.sh && -r segments.sh ]]
read -r kind key _
[[ $kind == ssh-ed25519 && $key =~ ^[a-zA-Z0-9+/=]+$ ]]
printf '%s %s\n' "$kind" "$key" | ssh-keygen -lf - >/dev/null
install -d -m 0700 "$base"
printf '{"cluster":"%s","node":"%s"}\n' "$1" "$2" > "$base/peer.json"
# Never adopt a preexisting network policy as a trusted baseline.
! nft list table bridge sbxp1 >/dev/null 2>&1 || exit 1
cat >/etc/systemd/system/sbx-peer-network.service <<'SERVICE'
[Unit]
Description=SBX isolated worker bridges
Before=k3s-agent.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash /opt/sbx-p1/segments.sh --network-only p1
[Install]
WantedBy=multi-user.target
SERVICE
chmod 0644 /etc/systemd/system/sbx-peer-network.service
systemctl daemon-reload
systemctl enable --now sbx-peer-network
nft -s list table bridge sbxp1 > "$base/firewall"
useradd --system --home-dir "$home" --no-create-home --shell /bin/sh sbx-peer
install -d -m 0755 "$home" "$home/.ssh"
cat > /opt/sbx-p1/serve-peer <<'SH'
#!/bin/sh
set -eu
cd /opt/sbx-p1
exec /usr/bin/python3 -EsB peer_worker.py
SH
chmod 0755 /opt/sbx-p1/serve-peer
echo 'sbx-peer ALL=(root) NOPASSWD: NOSETENV: /opt/sbx-p1/serve-peer ""' > "$base/sudoers"
visudo -cf "$base/sudoers"
install -m 0440 "$base/sudoers" /etc/sudoers.d/sbx-peer
printf 'from="%s",restrict,command="/usr/bin/sudo -n /opt/sbx-p1/serve-peer" %s %s\n' \
       "$3" "$kind" "$key" > "$home/.ssh/authorized_keys"
chmod 0644 "$home/.ssh/authorized_keys"
