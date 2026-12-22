#!/usr/bin/env bash
# Run only in the dedicated nested control node on a fresh P1 installation.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(hostname -s) == sbx-p0-1 && $# == 1 && $1 =~ ^[a-f0-9-]{36}$ ]]
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
[[ $(k3s kubectl get ns kube-system -o jsonpath='{.metadata.uid}') == "$1" ]]
[[ ! -e /var/lib/sbx-p1 && ! -e /etc/systemd/system/sbx-p1.service ]]
[[ ! -e /var/lib/sbx-p1-ssh && -d /etc/systemd/system/p0.service.d ]]
cd /opt/sbx-p1
[[ -z $(find . \( ! -user root -o -perm /022 -o -type l \) -print -quit) ]]
accounts=(sbxp1)
for account in sbxp1view sbxp1test; do
    if [[ -f $account.pub ]]; then accounts+=("$account"); fi
done
for account in "${accounts[@]}"; do
    ! getent passwd "$account" >/dev/null || exit 1
    awk 'NR!=1 || $1!="ssh-ed25519" || NF<2 {exit 1} END {if (NR!=1) exit 1}' "$account.pub"
    ssh-keygen -lf "/opt/sbx-p1/$account.pub" >/dev/null
done
groupadd --system sbx-clients
for account in "${accounts[@]}"; do
    home="/var/lib/sbx-p1-ssh/$account"
    useradd --system --gid sbx-clients --home-dir "$home" --no-create-home --shell /bin/sh "$account"
    install -d -m 0755 "$home" "$home/.ssh"
    awk '{print "restrict,command=\"/opt/sbx-p1/relay.py\"", $1, $2}' "$account.pub" >"$home/.ssh/authorized_keys"
    chmod 0644 "$home/.ssh/authorized_keys"
done
chmod 0755 /var/lib/sbx-p1-ssh /opt/sbx-p1 /opt/sbx-p1/relay.py /opt/sbx-p1/segments.sh
install -d -m 0700 /var/lib/sbx-p1
cat >/etc/systemd/system/sbx-p1-network.service <<'SERVICE'
[Unit]
Description=Isolated SBX workspace bridges
Before=p0.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/sbx-p1/segments.sh --network-only p1
SERVICE
cat > /etc/systemd/system/p0.service.d/p1.conf <<'SERVICE'
[Unit]
Requires=sbx-p1-network.service
After=sbx-p1-network.service
SERVICE
cat > /etc/systemd/system/sbx-p1.service <<SERVICE
[Unit]
Description=Dedicated SBX lab operator
Requires=p0.service sbx-p1-network.service
After=p0.service sbx-p1-network.service
[Service]
WorkingDirectory=/opt/sbx-p1
Environment=P0_UID=$1
Environment=KUBECONFIG=/etc/rancher/k3s/k3s.yaml
Environment=PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 -u broker.py
RuntimeDirectory=sbx-p1
RuntimeDirectoryMode=0755
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
LimitCORE=0
TasksMax=192
Restart=on-failure
RestartSec=4
[Install]
WantedBy=multi-user.target
SERVICE
chmod 0644 /etc/systemd/system/sbx-p1*.service /etc/systemd/system/p0.service.d/p1.conf
systemctl daemon-reload
systemctl start sbx-p1-network
nft -s list table bridge sbxp1 > /var/lib/sbx-p1/firewall
systemd-analyze verify sbx-p1.service
systemctl enable --now sbx-p1
