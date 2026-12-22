#!/usr/bin/env bash
# The outer shell is on workbench. All privileged commands run inside the lab VMs.
set -euo pipefail
cd "$HOME/sbx-native-p0"
node() {
  local n=$1; shift
  [[ $n == 1 || $n == 2 ]] || return 1
  ssh -i client -p "5280$n" -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$PWD/known" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 ubuntu@127.0.0.1 "$@"
}

umask 077
for n in 1 2; do
    node "$n" "test \"\$(hostname -s)\" = sbx-p0-$n && test -c /dev/kvm && test ! -e /etc/systemd/system/p0.service" </dev/null
    node "$n" 'cat >k3s && echo "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107  k3s" | sha256sum -c - && sudo install k3s /usr/local/bin/k3s' <assets/k3s
    if [[ $n == 1 ]]; then
        role="server --disable=traefik,servicelb,metrics-server,local-storage --advertise-address=10.73.0.1 --tls-san=10.73.0.1"
    else
        node 1 'sudo cat /var/lib/rancher/k3s/server/node-token' </dev/null | node 2 'sudo sh -c "umask 077; cat >/root/lab-token"'
        role="agent --server=https://10.73.0.1:6443 --token-file=/root/lab-token"
    fi
    node "$n" "sudo tee /etc/systemd/system/p0.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now p0" <<UNIT
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Type=notify
Restart=on-failure
RestartSec=5
Delegate=yes
KillMode=process
LimitNOFILE=1048576
TasksMax=infinity
ExecStart=/usr/local/bin/k3s $role --node-ip=10.73.0.$n --flannel-iface=lab --kubelet-arg=max-pods=48
[Install]
WantedBy=multi-user.target
UNIT
done
node 1 "sudo k3s kubectl get nodes -o wide" </dev/null
