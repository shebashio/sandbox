#!/usr/bin/env bash
set -euo pipefail
cd "$HOME/sbx-native-p0"
node() {
  local n=$1; shift
  [[ $n == 1 || $n == 2 ]] || return 1
  ssh -i client -p "5280$n" -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$PWD/known" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 ubuntu@127.0.0.1 "$@"
}

for n in 1 2; do
    node "$n" "test \"\$(hostname -s)\" = sbx-p0-$n && test -c /dev/kvm && sudo nft list chain bridge sbxlab isolated |tail -3" </dev/null
done
node 1 'sudo bash -se' <<'NODE'
test "$(hostname -s)" = sbx-p0-1
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
k3s kubectl get ns kube-system -o jsonpath='{.metadata.uid}{"\n"}'
k3s kubectl get nodes -o 'custom-columns=NODE:.metadata.name,VERSION:.status.nodeInfo.kubeletVersion,KVM:.status.allocatable.devices\.kubevirt\.io/kvm'
k3s kubectl get kv -A
k3s kubectl -n kube-system get ds kube-multus-ds
k3s kubectl get vmi -A
NODE
