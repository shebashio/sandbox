#!/usr/bin/env bash
# Bootstrap only. Use the vendor assets already downloaded into the private lab.
set -euo pipefail
cd "$HOME/sbx-native-p0"
node() {
  local n=$1; shift
  [[ $n == 1 || $n == 2 ]] || return 1
  ssh -i client -p "5280$n" -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$PWD/known" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 ubuntu@127.0.0.1 "$@"
}

(
    cd assets
    sha256sum -c - <<'SUMS'
ad36ebf8aab206c538e1746e9ac295cb7ac473489dc27b99a6225a17915e9bf2  operator.yaml
43106136dbce3312bdbfdeae612aacafc6c12da518d233f90645b4685d84a2af  cr.yaml
a46a344917e7131c5bdebcc186804b16127b9b6606525e39beacfbb9e326e737  virtctl
801f63ecb8891a24a48116570b843dfdae6472478cf943f57bb620c2f8399a43  multus.yml
SUMS
)
tar cf - -C assets operator.yaml cr.yaml virtctl multus.yml |node 1 'tar xf -'
node 1 'sudo bash -se' <<'NODE'
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
[[ $(hostname -s) == sbx-p0-1 ]]
k() { k3s kubectl "$@"; }
[[ $(k get nodes -o name |sort |xargs) == 'node/sbx-p0-1 node/sbx-p0-2' ]]
[[ -z $(k get ns kubevirt --ignore-not-found -o name) ]]
install virtctl /usr/local/bin/virtctl
sed -i '/developerConfiguration:/a\      useEmulation: false' cr.yaml
sed -e 's|ghcr.io/k8snetworkplumbingwg/multus-cni:snapshot|ghcr.io/k8snetworkplumbingwg/multus-cni@sha256:82310e48db2eddf8c2329c1199d5693dc54532c773081a319bf19290a4ce6f73|g' \
-e 's|path: /etc/cni/net.d|path: /var/lib/rancher/k3s/agent/etc/cni/net.d|g' \
-e 's|path: /opt/cni/bin|path: /var/lib/rancher/k3s/data/cni|g' \
-e '/^        - "--multus-conf-file=auto"/a\        - "--multus-kubeconfig-file-host=/var/lib/rancher/k3s/agent/etc/cni/net.d/multus.d/multus.kubeconfig"\n        - "--namespace-isolation=true"' multus.yml >multus-p0.yml
k apply --server-side -f multus-p0.yml

k rollout status -n kube-system ds/kube-multus-ds --timeout=180s
k apply --server-side -f operator.yaml
k wait --for=condition=Established crd/kubevirts.kubevirt.io --timeout=90s
k apply --server-side -f cr.yaml
k wait --for=condition=Available -n kubevirt kv/kubevirt --timeout=420s
NODE
