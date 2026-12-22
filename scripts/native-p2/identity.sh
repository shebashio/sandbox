#!/usr/bin/env bash
# First boot of the disconnected workbench release only. Keep ephemeral
# private keys on this node and out of shell arguments, logs and Helm state.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(hostname -s) == sbx-p0-1 && $(findmnt -n /run -o FSTYPE) == tmpfs ]]
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
k() { k3s kubectl "$@"; }
[[ -n ${P0_UID:-} && "$(k get ns kube-system -o jsonpath='{.metadata.uid}')" == "$P0_UID" ]]
[[ ! -e /run/sbx-p2 && ! -e /opt/sbx-p2/namespace.uid ]]
[[ -z $(k get ns sbx-control --ignore-not-found -o name) ]]
systemctl is-active --quiet sbx-p1
mkdir -m 700 /run/sbx-p2
cd /run/sbx-p2
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 14 \
    -subj /CN=sbx-lab -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem
openssl x509 -in ca.pem -outform DER -out client-ca.der
for role in server client other; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=sbx-$role" -keyout "$role.key" -out "$role.csr"
    {
        echo 'basicConstraints=critical,CA:FALSE'
        echo 'keyUsage=critical,digitalSignature'
        if [[ $role == server ]]; then
            echo 'extendedKeyUsage=serverAuth'
            echo 'subjectAltName=DNS:localhost,DNS:sbx,DNS:sbx.sbx-control.svc'
        else
            echo 'extendedKeyUsage=clientAuth'
        fi
    } >"$role.ext"
    openssl x509 -req -days 7 -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
        -extfile "$role.ext" -out "$role.pem"
    openssl x509 -in "$role.pem" -outform DER -out "$role.der"
done
openssl pkcs8 -topk8 -nocrypt -in server.key -outform DER -out server-key.der
ssh-keygen -q -t ed25519 -N '' -C sbx-control -f broker-key
awk '{print "sbx-operator",$1,$2}' /etc/ssh/ssh_host_ed25519_key.pub >known_hosts
k create namespace sbx-control -o jsonpath='{.metadata.uid}' > /opt/sbx-p2/namespace.uid
k label ns sbx-control pod-security.kubernetes.io/enforce=restricted sbx-control=lab
k -n sbx-control create secret generic sbx-control-input --from-file=client-ca.der --from-file=client.der \
    --from-file=server-key.der --from-file=server.der --from-file=broker-key --from-file=known_hosts
auth=/var/lib/sbx-p1-ssh/sbxp1/.ssh/authorized_keys
[[ -f "$auth" && ! -L "$auth" && $(stat -c %u "$auth") == 0 ]]
awk '{print "restrict,command=\"/opt/sbx-p1/relay.py\"", $1, $2, "sbx-control"}' broker-key.pub >>"$auth"
# Only the test client needs its key after provisioning.
unlink ca.key
unlink broker-key
unlink server.key
unlink server-key.der
