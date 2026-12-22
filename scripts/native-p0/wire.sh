#!/usr/bin/env bash
# Bootstrap only the isolated gateway network namespace, never the node network.
set -euo pipefail
[[ $(hostname -s) =~ ^sbx-p0-[12]$ && $EUID == 0 ]]
prefix=p0
table=sbxlab
upstream=''
if [[ ${1:-} == --providers ]]; then
    [[ $# == 5 && $3 == --p1 && $2 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(,([0-9]{1,3}\.){3}[0-9]{1,3})*$ ]]
    upstream=$2
    shift 2
fi
if [[ ${1:-} == --p1 ]]; then
    [[ $2 =~ ^[0-9a-f]{32}$ && $# == 3 ]]
    prefix=p1
    table=sbxp1
    namespace="sbx-p1-$2"
    shift 2
fi
for slot in "$@"; do
    [[ "$slot" == a || "$slot" == b ]]
    id=$(k3s crictl pods --state Ready --name '^edge$' --namespace "^${namespace:-sbx-p0-$slot}$" -q)
    [[ "$id" =~ ^[[:xdigit:]]{64}$ ]]
    pid=$(k3s crictl inspectp "$id" |python3 -c 'import json,sys;print(json.load(sys.stdin)["info"]["pid"])')
    [[ $pid =~ ^[0-9]+$ && $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/1/ns/net)" ]]
    net() { nsenter --net="/proc/$pid/ns/net" -- "$@"; }
    net ip link show sbx0 >/dev/null
    net sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0 net.ipv6.conf.sbx0.disable_ipv6=1
    if [[ $prefix == p1 ]]; then
        # Independently deny outbound connections on the gateway's pod NIC.
        # Atomically replace the private table, including on interrupted enrollment.
        net nft -f - <<'NFT'
add table inet p1
delete table inet p1
table inet p1 {
 chain output {
  type filter hook output priority -200; policy drop;
  oifname "sbx0" ip saddr 172.29.0.1 ip daddr 172.29.0.2 tcp sport 9443 accept
 }
 chain forward {
  type filter hook forward priority -200; policy drop;
 }
}
NFT
        if [[ -n $upstream ]]; then
            net nft "add rule inet p1 output oifname eth0 ip daddr { $upstream } tcp dport 443 accept"
        fi
    fi
    net ip addr replace 172.29.0.1/30 dev sbx0
    [[ $(net sysctl -n net.ipv4.ip_forward) == 0 ]]
    net ip -br addr show sbx0
    # Check the QEMU processes on this node are using genuine KVM vCPUs.
    for qemu in $(pgrep -x qemu-kvm); do
        [[ -n $(find "/proc/$qemu/fd" -lname "anon_inode:kvm-vcpu:*" -print -quit) ]]
    done
    [[ $(pgrep -cx qemu-kvm) -ge 1 ]]
    [[ $(ip -o link show master "$prefix$slot" | wc -l) == 2 ]]
    [[ -z $(ip -o addr show dev "$prefix$slot") ]]
done
nft list chain bridge "$table" isolated |tail -7
