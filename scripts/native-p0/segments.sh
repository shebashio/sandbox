#!/usr/bin/env bash
# Run only in the two dedicated nodes, before attaching any VM.
set -euo pipefail
[[ $(hostname -s) =~ ^sbx-p0-[12]$ && $EUID == 0 ]]
if [[ ${1:-} != --network-only ]]; then
    for name in noble tools edge; do
        digest=$(k3s ctr images ls |awk -v name="localhost/sbx/$name:p0" '$1==name{print $3}')
        [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
        if ! k3s ctr images ls -q |grep -Fx "localhost/sbx/$name@$digest" >/dev/null; then
            k3s ctr images tag "localhost/sbx/$name:p0" "localhost/sbx/$name@$digest"
        fi
    done
fi
prefix=p0
table=sbxlab
if [[ ${2:-} == p1 ]]; then
    [[ ${1:-} == --network-only ]]
    prefix=p1
    table=sbxp1
fi
if [[ ${1:-} == --network-only ]] && nft list table bridge "$table" >/dev/null 2>&1; then
    for br in "${prefix}a" "${prefix}b"; do
        [[ -d /sys/class/net/$br/bridge && -z $(ip -o addr show dev "$br") ]]
    done
    nft list chain bridge "$table" isolated | grep 'counter.*drop' >/dev/null
    exit
fi
for br in "${prefix}a" "${prefix}b"; do
    ip link add "$br" type bridge
    sysctl -qw "net.ipv6.conf.$br.disable_ipv6=1"
    ip link set "$br" up
done
nft -f - <<NFT
table bridge $table {
 chain input {
  type filter hook input priority -250; policy accept;
  meta ibrname { "${prefix}a", "${prefix}b" } counter drop
 }
 chain output {
  type filter hook output priority -250; policy accept;
  meta obrname { "${prefix}a", "${prefix}b" } counter drop
 }
 chain forward {
  type filter hook forward priority -250; policy accept;
  meta ibrname { "${prefix}a", "${prefix}b" } jump isolated
 }
 chain isolated {
  ether type arp arp saddr ip 172.29.0.2 arp daddr ip 172.29.0.1 counter accept
  ether type arp arp saddr ip 172.29.0.1 arp daddr ip 172.29.0.2 counter accept
  ip saddr 172.29.0.2 ip daddr 172.29.0.1 tcp dport 9443 counter accept
  ip saddr 172.29.0.1 ip daddr 172.29.0.2 tcp sport 9443 counter accept
  counter drop
 }
}
NFT
