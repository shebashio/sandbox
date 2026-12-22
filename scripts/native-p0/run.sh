#!/usr/bin/env bash
# Run on workbench. All Kubernetes commands run over pinned SSH on lab node 1.
set -euo pipefail
cd "$HOME/sbx-native-p0"
node() {
  local n=$1; shift
  [[ $n == 1 || $n == 2 ]] || return 1
  ssh -i client -p "5280$n" -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$PWD/known" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 ubuntu@127.0.0.1 "$@"
}

umask 077
uid=${1:?expected lab kube-system UID}
[[ $uid =~ ^[[:xdigit:]-]{36}$ && $(hostname -s) == workbench ]]
exec 8>.run.lock
flock -n 8
for n in 1 2; do
    node "$n" "test \"\$(hostname -s)\" = sbx-p0-$n && test -c /dev/kvm && sudo nft list chain bridge sbxlab isolated |grep -q 'counter.*drop'" </dev/null
done
dir=$(node 1 'sudo mktemp -d /run/sbx-p0.XXXXXXXX' </dev/null)
[[ "$dir" =~ ^/run/sbx-p0\.[[:alnum:]]+$ ]]
tar cf - -C scripts/native-p0 . | node 1 "sudo tar xf - -C $dir"
stage() {
    node 1 "sudo env P0_UID=$uid bash -ec 'cd $dir && python3 -u matrix.py $1'" </dev/null
}
wire() {
    local n=$1
    shift
    node "$n" "sudo bash -s -- $*" <scripts/native-p0/wire.sh
}
finish() {
    stage cleanup && node 1 "sudo find $dir -xdev -depth -delete" </dev/null
}
trap finish EXIT
stage setup
wire 2 a b
stage same
wire 2 a
stage stale
wire 1 a
stage cross
trap - EXIT
finish
echo 'Native isolation matrix passed, namespace cleanup complete'
