#!/usr/bin/env bash
# Run as the unprivileged lab owner on workbench. No libvirt, sudo or host routes.
set -euo pipefail
umask 077
cd "$HOME/sbx-native-p0"
[[ "$(hostname -s)" == workbench && $EUID != 0 && -r /dev/kvm && -w /dev/kvm ]]
n=${1:?node 1 or 2}
case "$n" in
    1) mem=5120; link="server=on" ;;
    2) mem=3584; link="server=off" ;;
    *) exit 2 ;;
esac
img=noble-server-cloudimg-amd64.img
(cd base && gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS &&
    grep -E '[ *]noble-server-cloudimg-amd64.img$' SHA256SUMS | sha256sum -c -)
[[ $(awk '/MemAvailable:/{print $2}' /proc/meminfo) -gt $(((mem+4096)*1024)) ]]
[[ ! -e client ]] || [[ -s client.pub ]]
if [[ ! -e client ]]; then ssh-keygen -q -t ed25519 -N '' -f client; fi
if [[ ! -e node$n ]]; then
    mkdir node"$n"
    cd node"$n"
    qemu-img create -q -f qcow2 -F qcow2 -b "../base/$img" disk 36G
    echo "instance-id: sbx-p0-$n" >meta-data
    cat >user-data <<CLOUD
#cloud-config
hostname: sbx-p0-$n
ssh_authorized_keys:
  - $(cat ../client.pub)
ssh_pwauth: false
disable_root: true
CLOUD
    cat >network-config <<NET
version: 2
ethernets:
  uplink:
    match:
      macaddress: "52:54:00:ef:10:0$n"
    set-name: uplink
    dhcp4: true
    dhcp6: false
  lab:
    match:
      macaddress: "52:54:00:ef:20:0$n"
    set-name: lab
    addresses: [10.73.0.$n/24]
NET
    genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data network-config
    cd ..
fi
cd node"$n"
[[ ! -f pid || ! -d /proc/$(cat pid) ]]
exec systemd-run --user --unit="sbx-p0-node$n" --collect --working-directory="$PWD" \
  --property=LimitCORE=0 --property=MemoryMax="$((mem+768))M" --property=MemorySwapMax=0 \
  --property=Nice=10 --property=CPUQuota=350% qemu-system-x86_64 -name "sbx-p0-$n" -machine q35,accel=kvm -cpu host -smp 4 -m "$mem" \
  -nodefaults -display none -monitor none -pidfile pid -serial file:console \
  -drive file=disk,if=virtio,format=qcow2,discard=unmap -drive file=seed.iso,if=virtio,format=raw,readonly=on \
  -netdev user,id=up,hostfwd=tcp:127.0.0.1:5280"$n"-:22 -device virtio-net-pci,netdev=up,mac=52:54:00:ef:10:0"$n" \
  -netdev "stream,id=lab,$link,addr.type=unix,addr.path=$HOME/sbx-native-p0/lan.sock" \
  -device virtio-net-pci,netdev=lab,mac=52:54:00:ef:20:0"$n" \
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny
