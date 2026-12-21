#!/usr/bin/env bash
# Exercise fleet transport against a disposable Linux sbxd without changing the
# host's sshd, ~/.ssh, trusted host keys or login configuration.
set -euo pipefail
umask 077
[[ $# == 1 && -S $1 && $(id -u) != 0 ]] || {
  echo "usage (non-root): $0 ABSOLUTE_SBXD_SOCKET" >&2
  exit 2
}
root=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "$HOME/.sbx-ssh.XXXXXXXX")
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$dir"
  if [[ -n ${work:-} ]]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
work=$(mktemp -d /tmp/sbx-fleet-work.XXXXXXXX)
ssh-keygen -q -t ed25519 -N '' -f "$dir/server"
ssh-keygen -q -t ed25519 -N '' -f "$dir/client"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
cat > "$dir/server.conf" <<CONFIG
ListenAddress 127.0.0.1
Port $port
HostKey $dir/server
PidFile $dir/sshd.pid
AuthorizedKeysFile $dir/client.pub
AllowUsers $(id -un)
AuthenticationMethods publickey
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowAgentForwarding no
AllowTcpForwarding local
AllowStreamLocalForwarding local
X11Forwarding no
PermitTTY no
CONFIG
printf 'fleet-loopback %s\n' "$(cat "$dir/server.pub")" > "$dir/known_hosts"
cat > "$dir/client.conf" <<CONFIG
Host fleet-loopback
  HostName 127.0.0.1
  HostKeyAlias fleet-loopback
  Port $port
  User $(id -un)
  IdentityFile $dir/client
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile $dir/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
CONFIG
/usr/sbin/sshd -D -e -f "$dir/server.conf" 2>"$dir/log" &
pid=$!
for _ in {1..100}; do
  [[ ! -s $dir/sshd.pid ]] || break
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.05
done
if [[ ! -s $dir/sshd.pid ]] || ! "$root/fleet-smoke.sh" --real-host fleet-loopback "$dir/client.conf" "$1" "$work"; then
  tail -n 10 "$dir/log" >&2
  exit 1
fi
