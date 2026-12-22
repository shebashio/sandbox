#!/bin/bash
# Runs only inside the disposable guest using signed control.
set -eu
if ! mountpoint -q /workspace; then
    mkdir -p /workspace
    mount -t ext4 -o nosuid,nodev LABEL=SBXWORK /workspace
fi
if ! id sbxworker >/dev/null 2>&1; then
    useradd -u 2001 -d /workspace -s /bin/bash sbxworker
fi
chown 2001:2001 /workspace
chmod 0700 /workspace
# runtime.py supplies the validated template in the signed script preamble.
if [ "${template:?missing template}" != base ]; then
    mkdir -p /opt/sbx
    if ! mountpoint -q /opt/sbx; then
        mount -t ext4 -o ro,noload,nodev,nosuid /dev/disk/by-id/virtio-sbx-agent /opt/sbx
    fi
    test -x "/opt/sbx/bin/$template"
    ln -sf "/opt/sbx/bin/$template" "/usr/local/bin/$template"
fi
chmod 0600 /lab/pty_guest.py
python3 - <<'PY'
import guest
from pathlib import Path
def ready():
    if not Path("/sys/class/net", guest.TAP).exists():
        return False
    try:
        guest.resolve("blocked.sbx.test", denied=True)
    except OSError:
        return False
    guest.routes(active=True)
    return True
if not Path("/sys/class/net", guest.TAP).exists():
    # A newly launched gateway has a fresh MAC and a new virtio queue.
    # Drop stale neighbour entries before attaching the authenticated TAP.
    device = guest.nic()
    guest.ip("link", "set", "dev", device, "down")
    guest.configure(device)
    guest.detached(guest.relay, ready, "authenticated link")
guest.require(ready(), "gateway not ready")
PY
systemctl stop systemd-resolved
rm -f /etc/resolv.conf
echo 'nameserver 10.0.2.2' >/etc/resolv.conf
chmod 644 /etc/resolv.conf
runuser -u sbxworker -- test -r /etc/resolv.conf
if mountpoint -q /mnt/p0; then umount /mnt/p0; fi
echo workspace-ready
