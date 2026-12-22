#!/bin/bash
# Keep signed control across a cold retry even if the provider is offline.
set -eu
chmod 700 /lab
# Subsequent cold boots use the original verification key. Cloud-init must
# never rerun first-boot enrollment against a replacement seed.
systemctl mask serial-getty@ttyS0.service
cat >/etc/systemd/system/sbx-serial.service <<'UNIT'
[Unit]
Description=Signed SBX serial control
After=local-fs.target
[Service]
ExecStart=/usr/bin/python3 /lab/console.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable sbx-serial.service
touch /etc/cloud/cloud-init.disabled
sync -f /etc
