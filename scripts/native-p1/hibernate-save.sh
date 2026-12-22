#!/bin/bash
# Standalone signed console job. Acceptance is not proof of a saved image.
# Wait for the VM to power off and require this same boot ID on reconnect.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
[[ $EUID == 0 && -f /etc/p0.pub && -f /lab/console.py ]] || exit 1
/.sbx-hibernate/check
# One outstanding request. Detach from the signed job's pipes and allow
# its RESULT to leave the UART before the freezer stops userspace.
systemd-run --quiet --collect --unit=sbx-hibernate --property=Type=exec \
    /bin/bash -euc '
        sleep 2
        /.sbx-hibernate/check
        printf "shutdown\n" > /sys/power/disk
        sync
        printf "disk\n" > /sys/power/state
        # Only the restored task continues here after a successful S4.
        umask 077
        cat /proc/sys/kernel/random/boot_id > /.sbx-hibernate/resumed
    '
echo "hibernate-armed $(< /proc/sys/kernel/random/boot_id)"
