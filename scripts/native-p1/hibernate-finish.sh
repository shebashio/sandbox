#!/bin/bash
# Signed job only after controller verification of the original guest boot ID.
# Do not allow ordinary Stop/Start until this job acknowledges completion.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
state=/.sbx-hibernate
boot=/boot/grub/sbx-hibernate
grub=/boot/grub/grub.cfg
fail() { echo "hibernate finish: $*" >&2; exit 1; }

[[ $EUID == 0 && -f /etc/p0.pub && -f /lab/console.py && -f $grub && ! -L $grub ]] ||
    fail "expected signed GRUB guest"
boot_id=$(< /proc/sys/kernel/random/boot_id)
receipt=/run/sbx-hibernate-finished-$boot_id

# A lost reply can be retried. The receipt lives only in this kernel's /run.
if [[ ! -e $state && ! -L $state && ! -e $boot && ! -L $boot ]]; then
    sha256sum --check --status "$receipt" || fail "no matching completed restore"
    echo "hibernate-finished $boot_id"
    exit 0
fi
for dir in "$state" "$boot"; do
    [[ -d $dir && ! -L $dir && $(stat -c %u:%a "$dir") == 0:700 ]] ||
        fail "untrusted installation"
done

# The console and the S4 writer can thaw in either order.
for ((attempt=0; attempt<50; attempt++)); do
    [[ -s $state/resumed ]] && break
    sleep 0.1
done
[[ -f $state/resumed && $(< "$state/resumed") == "$boot_id" ]] || fail "resume not confirmed"
"$state/check" finish
grub-script-check "$boot/grub.cfg.original"

# A busy guest may lack enough RAM to drain swap. Keep the resume-only
# configuration and the entire installation intact if swapoff fails.
if [[ $(wc -l < /proc/swaps) -gt 1 ]]; then
    swapoff "$state/swap"
fi
[[ $(wc -l < /proc/swaps) -eq 1 ]] || fail "swap still active"
printf '0\n' > /sys/power/resume_offset
printf '%s\n' "$(< "$state/mode")" > /sys/power/disk
[[ $(< /sys/power/resume_offset) == 0 ]] || fail "resume offset still set"
sync -f "$state"

# The backup and active file are both on /boot. Never expose a missing
# grub.cfg or unlock an unverified override. Relock it on rename failure.
chattr -i "$grub"
if ! mv -T "$boot/grub.cfg.original" "$grub"; then
    chattr +i "$grub"
    fail "cannot restore GRUB"
fi
sync -f "$grub"
sha256sum "$grub" > "$receipt"

# Delete only files created by setup. Unknown contents prevent reuse.
rm -- "$boot"/{initrd,linux}
rmdir "$boot"
rm -- "$state"/{swap,drivers,mode,check,identity,manifest,offset,resumed}
rmdir "$state"
sync -f "$grub"
sync -f /
echo "hibernate-finished $boot_id"
