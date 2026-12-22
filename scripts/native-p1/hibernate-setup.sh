#!/bin/bash
# Standalone signed console job immediately before save. Dedicated Noble guest
# with trusted GRUB, exclusive host-encrypted disks and fixed hardware. Never
# mount or modify a suspended disk. Only finish may re-enable normal boot.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
state=/.sbx-hibernate
swap=$state/swap
grub=/boot/grub/grub.cfg
boot=/boot/grub/sbx-hibernate
kernel=$(uname -r)

fail() { echo "hibernate setup: $*" >&2; exit 1; }

# Use the actual partition, not the disk containing its partition table.
vda_device() {
    local number name
    number=$(findmnt -nro MAJ:MIN -T "$1")
    name=$(basename "$(readlink -e "/sys/dev/block/$number")")
    [[ $name =~ ^vda([1-9][0-9]*)?$ && -b /dev/$name &&
       /dev/$name -ef /dev/block/$number ]] || fail "unexpected device for $1"
    [[ $(findmnt -nro FSTYPE -T "$1") == ext4 ]] || fail "expected ext4 on $1"
    echo "$name"
}

# Copy just the runtime linker, shared libraries and programs used by PID 1.
# No distro init, filesystem repair, recovery shell or root pivot in this archive.
copy_program() {
    local binary library
    binary=$(command -v "$1")
    cp -L "$binary" "$tree/bin/$1"
    ldd "$binary" | awk '/=> \// {print $3} $1 ~ /^\// {print $1}' |
        while read -r library; do
            cp -L --parents "$library" "$tree"
        done
}

copy_drivers() {
    local driver kind path options name
    # kmod gives dependency order, including compressed modules. A built-in
    # driver needs no insmod. Never interpret modprobe output as shell code.
    for driver in virtio_pci virtio_blk; do
        modprobe --show-depends "$driver"
    done > "$state/drivers"
    while read -r kind path options; do
        [[ $kind != builtin ]] || continue
        [[ $kind == insmod && $path == /* && -z $options && -f $path ]] ||
            fail "unknown driver dependency"
        name=${path##*/}
        [[ $name =~ ^[a-zA-Z0-9_.-]+$ ]] || fail "invalid driver name"
        [[ ! -e $tree/modules/$name ]] || continue
        cp "$path" "$tree/modules/"
        echo "insmod /modules/$name"
    done < "$state/drivers"
}

write_init() {
    {
        echo '#!/bin/dash'
        printf 'device=%s\nuuid=%s\noffset=%s\n' "$device" "$uuid" "$offset"
        cat <<'INIT'
# Death of PID 1 panics the kernel. panic=0 keeps the failed VM fenced.
set -eu
export PATH=/bin
mount -in -t proc proc /proc
mount -in -t sysfs sysfs /sys
mount -in -t devtmpfs devtmpfs /dev
INIT
        copy_drivers
        cat <<'INIT'
tries=30
while [ ! -b "/dev/$device" ]; do
    [ "$tries" -gt 0 ] || exit 1
    tries=$((tries - 1))
    sleep 1
done
# Probe the raw superblock without mounting even read-only.
[ "$(blkid -p -s UUID -o value "/dev/$device")" = "$uuid" ] || exit 1
read -r number < "/sys/class/block/$device/dev"
printf '%s\n' "$offset" > /sys/power/resume_offset
printf '%s\n' "$number" > /sys/power/resume
# Success resumes the old kernel and never returns. Even a successful
# sysfs write can mean the image was missing, invalid or already consumed.
echo 'S4 restore failed' >&2
exit 1
INIT
    } > "$tree/init"
    chmod 0700 "$tree/init"
}

build_initramfs() {
    local tree=$state/initramfs program
    mkdir -p "$tree"/{bin,dev,sys,proc,modules}
    for program in dash mount sleep blkid insmod; do copy_program "$program"; done
    write_init
    chroot "$tree" /bin/dash -n /init
    for program in mount sleep blkid insmod; do
        chroot "$tree" "/bin/$program" --version >/dev/null
    done
    (cd "$tree" && find . -print0 | cpio --quiet -0 -o -H newc) |
        gzip -1 > "$boot/initrd"
    gzip -t "$boot/initrd"
    # Only our freshly built staging tree, never a pre-existing directory.
    rm -r --one-file-system -- "$tree"
}

install_boot() {
    # GRUB resolved its own prefix already, even with a separate /boot.
    # No recordfail/grubenv writes, recovery entries or ordinary boot path.
    cp -a "$grub" "$boot/grub.cfg.original"
    cp "/boot/vmlinuz-$kernel" "$boot/linux"
    build_initramfs
    cat > "$boot/grub.cfg" <<'GRUB'
set superusers="sbx"
if linux $prefix/sbx-hibernate/linux root=0:0 rootfstype=none ro rdinit=/init init=/no-fallback panic=0 console=ttyS0,115200; then
    if initrd $prefix/sbx-hibernate/initrd; then
        boot
    fi
fi
halt
GRUB
    grub-script-check "$boot/grub.cfg"
    cmp -s "$grub" "$boot/grub.cfg.original" || fail "GRUB configuration changed during setup"
    sync -f "$state"
    sync -f "$boot"
    mv -T "$boot/grub.cfg" "$grub"
    # In particular, unattended update-grub must not restore a cold entry.
    chattr +i "$grub"
    sync -f "$boot"
}

install_check() {
    # FIBMAP returns a filesystem block. With the checked page/block sizes
    # this is the partition-relative offset Linux expects. swapon pins it.
    cat > "$state/offset" <<'PY'
import fcntl
import os
import struct
import sys

with open(sys.argv[1], "rb", buffering=0) as swap:
    block, = struct.unpack("i", fcntl.ioctl(swap, 1, struct.pack("i", 0)))
    # Linux changes the tail of the swap header during S4. Compare the
    # persistent swap UUID and restored signature, not cached image metadata.
    uuid = os.pread(swap.fileno(), 16, 1036)
with open(sys.argv[2], "rb") as root:
    if block <= 0:
        sys.exit("invalid swap offset")
    header = os.pread(root.fileno(), 4096, block * 4096)
    if not any(uuid) or header[1036:1052] != uuid or not header.endswith(b"SWAPSPACE2"):
        sys.exit("invalid swap header or offset")
print(block)
PY
    cat > "$state/check" <<'CHECK'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd /.sbx-hibernate
fail() { echo "hibernate check: $*" >&2; exit 1; }
sha256sum --check --status manifest || fail "boot files changed"
read -r boot kernel number offset inode < identity
[[ $boot == "$(< /proc/sys/kernel/random/boot_id)" && $kernel == "$(uname -r)" &&
   $number == "$(findmnt -nro MAJ:MIN -M /)" && $inode == "$(stat -c %d:%i:%s:%u:%a:%h swap)" ]] ||
    fail "guest or swap identity changed"
[[ $(lsattr -d /boot/grub/grub.cfg) == *i*' /boot/grub/grub.cfg' ]] || fail "GRUB unlocked"
if [[ ${1:-} == finish ]]; then
    [[ $(< resumed) == "$boot" ]] || fail "no matching resume"
    # Allow retry after swapoff if anything fails before restoring GRUB.
    if [[ $(wc -l < /proc/swaps) -eq 1 ]]; then exit 0; fi
else
    [[ ! -e resumed ]] || fail "finish the previous restore before saving"
fi
awk 'NR == 2 && $1 == "/.sbx-hibernate/swap" && $2 == "file" {ok=1}
     END {exit !(ok && NR == 2)}' /proc/swaps || fail "expected one pinned swapfile"
[[ $(python3 -I offset swap "/dev/block/$number") == "$offset" &&
   $(< /sys/power/resume_offset) == "$offset" ]] || fail "swap offset changed"
# With exactly one active swap, Linux selects it on the first save and
# can remember its device on later saves. Writing resume here would ask
# for a restore with live mounts, so only PID 1 ever writes that attribute.
target=$(< /sys/power/resume)
[[ $target == 0:0 || $target == "$number" ]] || fail "other resume device"
grep -qw disk /sys/power/state
grep -qw shutdown /sys/power/disk
if [[ -e /sys/power/pm_test ]]; then grep -Fq '[none]' /sys/power/pm_test; fi
CHECK
    chmod 0700 "$state/check"
}

setup() {
    local device uuid number offset boot_id available tool target
    [[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' && -f /etc/p0.pub &&
       -f /lab/console.py && -f $grub && ! -L $grub ]] || fail "expected signed GRUB guest"
    boot_id=$(< /proc/sys/kernel/random/boot_id)
    # A replacement QEMU process resets the epoch of kvm-clock. The
    # saved counter can otherwise hold guest timers at their pre-save
    # value until the replacement has reached the old uptime.
    local clock=/sys/devices/system/clocksource/clocksource0/current_clocksource
    echo acpi_pm > "$clock"
    [[ $(< "$clock") == acpi_pm ]] || fail "no hibernation-safe clock"
    device=$(vda_device /)
    vda_device "$grub" >/dev/null
    [[ $(stat -f -c %S /) == 4096 && $(getconf PAGESIZE) == 4096 ]] ||
        fail "expected 4 KiB blocks and pages"
    number=$(< "/sys/class/block/$device/dev")
    uuid=$(blkid -p -s UUID -o value "/dev/$device")
    [[ $uuid =~ ^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$ ]] || fail "invalid root UUID"
    if [[ -e $state || -L $state ]]; then
        [[ ! -L $state && $(stat -c %u:%a "$state") == 0:700 && -f $state/manifest ]] ||
            fail "existing or incomplete installation"
        "$state/check"
        echo "hibernate-ready $boot_id"
        return
    fi
    target=$(< /sys/power/resume)
    [[ -f /boot/vmlinuz-$kernel && ! -e $boot && ! -L $boot &&
       ( $target == 0:0 || $target == "$number" ) && $(< /sys/power/resume_offset) == 0 &&
       $(wc -l < /proc/swaps) -eq 1 ]] || fail "unexpected boot or swap configuration"
    grep -qw disk /sys/power/state || fail "kernel hibernation unavailable"
    grep -qw shutdown /sys/power/disk || fail "S4 shutdown unavailable"
    for tool in grub-script-check chattr lsattr fallocate mkswap swapon swapoff modprobe insmod \
                dash mount ldd chroot cpio gzip python3 sha256sum; do
        command -v "$tool" >/dev/null || fail "missing guest tool: $tool"
    done
    grub-script-check "$grub"
    [[ $(< /sys/power/disk) =~ \[([a-z_]+)\] ]] || fail "unknown S4 mode"
    local original_mode=${BASH_REMATCH[1]}
    # Either RAM size gets 1280 MiB, with 64 MiB for staging and 512 MiB left.
    available=$(df -BM --output=avail / | tail -1)
    (( ${available%M} >= 1856 )) || fail "insufficient root space"
    # Exclusive creation. Never reformat, unlink or swapoff an existing file.
    mkdir -m 0700 "$state" "$boot"
    echo "$original_mode" > "$state/mode"
    install_check
    fallocate -l 1280MiB "$swap"
    chmod 0600 "$swap"
    mkswap "$swap" >/dev/null
    swapon "$swap"
    sync -f "$swap"
    offset=$(python3 -I "$state/offset" "$swap" "/dev/$device")
    printf '%s\n' "$offset" > /sys/power/resume_offset
    printf '%s %s %s %s %s\n' "$boot_id" "$kernel" "$number" "$offset" \
        "$(stat -c %d:%i:%s:%u:%a:%h "$swap")" > "$state/identity"
    install_boot
    sha256sum "$state"/{check,identity,offset,mode} "$boot"/{linux,initrd,grub.cfg.original} \
        "$grub" > "$state/manifest.new"
    mv -T "$state/manifest.new" "$state/manifest"
    "$state/check"
    sync -f "$state"
    echo "hibernate-ready $boot_id"
}

setup
