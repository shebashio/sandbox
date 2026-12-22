"""Offline signed payload and resume tests. Never invoke setup, S4 or a real mount."""
import base64
import contextlib
import io
import re
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SETUP = (HERE / "hibernate-setup.sh").read_text()
SAVE = (HERE / "hibernate-save.sh").read_text()
FINISH = (HERE / "hibernate-finish.sh").read_text()
UUID = "12345678-1234-1234-1234-123456789012"


def shell(script, cwd, interpreter="bash"):
    return subprocess.run([interpreter, "-s"], input=script, cwd=cwd,
                          capture_output=True, text=True, timeout=5)


class HibernateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        # Run only the generators with an artificial module dependency graph.
        for name in ("modules", "dev", "sys/power", "sys/class/block/vda1"):
            (self.root / name).mkdir(parents=True)
        for name in ("common.ko", "virtio_pci.ko.zst", "virtio_blk.ko.zst"):
            (self.root / name).touch()
        functions = SETUP[SETUP.index("copy_drivers()"):SETUP.index("build_initramfs()")]
        functions += SETUP[SETUP.index("install_check()"):SETUP.index("setup() {")]
        result = shell("set -euo pipefail\n" + functions + """
state=$PWD tree=$PWD device=vda1 offset=42 uuid=""" + UUID + """
modprobe() {
    echo 'builtin virtio'
    echo "insmod $PWD/common.ko"
    echo "insmod $PWD/$2.ko.zst"
}
write_init
install_check
""", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.init = (self.root / "init").read_text()
        self.check = (self.root / "check").read_text()

    def test_console_packet_and_syntax(self):
        for payload in (SETUP, SAVE, FINISH):
            self.assertLess(len(base64.b64encode(payload.encode())) + 1024, 62000)
        for payload in (SETUP, SAVE, FINISH, self.check, self.init):
            subprocess.run(["bash", "-n"], input=payload, text=True, check=True)
        subprocess.run(["dash", "-n"], input=self.init, text=True, check=True)

    def test_only_resume_can_boot(self):
        grub = SETUP.split("<<'GRUB'\n")[1].split("\nGRUB")[0]
        self.assertEqual(grub.count("if linux "), 1)
        self.assertIn("root=0:0 rootfstype=none ro rdinit=/init init=/no-fallback panic=0", grub)
        self.assertIn("if initrd $prefix/sbx-hibernate/initrd; then\n        boot", grub)
        self.assertTrue(grub.endswith("\nhalt"))
        self.assertNotRegex(grub, "menuentry|configfile|save_env|load_env|initrd.img")
        self.assertNotRegex(self.init, r"switch_root|pivot_root|fsck|/sbin/init|/bin/sh")
        self.assertEqual(re.findall(r"^mount .*", self.init, re.M), [
            "mount -in -t proc proc /proc", "mount -in -t sysfs sysfs /sys",
            "mount -in -t devtmpfs devtmpfs /dev"])
        self.assertEqual(re.findall(r"^insmod .*", self.init, re.M), [
            "insmod /modules/common.ko", "insmod /modules/virtio_pci.ko.zst",
            "insmod /modules/virtio_blk.ko.zst"])
        self.assertLess(SETUP.index('cp -a "$grub"'), SETUP.index('mv -T'))
        self.assertLess(SETUP.index('grub-script-check'), SETUP.index('mv -T'))
        self.assertIn('chattr +i "$grub"', SETUP)

    def resume(self, uuid=UUID, present=True):
        # No real utilities in PATH. All device and sysfs paths are relative.
        if present:
            (self.root / "dev/vda1").touch()
        (self.root / "sys/class/block/vda1/dev").write_text("252:1\n")
        init = (self.init.replace("PATH=/bin", "PATH=/nonexistent")
                .replace("/dev/$device", "./dev/$device").replace("/sys/", "./sys/")
                .replace("! -b", "! -f"))
        return shell("mount() { :; }\ninsmod() { :; }\nsleep() { :; }\n"
                     f"blkid() {{ echo {uuid}; }}\n" + init, self.root, "dash")

    def test_even_successful_sysfs_write_cannot_fall_through(self):
        result = self.resume()
        self.assertEqual(result.returncode, 1)
        self.assertIn("S4 restore failed", result.stderr)
        power = self.root / "sys/power"
        self.assertEqual((power / "resume_offset").read_text(), "42\n")
        self.assertEqual((power / "resume").read_text(), "252:1\n")
        self.assertLess(self.init.index("> /sys/power/resume_offset"),
                        self.init.index("> /sys/power/resume\n"))

    def test_no_resume_for_absent_or_wrong_device(self):
        for result in (self.resume(present=False), self.resume(uuid="other")):
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list((self.root / "sys/power").iterdir()))

    def test_offset_write_failure_blocks_restore(self):
        (self.root / "sys/power/resume_offset").mkdir()
        self.assertNotEqual(self.resume().returncode, 0)
        self.assertFalse((self.root / "sys/power/resume").exists())

    def test_only_pinned_swap_header_is_accepted(self):
        swap, device = self.root / "swap", self.root / "device"
        page = bytearray(4096)
        page[1036:1052] = bytes(range(16))
        page[-10:] = b"SWAPSPACE2"
        swap.write_bytes(page)
        page[4000] = 1  # The kernel can change image metadata between saves.
        device.write_bytes(bytes(4096) + page)
        with contextlib.redirect_stdout(io.StringIO()), \
                patch.object(sys, "argv", ["offset", str(swap), str(device)]), \
                patch("fcntl.ioctl", return_value=struct.pack("i", 1)) as fibmap:
            self.assertEqual(runpy.run_path(str(self.root / "offset"))["block"], 1)
            for block in (-1, 0, 2):
                fibmap.return_value = struct.pack("i", block)
                with self.assertRaises(SystemExit):
                    runpy.run_path(str(self.root / "offset"))
            fibmap.return_value = struct.pack("i", 1)
            for index in (1036, 4095):
                damaged = page.copy()
                damaged[index] ^= 1
                device.write_bytes(bytes(4096) + damaged)
                with self.assertRaises(SystemExit):
                    runpy.run_path(str(self.root / "offset"))

    def test_save_rechecks_identity_before_trigger(self):
        # Evaluate the actual check against local files with controlled tool output.
        check = (self.check.replace("cd /.sbx-hibernate", ":")
                 .replace("/proc/", "./proc/").replace("/sys/power/", "./sys/power/"))
        (self.root / "proc/sys/kernel/random").mkdir(parents=True)
        (self.root / "proc/sys/kernel/random/boot_id").write_text("original\n")
        (self.root / "identity").write_text("original kernel 252:1 42 inode\n")
        (self.root / "proc/swaps").write_text("Filename Type\n/.sbx-hibernate/swap file\n")
        power = self.root / "sys/power"
        for name, value in (("resume_offset", "42"), ("resume", "0:0"),
                            ("state", "freeze disk"), ("disk", "[shutdown]")):
            (power / name).write_text(value + "\n")
        script = """
sha256sum() { test ! -e damaged; }
uname() { echo kernel; }
findmnt() { echo 252:1; }
stat() { echo inode; }
lsattr() { echo '----i---- /boot/grub/grub.cfg'; }
python3() { echo 42; }
""" + check
        for target in ("0:0", "252:1"):
            (power / "resume").write_text(target)
            result = shell(script, self.root)
            self.assertEqual(result.returncode, 0, result.stderr)
        for name, bad in (("sys/power/resume", "252:2"), ("sys/power/resume_offset", "1"),
                          ("proc/sys/kernel/random/boot_id", "new"), ("proc/swaps", "Filename\n"),
                          ("proc/swaps", "Filename\n/.sbx-hibernate/swap file\n/other file\n")):
            path = self.root / name
            original = path.read_text()
            path.write_text(bad)
            self.assertNotEqual(shell(script, self.root).returncode, 0, name)
            path.write_text(original)
        (self.root / "damaged").touch()
        self.assertNotEqual(shell(script, self.root).returncode, 0)

    def test_detached_save_checks_before_ack_and_again_before_s4(self):
        # Capture the transient service's command instead of starting a service.
        script = SAVE[SAVE.index("/.sbx-hibernate/check"):]
        script = (script.replace("/.sbx-hibernate/check", "verify")
                  .replace("/.sbx-hibernate/resumed", "resumed")
                  .replace("/proc/sys/kernel/random/boot_id", "boot_id")
                  .replace("/sys/power/", "./sys/power/"))
        stubs = """
set -eu
verify() { test -f ready; }
systemd-run() { echo "${!#}" > worker; }
"""
        (self.root / "boot_id").write_text("original\n")
        ready, worker = self.root / "ready", self.root / "worker"
        self.assertNotEqual(shell(stubs + script, self.root).returncode, 0)
        self.assertFalse(worker.exists())
        ready.touch()
        result = shell(stubs + script, self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "hibernate-armed original\n")
        command = stubs + """
sleep() { test "$1" = 2; }
sync() { test "$(cat sys/power/disk)" = shutdown; }
""" + worker.read_text()
        power = self.root / "sys/power"
        ready.unlink()
        self.assertNotEqual(shell(command, self.root).returncode, 0)
        self.assertFalse(list(power.iterdir()))
        ready.touch()
        self.assertEqual(shell(command, self.root).returncode, 0)
        self.assertEqual((power / "state").read_text(), "disk\n")
        self.assertEqual((self.root / "resumed").read_text(), "original\n")

    def test_existing_setup_never_reformats(self):
        # Isolate the retry branch. Leaving it for provisioning is a failure.
        branch = SETUP[SETUP.index("    if [[ -e $state"):SETUP.rindex("    target=$(<")]
        script = """
set -eu
state=$PWD boot_id=original
fail() { exit 1; }
stat() { echo 0:700; }
retry() {
""" + branch + """
    exit 2
}
retry
"""
        swap = self.root / "swap"
        swap.write_text("preserve")
        self.assertEqual(shell(script, self.root).returncode, 1)
        (self.root / "manifest").touch()
        (self.root / "check").write_text("#!/bin/sh\ntest -f valid\n")
        self.assertEqual(shell(script, self.root).returncode, 1)
        (self.root / "valid").touch()
        result = shell(script, self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "hibernate-ready original\n")
        self.assertEqual(swap.read_text(), "preserve")

    def test_two_install_finish_cycles_and_failed_cleanup(self):
        # Run the boot-file transactions in a private directory. Only ordinary
        # file operations are real. No block, mount, service or power access.
        (self.root / "boot/grub").mkdir(parents=True)
        (self.root / "boot/vmlinuz-kernel").write_text("kernel")
        (self.root / "run").mkdir()
        (self.root / "proc/sys/kernel/random").mkdir(parents=True)
        (self.root / "proc/sys/kernel/random/boot_id").write_text("original\n")
        state = self.root / ".sbx-hibernate"
        grub = self.root / "boot/grub/grub.cfg"
        boot = grub.parent / "sbx-hibernate"
        grub.write_text("normal boot\n")
        stubs = """
set -eu
state=./.sbx-hibernate boot=./boot/grub/sbx-hibernate grub=./boot/grub/grub.cfg
kernel=kernel
fail() { exit 1; }
stat() { echo 0:700; }
sync() { :; }
sleep() { :; }
chattr() { echo "$1" > flag; }
grub-script-check() { test -s "$1"; }
build_initramfs() { echo archive > "$boot/initrd"; }
swapoff() {
    test "$1" = ./.sbx-hibernate/swap || exit 1
    test ! -f busy || exit 1
    echo Filename > proc/swaps
}
mv() {
    test "$1" = -T && test "$3" = ./boot/grub/grub.cfg || exit 1
    test ! -f blocked || return 1
    command mv "$2" "$3"
}
sha256sum() {
    if test "$1" = --check; then cmp "$3" "$grub"; else cat "$1"; fi
}
"""
        install = SETUP[SETUP.index("install_boot()"):SETUP.index("install_check()")]
        install = stubs + install.replace('"/boot/vmlinuz-', '"./boot/vmlinuz-') + "\ninstall_boot\n"
        finish = FINISH[FINISH.index("boot_id=$(<"):]
        finish = stubs + (finish.replace("/proc/", "./proc/")
                          .replace("/sys/power/", "./sys/power/")
                          .replace("receipt=/run/", "receipt=./run/")
                          .replace("sync -f /\n", "sync -f .\n"))
        for _ in range(2):
            state.mkdir()
            boot.mkdir()
            for name in ("swap", "drivers", "identity", "manifest", "offset"):
                (state / name).touch()
            (state / "mode").write_text("platform\n")
            (state / "check").write_text('#!/bin/sh\ntest "$1" = finish && test ! -f changed\n')
            (state / "check").chmod(0o700)
            (self.root / "proc/swaps").write_text("Filename\n/.sbx-hibernate/swap\n")
            (self.root / "sys/power/resume_offset").write_text("42\n")
            result = shell(install, self.root)
            self.assertEqual(result.returncode, 0, result.stderr)
            override = grub.read_text()
            self.assertIn("rdinit=/init", override)
            self.assertEqual((boot / "grub.cfg.original").read_text(), "normal boot\n")
            (state / "resumed").write_text("other\n")
            self.assertNotEqual(shell(finish, self.root).returncode, 0)
            (state / "resumed").write_text("original\n")
            for fault in ("changed", "busy", "blocked"):
                (self.root / fault).touch()
                self.assertNotEqual(shell(finish, self.root).returncode, 0)
                self.assertEqual(grub.read_text(), override)
                self.assertEqual((self.root / "flag").read_text(), "+i\n")
                self.assertTrue((state / "swap").exists())
                (self.root / fault).unlink()
            for _attempt in range(2):  # retry after lost acknowledgement
                result = shell(finish, self.root)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "hibernate-finished original\n")
                self.assertEqual(grub.read_text(), "normal boot\n")
                self.assertEqual((self.root / "sys/power/resume_offset").read_text(), "0\n")
                self.assertEqual((self.root / "sys/power/disk").read_text(), "platform\n")
                self.assertFalse(state.exists() or boot.exists())
