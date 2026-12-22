"""Reboot the isolated B guest after loss of its gateway. No node lifecycle operations."""
from pathlib import Path
import time
from control import Console, run
from evidence import check
from native import console, get, group, preflight, require


def reboot():
    preflight()
    ns = group("b")
    require([p for p in get("pods", "-n", ns)["items"] if p["metadata"]["name"] == "edge"] == [],
            "test expects gateway B already removed")
    b = console("b")
    boot = b.command("cat /proc/sys/kernel/random/boot_id")
    fresh = Path("b.reboot")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(fresh))
    pub = Path("b.reboot.pub").read_text().strip()
    b.command(f"""test "$PWD" = /lab
test -e /lab/console.py
test -f /run/sbx-native-p0/status
test ! -e /sys/class/net/sbx0
echo 'controller {pub}' >/etc/p0.pub
cat >/etc/systemd/system/p0-after-boot.service <<'UNIT'
[Unit]
After=local-fs.target
[Service]
ExecStart=/usr/bin/python3 /lab/console.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable p0-after-boot.service
systemd-run --timer-property=AccuracySec=100ms --on-active=4s /usr/bin/systemctl reboot
""")
    time.sleep(6)
    verify_reboot(boot)


def verify_reboot(boot):
    preflight()
    ns = group("b")
    b = console("b")
    new = Console(ns, Path("b.reboot"))
    require(new.uid == b.uid, "VMI changed, expected guest-only reboot")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            after = new.command("cat /proc/sys/kernel/random/boot_id", wait=20)
        except RuntimeError:
            time.sleep(2)
            continue
        if after.strip() != boot.strip():
            break
        time.sleep(3)
    else:
        raise RuntimeError("no confirmed change of boot ID")
    b.command("true", reject=True)
    Console(ns, Path("a.ctl")).command("true", reject=True)
    print(new.command("""test ! -e /sys/class/net/sbx0
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
python3 -c 'import guest; guest.configure(guest.nic())'
ip route show
rc=0
curl -qs --max-time 3 --noproxy '*' https://192.0.2.10 || rc=$?
test "$rc" = 7
echo "Rebooted guest remains offline"
""", verify=True))
    check()


if __name__ == "__main__":
    reboot()
