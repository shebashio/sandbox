"""One stage per topology change. Launch from run.sh on the dedicated lab."""
import sys
from pathlib import Path

from native import boot, console, edge, get, group, k, preflight, require, setup
from test_live import address, enroll, guest, inside, logs, phase, ready, receiver, verify, write
from evidence import audit, check, delete, interrupt
from reboot import reboot


def wait_vm(s):
    k("-n", group(s), "wait", "--for=condition=Ready", "vmi/guest", "--timeout=160s", timeout=175)
    k("-n", group(s), "wait", "--for=condition=Ready", "pod/edge", "--timeout=60s")


def placement(cross):
    for s in "ab":
        verify(s)
    nodes = [get("vmi", "guest", "-n", group(s))["status"]["nodeName"] for s in "ab"]
    require((nodes[0] != nodes[1]) == cross, "wrong placement")


def checks(cross):
    placement(cross)
    if not cross:
        receiver()
    else:
        require(inside("a", "/bin/lab guard " + address("sink")).strip() == b"blocked", "guard")
    for s in "a" if cross else "ab":
        enroll(s)
        phase(s, "start")
    for s in "ab":
        phase(s, "check", "direct")
    check({s: (2, 1, 0) for s in "ab"})
    for s in "ab":
        out = guest(s, f"export SLOT={s}\n" + Path("nested.sh").read_text())
        require(b"Nested Docker blocked 7 destinations" in out, "nested Docker proof missing")
        print(s, out.decode())
        audit(s)
    check({s: (1, 0, 0) for s in "ab"})


def stale():
    c = console("a")
    public = c.command("mkdir /lab/new && ./bin issue /lab/new && cat /lab/new/cert.der")
    inside("a", "/bin/busybox cat >/lab/peer.der", public)
    inside("a", "/bin/busybox cat >/lab/origin.der", inside("sink", "/bin/busybox cat /lab/cert.der"))
    inside("a", "/bin/busybox cat >/lab/a", inside("sink", "/bin/busybox cat /lab/a"))
    ready("a")
    peer = inside("a", "/bin/busybox cat /lab/cert.der")
    c.command(write(peer, "wrong/peer.der") + "cp key.der cert.der wrong/")
    phase("a", "replay")
    require(b"rejected unauthenticated peer" in logs("a") and b"authenticated slot=" not in logs("a"),
            "stale peer accepted")
    check()
    delete("a", "pod")
    delete("a", "vmi")
    for suffix in ("", ".pub"):
        Path("a.ctl" + suffix).rename("a.previous" + suffix)
    edge("a", "1")
    boot("a", "1")
    wait_vm("a")


def cleanup():
    # Never infer ownership from a name or prefix alone.
    for s in ("a", "b", "sink"):
        record = Path(s + ".uid")
        if not record.is_file():
            continue
        ns = group(s)
        obj = get("ns", ns)["metadata"]
        require(obj["uid"] == record.read_text() and obj["labels"].get("sbx-lab") == s,
                "refusing to delete a replaced namespace")
        k("delete", "namespace", ns, "--timeout=100s")
        record.unlink()
        print("removed", ns)


def main(stage):
    preflight()
    if stage == "setup":
        setup()
        for s in "ab":
            wait_vm(s)
    elif stage == "same":
        checks(False)
        interrupt("a", True)
        delete("a", "pod")
        edge("a", "2")
        wait_vm("a")
    elif stage == "stale":
        stale()
    elif stage == "cross":
        checks(True)
        interrupt("b", False)
        reboot()
    elif stage == "cleanup":
        cleanup()
    else:
        raise ValueError(stage)


if __name__ == "__main__":
    main(sys.argv[1])
