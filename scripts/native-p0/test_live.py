"""Native acceptance checks on the dedicated pair of nodes. No production credentials."""
import base64
import json
from pathlib import Path
import secrets
import sys
import time
from control import k
from native import address, console, get, group, preflight, require


def inside(slot, command, data=b""):
    return k("-n", group(slot), "exec", "-i", "edge", "--", "/bin/sh", "-ec",
             "umask 077; " + command, data=data)


def logs(s):
    return k("logs", "-n", group(s), "edge")


def ready(s):
    inside(s, "/bin/busybox touch /lab/start")
    for _ in range(20):
        if b"ready" in logs(s):
            return
        time.sleep(.4)
    raise RuntimeError("listener did not start")


def receiver():
    for s in "ab":
        inside("sink", f"/bin/busybox cat >/lab/{s}", secrets.token_hex(32).encode())
    ready("sink")
    guard = "/bin/lab guard " + address("sink")
    for s in ("sink", "a", "b"):
        require(inside(s, guard).strip() == (b"connected" if s == "sink" else b"blocked"),
                f"NetworkPolicy guard failed for {s}")
    print("Guard listener verified, both gateway pods denied")


def write(data, name):
    return f"echo {base64.b64encode(data).decode()} |base64 -d >{name}\n"


def enroll(s):
    c = console(s)
    # No guest or gateway private key crosses this channel.
    public = c.command("test -e cert.der || ./bin issue /lab; cat cert.der", verify=True, wait=75)
    require(100 < len(public) < 2048, "invalid guest certificate length")
    for name, raw in [("peer.der", public),
                      ("origin.der", inside("sink", "/bin/busybox cat /lab/cert.der")),
                      (s, inside("sink", f"/bin/busybox cat /lab/{s}"))]:
        inside(s, f"/bin/busybox cat >/lab/{name}", raw)
    ready(s)
    peer = inside(s, "/bin/busybox cat /lab/cert.der")
    ca = inside(s, "/bin/busybox cat /lab/ca.pem")
    c.command(write(peer, "peer.der") + "cp peer.der wrong/peer.der\n" + write(ca, "ca.pem"))
    print(s, "boot certificates exchanged")


def guest(s, cmd):
    other = "a" if s == "b" else "b"
    node = get("vmi", "guest", "-n", group(s))["status"]["nodeName"]
    targets = dict(SINK=address("sink"), PEER=address(other),
                   NODE=get("node", node)["status"]["addresses"][0]["address"],
                   API=get("svc", "kubernetes", "-n", "default")["spec"]["clusterIP"],
                   DNS=get("svc", "kube-dns", "-n", "kube-system")["spec"]["clusterIP"])
    env = "export " + " ".join(f"{k}_IP={v}" for k, v in targets.items()) + "\n"
    return console(s).command(env + cmd)


def phase(s, *names):
    script = Path("guest.py").read_bytes()
    cmd = write(script, "guest.py") + "".join(f"python3 guest.py {s} {name}\n" for name in names)
    output = guest(s, cmd)
    for name in names:
        require(f"PASS slot={s} phase={name}".encode() in output, f"missing evidence for {s} {name}")
    print(output.decode())


def verify(s):
    vmi = get("vmi", "guest", "-n", group(s))
    require(vmi["status"]["phase"] == "Running", "VM not running")
    devices = vmi["spec"]["domain"]["devices"]
    require(len(devices["interfaces"]) == 1 and not devices["autoattachPodInterface"]
            and len(vmi["spec"]["networks"]) == 1 and "multus" in vmi["spec"]["networks"][0],
            "unexpected NIC")
    for pod in get("pods", "-n", group(s))["items"]:
        spec = pod["spec"]
        require(spec.get("automountServiceAccountToken") is False and
                not any("projected" in v or "serviceAccountToken" in v for v in spec["volumes"]),
                "token or projected volume")
        attachments = json.loads(pod["metadata"]["annotations"]["k8s.v1.cni.cncf.io/network-status"])
        require([a["name"] for a in attachments if not a.get("default")] == [group(s) + "/private"],
                "unexpected attachment")
        if pod["metadata"]["name"] != "edge":
            compute = next(c for c in spec["containers"] if c["name"] == "compute")
            require(compute["resources"]["limits"].get("devices.kubevirt.io/kvm") == "1", "no KVM")
    print(s, vmi["status"]["nodeName"], "KVM, single Multus link and tokenless pods verified")


if __name__ == "__main__":
    preflight()
    if sys.argv[1] == "receiver":
        receiver()
    elif sys.argv[1] == "enroll":
        for slot in sys.argv[2:]:
            verify(slot)
            enroll(slot)
    else:
        for slot in sys.argv[1]:
            phase(slot, *sys.argv[2:])
