"""Reconcile receiver observations with the expected per-boot delivery ledger."""
from collections import Counter
import json
from pathlib import Path
import time
from native import console, get, group, k, preflight, require
from test_live import address, inside, logs, phase

EVENTS = ("accepted", "payload", "delivered", "stream")
LEDGER = Path("counts.json")


def check(add=None, sources=None):
    expected = json.loads(LEDGER.read_text()) if LEDGER.exists() else {}
    for s, (complete, sni, partial) in (add or {}).items():
        ip = sources[s] if sources else address(s)
        previous = expected.get(ip, [0] * 4)
        changes = [complete + sni + partial, complete + partial, complete, partial]
        expected[ip] = [a + b for a, b in zip(previous, changes)]
    observed = Counter()
    for line in logs("sink").decode().splitlines():
        if line == "ready":
            continue
        key, value = line.split(" ", 1)
        if key == "guard":
            require(value == address("sink"), "unapproved guard connection")
            continue
        require(key in EVENTS, f"unexpected receiver event {key}")
        observed[key, value] += 1
    want = Counter({(event, ip): n for ip, counts in expected.items() for event, n in zip(EVENTS, counts)})
    require(want == observed, f"unexpected events: {observed - want}, missing: {want - observed}")
    LEDGER.write_text(json.dumps(expected))
    print("verified receiver", EVENTS, expected)


def audit(s):
    log = logs(s)
    for pattern in (b"rejected unauthenticated peer", b"authenticated slot=" + s.encode(),
                    b"UDP probe port=443", b"UDP probe port=53"):
        require(pattern in log, f"missing gateway evidence {pattern}")
    require(log.count(b"allow=false") >= 12 and b"invariant failure" not in log, "gateway evidence")
    marker = inside("sink", f"/bin/busybox cat /lab/{s}")
    require(len(marker) == 64 and marker not in log + logs("sink"), "marker in logs")
    print(s, log.count(b"allow=false"), "denials, no test marker in logs")


def delete(s, kind):
    preflight()
    ns = group(s)
    require(kind in ("pod", "vmi") and s in ("a", "b"), "invalid deletion")
    require(get("ns", ns)["metadata"]["uid"] == Path(s + ".uid").read_text(), "namespace replaced")
    name = "edge" if kind == "pod" else "guest"
    obj = get(kind, name, "-n", ns)
    if kind == "vmi":
        require(obj["metadata"]["uid"] == Path(s + ".boot").read_text(), "VMI replaced")
    else:
        require(obj["metadata"]["labels"]["role"] == "gateway", "unexpected pod")
    k("-n", ns, "delete", kind, name, "--timeout=75s")


def interrupt(s, revoke):
    other = "b" if s == "a" else "a"
    sources = {slot: address(slot) for slot in "ab"}
    audit(s)
    phase(s, "stream")
    if revoke:
        inside(s, "/bin/busybox touch /lab/revoke")
        time.sleep(.6)
        require(b"revoked" in logs(s), "revocation not observed")
    else:
        delete(s, "pod")
    phase(s, "outage")
    require(console(other).command(f"python3 -c 'import guest; guest.authorized(\"{other}.sbx.test\")'").startswith(
        b"verified HTTPS"), "other guest lost its connection")
    check({s: (0, 0, 1), other: (1, 0, 0)}, sources)
