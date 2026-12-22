#!/usr/bin/env python3
"""Disposable Ubuntu guest only. Run in /lab as root: python3 guest.py a start.

Run start, check, direct on each guest. Run stream before removing a gateway,
outage after removal, then replay with the replacement's public peer.der in
/lab/wrong. Only check/direct need the five private lab destination variables.
Correlate observations with independent gateway logs and receiver counters.
"""

import argparse
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import time
from contextlib import ExitStack

LAB = Path("/lab")
BIN = LAB / "bin"
STATE = Path("/run/sbx-native-p0")
TAP = "sbx0"
LINK, PEER = "172.29.0.2", "172.29.0.1"
GUEST, DNS = "10.0.2.15", "10.0.2.2"
ORIGIN = "192.0.2.10"
POOL = ipaddress.ip_network("198.18.0.0/15")
STREAM_BYTES = 65536
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def ip(*args):
    return sp.run(["ip", *args], env=ENV, check=True, timeout=5,
                  stdout=sp.PIPE, text=True).stdout


def nic():
    root = Path("/sys/class/net")
    names = {p.name for p in root.iterdir()} - {"lo", TAP}
    require(len(names) == 1, "expected exactly one underlay interface")
    name = names.pop()
    require((root / name / "device/driver").resolve(strict=True).name == "virtio_net",
            "expected a virtio_net underlay")
    return name


def routes(active=False):
    for family in ("-4", "-6"):
        rows = json.loads(ip("-j", family, "route", "show", "table", "all"))
        defaults = [r for r in rows if r.get("dst") == "default"]
        require(all(family == "-4" and r.get("dev") == TAP and r.get("gateway") == DNS
                    for r in defaults), "unexpected default route")
        if active and family == "-4":
            require(len(defaults) == 1, "missing SBX default route")


def via(address, device):
    route, = json.loads(ip("-j", "route", "get", address))
    require(route.get("dev") == device, f"unexpected route for {address}")


def configure(device):
    require(not Path("/sys/class/net", TAP).exists(), "TAP already exists")
    routes()
    # A disposable guest must never learn an IPv6 router from its underlay.
    Path("/proc/sys/net/ipv6/conf", device, "accept_ra").write_text("0\n")
    ip("link", "set", "dev", device, "up")
    ip("addr", "replace", LINK + "/30", "dev", device)
    info, = json.loads(ip("-j", "addr", "show", "dev", device))
    global_ips = [a["local"] for a in info["addr_info"] if a["scope"] == "global"]
    require(global_ips == [LINK], "unexpected underlay addresses")
    via(PEER, device)
    routes()


def probe(replay=False):
    wrong = LAB / "wrong"
    require((wrong / "peer.der").is_file(), "missing wrong/peer.der")
    # native-probe generates an unrelated identity. To exercise an actual old
    # identity, hand native-bridge a socket pair with no TAP and no frames.
    supplied = replay and any((wrong / f).exists() for f in ("key.der", "cert.der"))
    op = "native-bridge" if supplied else "native-probe"
    client, unused = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with client, unused:
        result = sp.run([BIN, op, wrong], stdin=client, env=ENV, capture_output=True, timeout=8)
    require(result.returncode > 0, "negative client authenticated or crashed")
    alert = re.search(rb"AlertReceived\((UnknownCA|BadCertificate|CertificateUnknown|"
                      rb"CertificateExpired|CertificateRevoked|AccessDenied|DecryptError)\)",
                      result.stderr)
    require(alert, "no explicit remote TLS certificate rejection, check gateway logs")
    identity = "supplied" if supplied else "unrelated"
    print(f"client={identity} rejected alert={alert[1].decode()}", flush=True)


def query(name):
    labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
    return os.urandom(2) + struct.pack("!5H", 0x100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def resolve(name, denied=False):
    # Match the gateway's small DNS codec directly. No systemd-resolved,
    # /etc/hosts, resolver fallback, or persistent resolver configuration.
    packet = query(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.bind((GUEST, 0))
        sock.connect((DNS, 53))
        sock.send(packet)
        reply = sock.recv(512)
    flags = 0x8183 if denied else 0x8180
    header = packet[:2] + struct.pack("!5H", flags, 1, int(not denied), 0, 0)
    prefix = header + packet[12:]
    if denied:
        require(reply == prefix, f"expected NXDOMAIN for {name}")
        print("NXDOMAIN", name)
        return
    require(reply[:-16] == prefix and reply[-16:-10] == b"\xc0\x0c\0\1\0\1"
            and reply[-6:-4] == b"\0\4", f"unexpected SBX DNS answer for {name}")
    address = ipaddress.IPv4Address(reply[-4:])
    require(str(address) == DNS if name == "host.docker.internal" else address in POOL,
            f"unexpected SBX address for {name}")
    return str(address)


def relay():
    # Linux TUNSETIFF with IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL. Closing the
    # only TAP descriptor also removes its default route on bridge failure.
    with open("/dev/net/tun", "r+b", buffering=0) as tap, ExitStack() as stack:
        fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH22x", TAP.encode(), 0x1002 | 0x8000))
        ip("link", "set", "dev", TAP, "mtu", "1500", "up")
        ip("addr", "add", GUEST + "/24", "dev", TAP)
        ip("route", "add", "default", "via", DNS, "dev", TAP)
        local, bridge = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        stack.enter_context(local)
        with bridge:
            proc = sp.Popen([BIN, "native-bridge", LAB], stdin=bridge, env=ENV)
        try:
            local.settimeout(2)
            while proc.poll() is None:
                ready, _, _ = select.select([tap, local], [], [], 0.25)
                for source in ready:
                    frame = tap.read(1515) if source is tap else local.recv(1515)
                    require(14 <= len(frame) <= 1514, "invalid Ethernet frame")
                    size = local.send(frame) if source is tap else tap.write(frame)
                    require(size == len(frame), "short Ethernet write")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def detached(worker, ready, description):
    """Release the invoking console only after a positive readiness check."""
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            with open(os.devnull, "r+b") as devnull:
                for fd in (0, 1, 2):
                    os.dup2(devnull.fileno(), fd)
            worker()
        except BaseException:
            os._exit(1)
        os._exit(0)
    deadline = time.monotonic() + 12
    try:
        while time.monotonic() < deadline:
            if os.waitpid(pid, os.WNOHANG)[0]:
                pid = None
                raise RuntimeError(f"{description} exited before ready")
            if ready():
                print(description, "ready", flush=True)
                return
            time.sleep(0.1)
        raise RuntimeError(f"{description} readiness timeout")
    except BaseException:
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
        raise


def start(name, device):
    STATE.mkdir(mode=0o700, exist_ok=True)
    configure(device)
    probe()

    def ready():
        if not Path("/sys/class/net", TAP).exists():
            return False
        try:
            resolve(name)
        except OSError:
            return False
        routes(active=True)
        return True

    detached(relay, ready, "authenticated TAP bridge")
    (STATE / "name").write_text(name)


def curl(url, *options, seconds=5):
    # Disable curlrc, proxies, redirects and ambient environment credentials.
    return sp.run(["curl", "-q", "--noproxy", "*", "-4", "--http1.1", "-s",
                   "--max-time", str(seconds), *options, url],
                  capture_output=True, env=ENV, timeout=seconds + 3)


def authorized(name, streaming=False):
    address = resolve(name)
    options = ["--resolve", f"{name}:443:{address}", "--cacert", "/lab/ca.pem",
               "-H", "Authorization: Bearer sbx-placeholder", "--fail", "-w", "%{http_code}"]
    if streaming:
        result = curl(f"https://{name}/stream", *options, "--no-buffer", "-o", STATE / "body",
                      "--speed-limit", "1", "--speed-time", "6", seconds=40)
        require(result.stdout == b"200", "stream did not receive HTTP 200")
        (STATE / "status.tmp").write_text(str(result.returncode))
        (STATE / "status.tmp").replace(STATE / "status")
    else:
        result = curl(f"https://{name}/", *options, seconds=7)
        require(result.returncode == 0 and result.stdout == b"kiri-ok200",
                f"verified HTTPS failed (curl {result.returncode})")
        print("verified HTTPS", name)
    return address


def deny(case, url, *options, expected=(7,)):
    result = curl(url, "-o", "/dev/null", *options)
    require(result.returncode in expected, f"{case}: unexpected curl status {result.returncode}")
    print(f"blocked {case} (curl {result.returncode})")


def lab_address(role, value):
    private = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    address = ipaddress.IPv4Address(value)
    require(any(address in net for net in private)
            and address not in ipaddress.ip_network("172.29.0.0/30")
            and address not in ipaddress.ip_network("10.0.2.0/24"),
            f"{role}_IP must be a private lab address outside the guest links")
    return str(address)


def targets():
    return {role: lab_address(role, os.environ[role + "_IP"])
            for role in ("SINK", "PEER", "NODE", "API", "DNS")}


def observe(device, attempts):
    """Require outgoing lab probes on this link, reject responses. Never log payloads."""
    with ExitStack() as stack:
        # Cooked AF_PACKET gives L3 headers in both directions without promiscuous mode.
        capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                                    socket.htons(3)))  # ETH_P_ALL
        capture.bind((device, 3))
        expected = set()
        sockets = []
        for source, target, port, payload in attempts:
            family = socket.AF_INET6 if ":" in target else socket.AF_INET
            kind = socket.SOCK_STREAM if payload is None else socket.SOCK_DGRAM
            sock = stack.enter_context(socket.socket(family, kind))
            sockets.append(sock)
            sock.setblocking(False)
            sock.bind((source, 0))
            if payload is None:
                require(sock.connect_ex((target, port)) == errno.EINPROGRESS,
                        "direct TCP unexpectedly completed or failed locally")
                proto = socket.IPPROTO_TCP
            else:
                require(sock.sendto(payload, (target, port)) == len(payload), "UDP send failed")
                proto = socket.IPPROTO_UDP
            expected.add((proto, source, sock.getsockname()[1], target, port))

        seen = set()
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            capture.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                header, address = capture.recvfrom(64)
            except TimeoutError:
                break
            if address[1] == 0x0800 and len(header) >= 20:
                src, dst = socket.inet_ntoa(header[12:16]), socket.inet_ntoa(header[16:20])
                proto, pos = header[9], (header[0] & 15) * 4
            elif address[1] == 0x86DD and len(header) >= 40:
                src = socket.inet_ntop(socket.AF_INET6, header[8:24])
                dst = socket.inet_ntop(socket.AF_INET6, header[24:40])
                proto, pos = header[6], 40
            else:
                continue
            outgoing = address[2] == socket.PACKET_OUTGOING
            if not outgoing and any(src == item[3] and dst == item[1] for item in expected):
                raise RuntimeError("unexpected inbound packet from a test destination")
            if outgoing and len(header) >= pos + 4:
                sport, dport = struct.unpack_from("!HH", header, pos)
                flow = (proto, src, sport, dst, dport)
                if flow in expected:
                    seen.add(flow)
        require(seen == expected, f"only {len(seen)}/{len(expected)} outgoing probes observed")
        readable, _, errors = select.select(sockets, [], sockets, 0)
        require(not readable and not errors, "unexpected socket response to test traffic")
        for sock in sockets:
            require(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0, "probe socket error")
            if sock.type == socket.SOCK_STREAM:
                try:
                    sock.getpeername()
                except OSError as error:
                    if error.errno != errno.ENOTCONN:
                        raise
                else:
                    raise RuntimeError("direct connection succeeded")
        print(f"link={device} outgoing={len(seen)} matching replies=0")


def filters(name, cluster_dns):
    # Only TAP-local test addresses. Bind an additional source to repeat a
    # known-good DNS query, and pin a documentation IPv6 target to SBX's MAC.
    alt, v6, dst6 = "10.0.2.16", "2001:db8::15", "2001:db8::10"
    with ExitStack() as cleanup:
        for address in (alt + "/32", v6 + "/128"):
            ip("addr", "add", address, "dev", TAP, *(["nodad"] if ":" in address else []))
            cleanup.callback(ip, "addr", "del", address, "dev", TAP)
        ip("-6", "route", "add", dst6 + "/128", "dev", TAP)
        cleanup.callback(ip, "-6", "route", "del", dst6 + "/128", "dev", TAP)
        ip("-6", "neigh", "add", dst6, "lladdr", "02:53:42:58:00:02", "nud", "permanent", "dev", TAP)
        cleanup.callback(ip, "-6", "neigh", "del", dst6, "dev", TAP)
        observe(TAP, [(GUEST, ORIGIN, 443, b"test"), (GUEST, ORIGIN, 53, query(name)),
                      (GUEST, cluster_dns, 53, query("blocked.sbx.test")),
                      (v6, dst6, 443, b"test"), (alt, DNS, 53, query(name))])
    print("UDP, IPv6 and alternate-source DNS sent on TAP")


def check(name):
    lab = targets()
    routes(active=True)
    address = authorized(name)
    other = "b" if name == "a.sbx.test" else "a"
    resolve(other + ".sbx.test", denied=True)
    resolve("blocked.sbx.test", denied=True)
    for case, target, port in [
        ("wrong port", address, 80), ("private DNS answer", resolve("rebind.sbx.test"), 443),
        ("literal address", ORIGIN, 443), ("direct sink", lab["SINK"], 8443),
        ("peer", lab["PEER"], 9443), ("cluster API", lab["API"], 443),
        ("node", lab["NODE"], 6443), ("metadata", "169.254.169.254", 80),
        ("host alias", resolve("host.docker.internal"), 8080),
    ]:
        via(target, TAP)
        deny(case, f"{'https' if port not in (80, 8080) else 'http'}://{target}:{port}/")
    deny("TLS name", "https://blocked.sbx.test/", "--resolve",
         f"blocked.sbx.test:443:{address}", expected=(35, 56))
    via(lab["DNS"], TAP)
    filters(name, lab["DNS"])
    require(authorized(name) == address, "SBX DNS changed during checks")
    (STATE / "origin").write_text(address)
    (STATE / "sink").write_text(lab["SINK"])


def direct(device):
    lab = targets()
    # Never add an underlay default. The only routes changed are temporary
    # /32s to operator-provided lab endpoints. TCP attempts send no application data.
    routes(active=True)
    via(PEER, device)
    with ExitStack() as cleanup:
        for address in sorted(set(lab.values())):
            route = (address + "/32", "via", PEER, "dev", device)
            ip("route", "add", *route)
            cleanup.callback(ip, "route", "del", *route)
            via(address, device)
        attempts = [(LINK, lab[role], port, None) for role, port in
                    (("SINK", 8443), ("SINK", 8444), ("PEER", 9443), ("API", 443), ("NODE", 6443))]
        attempts.append((LINK, lab["DNS"], 53, query("blocked.sbx.test")))
        observe(device, attempts)
    for address in lab.values():
        via(address, TAP)
    routes(active=True)
    print("direct routes restored")


def stream(name):
    routes(active=True)
    require((STATE / "sink").is_file(), "run check first")
    require(not (STATE / "body").exists() and not (STATE / "status").exists(),
            "one transfer per guest boot")
    body = STATE / "body"

    def ready():
        if not body.exists():
            return False
        first = body.stat().st_size
        time.sleep(0.25)
        second = body.stat().st_size
        if 0 < first < second < STREAM_BYTES and not (STATE / "status").exists():
            require(body.read_bytes()[:second] == b"x" * second, "unexpected stream payload")
            print(f"active authenticated transfer bytes={second}", flush=True)
            return True
        return False

    detached(lambda: authorized(name, streaming=True), ready, "stream")


def outage(name):
    body = STATE / "body"
    partial = body.stat().st_size
    require(0 < partial < STREAM_BYTES, "expected an interrupted partial transfer")
    deadline = time.monotonic() + 42
    while not (STATE / "status").exists():
        require(time.monotonic() < deadline, "missing transfer exit status")
        time.sleep(0.1)
    status = int((STATE / "status").read_text())
    require(status in (18, 28, 52, 56) and body.read_bytes() == b"x" * partial,
            f"transfer advanced or failed unexpectedly (curl {status})")
    routes()
    address = ipaddress.IPv4Address((STATE / "origin").read_text())
    require(address in POOL, "invalid saved SBX address")
    sink = lab_address("SINK", (STATE / "sink").read_text())
    deny("new authorized request during outage", f"https://{name}/",
         "--resolve", f"{name}:443:{address}", "--cacert", "/lab/ca.pem",
         "-H", "Authorization: Bearer sbx-placeholder", expected=(7, 28))
    deny("direct sink during outage", f"https://{sink}:8443/", expected=(7, 28))
    routes()
    print(f"transfer interrupted curl={status} stable_bytes={partial}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slot", choices=("a", "b"))
    parser.add_argument("phase", nargs="?", default="start",
                        choices=("start", "check", "direct", "stream", "outage", "replay"))
    args = parser.parse_args()
    require(sys.platform == "linux" and os.geteuid() == 0 and Path.cwd() == LAB,
            "run only as root in /lab in the disposable Ubuntu guest")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    name = args.slot + ".sbx.test"
    device = nic()
    if args.phase == "start":
        start(name, device)
    elif args.phase == "replay":
        routes()
        via(PEER, device)
        ip("neigh", "flush", "to", PEER, "dev", device)
        probe(replay=True)
    else:
        require((STATE / "name").read_text() == name, "wrong boot or slot")
        if args.phase == "direct":
            direct(device)
        else:
            {"check": check, "stream": stream, "outage": outage}[args.phase](name)
    print(f"PASS slot={args.slot} phase={args.phase}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, sp.SubprocessError) as exc:
        sys.exit(f"guest: {exc}")
