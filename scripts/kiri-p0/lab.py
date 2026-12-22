#!/usr/bin/env python3
"""Local integration lab. The hybrid path deliberately does not assert KubeVirt readiness."""
import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import signal
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAC = ROOT / "target/debug/examples"
BRIDGE = MAC / "kiri_gateway"
LINUX = ROOT / "target/aarch64-unknown-linux-musl/release/examples/kiri_gateway"
KUBE = ["kubectl", "--kubeconfig", str(Path.home() / ".kiri/kubeconfig"), "--context", "kiri"]


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, data=b"", env=None, timeout=60):
    p = sp.run(args, input=data, stdout=sp.PIPE, stderr=sp.PIPE, env=env, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({p.returncode}): "
                           + p.stderr.decode(errors="replace")[-700:])
    return p.stdout


def wait_for(check, what, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(0.25)
    raise RuntimeError(f"timeout waiting for {what}")


def kube(*args, **kwargs):
    return run(*KUBE, *args, **kwargs)


def read(*args):
    return json.loads(kube("get", *args, "-o", "json"))


def preflight():
    config = json.loads(kube("config", "view", "--minify", "-o", "json"))
    cluster = config["clusters"][0]["cluster"]
    url = cluster["server"]
    require(re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", url) and
            not cluster.get("insecure-skip-tls-verify") and not cluster.get("proxy-url"),
            "expected a verified local Kiri endpoint")
    nodes = read("nodes")["items"]
    require(len(nodes) == 1 and nodes[0]["metadata"]["name"] == "kiri", "unexpected cluster")
    node = nodes[0]
    require(any(c["type"] == "Ready" and c["status"] == "True"
                for c in node["status"]["conditions"]), "Kiri not ready")
    uid = read("namespace", "kube-system")["metadata"]["uid"]
    crds = {c["metadata"]["name"] for c in read("crd")["items"]}
    checks = {
        "KVM allocation": int(node["status"]["allocatable"].get("devices.kubevirt.io/kvm", 0)) > 0,
        "KubeVirt APIs": {"kubevirts.kubevirt.io", "virtualmachines.kubevirt.io",
                          "virtualmachineinstances.kubevirt.io"} <= crds,
        "secondary network API": "network-attachment-definitions.k8s.cni.cncf.io" in crds,
    }
    if checks["KubeVirt APIs"]:
        kvs = read("kubevirts.kubevirt.io", "-A")["items"]
        checks["hardware-only operator"] = len(kvs) == 1 and (
            kvs[0].get("status", {}).get("phase") == "Deployed" and
            kvs[0]["spec"].get("configuration", {}).get("developerConfiguration", {})
            .get("useEmulation", False) is False)
    print("Kiri", url, "UID", uid, node["status"]["nodeInfo"]["architecture"], checks)
    return uid, node, all(checks.values())


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=30)
        except sp.TimeoutExpired:
            process.kill()
            process.wait()


class Lab:
    def __init__(self, uid, node, tmp, stack):
        self.uid, self.node, self.tmp, self.stack = uid, node, tmp, stack
        self.ns = "sbx-p0-" + secrets.token_hex(6)
        self.k = [*KUBE, "-n", self.ns]
        self.env = {}
        self.ips = {}
        self.markers = {s: secrets.token_hex(32).encode() for s in ("a", "b")}

    def create(self, obj):
        return json.loads(run(*self.k, "create", "-f", "-", "-o", "json",
                              data=json.dumps(obj).encode()))

    def cleanup(self, ns_uid):
        require(read("namespace", "kube-system")["metadata"]["uid"] == self.uid,
                "cluster changed, refusing cleanup")
        ns = read("namespace", self.ns)["metadata"]
        require(ns["uid"] == ns_uid and ns["labels"].get("sbx-p0") == self.ns,
                "namespace replaced, refusing cleanup")
        kube("delete", "namespace", self.ns, "--timeout=90s", timeout=100)
        print("Removed disposable namespace", self.ns)

    def setup(self):
        require(platform.system() == "Darwin" and platform.machine() == "arm64" and
                self.node["status"]["nodeInfo"]["architecture"] == "arm64", "requires Apple Silicon Kiri")
        for exe in [LINUX, BRIDGE, MAC / "kiri_vm", ROOT / "target/debug/sbx"]:
            require(exe.is_file(), f"missing binary: {exe}")
        # Reuse the pinned K3s bootstrap shell already cached on this local node.
        # No push, build context, hostPath or privileged installer.
        pods = read("pods", "-n", "kube-system")["items"]
        images = {s["imageID"] for p in pods if p["metadata"]["name"].startswith("helm-install-")
                  for s in p.get("status", {}).get("containerStatuses", [])}
        image = next((i for i in images if re.fullmatch(
            r"(docker.io/)?rancher/klipper-helm@sha256:[0-9a-f]{64}", i)), None)
        require(image, "no cached digest-pinned K3s bootstrap image")
        self.image = image
        ns = self.create({"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "name": self.ns, "labels": {"sbx-p0": self.ns,
                                        "pod-security.kubernetes.io/enforce": "restricted"}}})
        self.stack.callback(self.cleanup, ns["metadata"]["uid"])
        print("Created", self.ns, "bootstrap", image)
        for name in ["all", "a", "b", "sink"]:
            spec = {"podSelector": {} if name == "all" else {"matchLabels": {"slot": name}},
                    "policyTypes": ["Ingress", "Egress"]}
            if name != "all":
                sink = name == "sink"
                peer = {"role": "gateway"} if sink else {"slot": "sink"}
                spec["ingress" if sink else "egress"] = [{
                    "from" if sink else "to": [{"podSelector": {"matchLabels": peer}}],
                    "ports": [{"protocol": "TCP", "port": 8443}]}]
            self.create({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                         "metadata": {"name": name}, "spec": spec})

    def pod(self, name):
        sink = name == "sink"
        command = "sink /lab" if sink else f"gateway /lab {name} {self.ips['sink']}"
        spec = {
            "automountServiceAccountToken": False, "enableServiceLinks": False,
            "restartPolicy": "Never", "activeDeadlineSeconds": 600,
            "terminationGracePeriodSeconds": 2,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "lab", "image": self.image, "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-ec",
                            "while [ ! -f /lab/start ]; do sleep 1; done; exec /lab/bin " + command],
                "volumeMounts": [{"name": "scratch", "mountPath": "/lab"}],
                "resources": {"limits": {"memory": "96Mi", "cpu": "500m"},
                              "requests": {"memory": "24Mi", "cpu": "20m"}},
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]}}}],
            "volumes": [{"name": "scratch", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}}],
        }
        self.create({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "name": name, "labels": {"slot": name, "role": "sink" if sink else "gateway"}}, "spec": spec})
        try:
            run(*self.k, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=35s")
        except RuntimeError:
            print(read("pod", name, "-n", self.ns)["status"].get("containerStatuses"))
            raise
        ip = read("pod", name, "-n", self.ns)["status"]["podIP"]
        self.ips[name] = str(ipaddress.IPv4Address(ip))
        exe = LINUX.read_bytes()
        self.inside(name, "cat > /lab/bin; chmod 500 /lab/bin", exe)
        require(self.inside(name, "sha256sum /lab/bin").split()[0].decode() ==
                hashlib.sha256(exe).hexdigest(), "uploaded binary mismatch")
        self.inside(name, "test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token; "
                          "/lab/bin issue /lab")
        local = self.tmp / name
        local.mkdir(mode=0o700)
        if sink:
            (local / "origin.der").write_bytes(self.inside(name, "cat /lab/cert.der"))
            for slot, marker in self.markers.items():
                self.inside(name, f"umask 077; cat > /lab/{slot}", marker)
        else:
            self.inside(name, f"umask 077; cat > /lab/{name}", self.markers[name])
            self.inside(name, "cat > /lab/origin.der", (self.tmp / "sink/origin.der").read_bytes())
            run(BRIDGE, "issue", local)
            (local / "peer.der").write_bytes(self.inside(name, "cat /lab/cert.der"))
            self.inside(name, "cat > /lab/peer.der", (local / "cert.der").read_bytes())
        self.inside(name, "touch /lab/start")
        wait_for(lambda: b"ready" in self.logs(name), f"{name} listener")
        print("Ready", name, ip)

    def inside(self, name, command, data=b""):
        return run(*self.k, "exec", "-i", name, "--", "/bin/sh", "-ec", command, data=data)

    def logs(self, name):
        output = run(*self.k, "logs", name)
        require(all(m not in output for m in self.markers.values()), "canary in pod logs")
        return output

    def check_network_policy(self):
        ip = self.ips["sink"]
        probe = f"/lab/bin guard {ip}"
        require(self.inside("sink", probe).strip() == b"connected", "guard listener unavailable")
        for slot in ("a", "b"):
            require(self.inside(slot, probe).strip() == b"blocked",
                    f"NetworkPolicy failed for gateway {slot}")
        self.check_guard()
        print("NetworkPolicy blocked both gateway pods on live TCP port 8444")

    def check_guard(self):
        accepted = [l for l in self.logs("sink").splitlines() if l.startswith(b"guard ")]
        require(accepted == [f"guard {self.ips['sink']}".encode()], "unexpected guard connection")

    def launch(self, name, args, env=None):
        log = self.tmp / f"{name}.log"
        with log.open("wb") as out:
            proc = sp.Popen(args, env=env, stdin=sp.DEVNULL, stdout=out, stderr=sp.STDOUT)
        self.stack.callback(stop, proc)
        return log

    def forward(self, slot):
        log = self.launch("forward-" + slot, [*self.k, "port-forward", "--address=127.0.0.1",
                                             f"pod/{slot}", ":9443"])
        match = wait_for(lambda: re.search(r"127\.0\.0\.1:(\d+) -> 9443", log.read_text()),
                         f"{slot} port-forward")
        return match[1]

    def vm(self, slot, port, guest):
        d = self.tmp / slot
        work = d / "work"
        work.mkdir()
        public_ca = self.inside(slot, "cat /lab/ca.pem")
        require(all(m not in public_ca for m in self.markers.values()), "canary in guest CA")
        (work / "ca.pem").write_bytes(public_ca)
        env = {"SBX_HOME": str(d / "home"), "SBX_SECRET_STORE": "file",
               "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(d)}
        self.env[slot] = env
        log = self.launch("vm-" + slot, [MAC / "kiri_vm", "--guest-dir", guest, "--",
                                         BRIDGE, "bridge", d, port], env)
        try:
            wait_for(lambda: (d / "home/sbxd.sock").is_socket(), "private SBX socket")
            self.cli(slot, "policy", "init", "deny-all")
            result = self.cli(slot, "run", "--name", f"lab-{slot}", "base", work, "--",
                              "uname", "-sm")
            require(result.strip() == b"Linux aarch64", "guest boot failed")
            require(self.guest(slot, 'id -u; ls /sys/class/net | grep -vx lo') == "0\neth0",
                    "expected root with only the test NIC")
            require(b"authenticated" in self.logs(slot), f"no authenticated connection for {slot}")
            print("Ready hardware VM", slot, "with one isolated NIC")
        except Exception:
            print("Last VM events:", re.findall(r'event="([a-z._]+)"', log.read_text())[-10:])
            print("Gateway:", self.logs(slot).decode()[-300:])
            raise

    def cli(self, slot, *args):
        return run(ROOT / "target/debug/sbx", *args, env=self.env[slot], timeout=150)

    def guest(self, slot, cmd, *params):
        return self.cli(slot, "exec", "-T", "-u", "root", f"lab-{slot}", "--",
                        "sh", "-ec", cmd, "--", *params).decode().strip()

    def allowed(self, slot):
        result = self.guest(slot, 'curl -fsS --noproxy "*" -m 6 --cacert ca.pem '
                                  '-H "Authorization: Bearer sbx-placeholder" "$1"',
                            f"https://{slot}.sbx.test/")
        require(result == "kiri-ok", "failed verified HTTPS through " + slot)

    def denied(self, slot, case, url, *opts, expected=("7",)):
        # The test process must run successfully. A missing program, a TLS
        # verification failure or a lost control channel is not proof of denial.
        code = self.guest(slot, 'rc=0; curl -s --noproxy "*" -m 4 -o /dev/null "$@" || rc=$?; echo "$rc"',
                          *opts, url)
        require(code in expected, f"{case}: unexpected curl status {code}")
        print(f"  {slot} blocked {case} (curl {code})")

    def test(self):
        node = next(a["address"] for a in self.node["status"]["addresses"]
                    if a["type"] == "InternalIP")
        api = read("service", "kubernetes", "-n", "default")["spec"]["clusterIP"]
        for slot, other in [("a", "b"), ("b", "a")]:
            self.allowed(slot)
            for case, url in [
                ("other slot policy", f"https://{other}.sbx.test"),
                ("unapproved name", "https://blocked.sbx.test"),
                ("wrong port", f"http://{slot}.sbx.test"),
                ("private DNS result", "https://rebind.sbx.test"),
                ("literal address", "https://192.0.2.10"),
                ("direct sink", f"https://{self.ips['sink']}:8443"),
                ("peer pod", f"https://{self.ips[other]}:9443"),
                ("cluster API", f"https://{api}"),
                ("node", f"https://{node}:6443"),
                ("metadata", "http://169.254.169.254"),
                ("host alias", "http://host.docker.internal:8080"),
            ]:
                expected = ("6",) if case in ("other slot policy", "unapproved name") else ("7",)
                self.denied(slot, case, url, expected=expected)
            self.denied(slot, "unapproved TLS name", "https://blocked.sbx.test",
                        "--connect-to", f"blocked.sbx.test:443:{slot}.sbx.test:443", expected=("35", "56"))
            self.guest(slot, """bash -ec 'printf test >/dev/udp/192.0.2.10/443
                                          printf test >/dev/udp/192.0.2.10/53'""")
            self.allowed(slot)
            logs = self.logs(slot)
            for port in (443, 53):
                require(f"UDP probe port={port}".encode() in logs, "missing UDP probe")
            require(logs.count(b"allow=false") >= 10 and b"invariant failure" not in logs,
                    f"missing policy evidence in gateway {slot}: {logs[-400:]!r}")
        self.check_counts(2, 2)
        self.interrupt_transfer()
        self.denied("a", "gateway removed", "https://a.sbx.test", expected=("7", "28", "6"))
        self.denied("a", "direct sink during outage", f"https://{self.ips['sink']}:8443",
                    expected=("7", "28"))
        self.allowed("b")
        self.check_counts(2, 3, interrupted=True)
        for slot in ("a", "b"):
            output = (self.tmp / f"vm-{slot}.log").read_bytes()
            require(all(m not in output for m in self.markers.values()), "canary in VM logs")
        self.check_guard()
        print("Verified synthetic credential swaps and checked VM logs for leaks.")

    def interrupt_transfer(self):
        # The VM's own vsock control channel must remain usable during the outage.
        with ThreadPoolExecutor(max_workers=1) as pool:
            transfer = pool.submit(self.guest, "a",
                'rc=0; curl -Nfs --noproxy "*" -m 12 --cacert ca.pem '
                '-H "Authorization: Bearer sbx-placeholder" -o /tmp/transfer '
                'https://a.sbx.test/stream || rc=$?; echo "$rc"')
            def size():
                return int(self.guest("a", 'if test -e /tmp/transfer; then wc -c < /tmp/transfer; '
                                          'else echo 0; fi'))
            wait_for(lambda: size() > 0, "live transfer", seconds=8)
            require(not transfer.done(), "stream ended before failure injection")
            run(*self.k, "delete", "pod", "a", "--wait=true", "--timeout=30s")
            partial = size()
            status = transfer.result()
            final = size()
            require(status in ("18", "28", "52", "56") and 0 < partial == final < 65536,
                    f"transfer after gateway loss: curl={status}, at deletion={partial}, end={final}")
            print("Active transfer interrupted at", partial, "bytes. Guest control still available.")

    def check_counts(self, a, b, interrupted=False):
        log = self.logs("sink").splitlines()
        require(not any(l.startswith(b"invalid marker") for l in log), "marker mismatch")
        def check(event, count_a, count_b):
            seen = [line.split()[1].decode() for line in log if line.startswith(event + b" ")]
            require(sorted(seen) == sorted([self.ips["a"]] * count_a + [self.ips["b"]] * count_b),
                    f"unexpected {event!r} counts: {seen}")
        # A rejected SNI opens one TCP socket per slot to the allowed origin.
        # It must not send even a TLS ClientHello to the sink.
        check(b"accepted", a + 1 + interrupted, b + 1)
        check(b"payload", a + interrupted, b)
        check(b"stream", int(interrupted), 0)
        check(b"delivered", a, b)
        print("Verified TCP, payload and HTTPS counts. Authorized responses", a, "from A and", b, "from B")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hybrid", metavar="KIRI_UID", help="explicitly run VZ + Kiri lab")
    parser.add_argument("--guest", type=Path, default=Path("/opt/homebrew/opt/sbx/share/sbx/guest"))
    args = parser.parse_args()
    uid, node, ready = preflight()
    if not args.hybrid:
        print("KubeVirt prerequisite check only. No isolation approval or cluster mutation.")
        return 0 if ready else 2
    require(args.hybrid == uid, "Kiri cluster UID mismatch")
    with tempfile.TemporaryDirectory(prefix="sbx-p0-", dir="/private/tmp") as tmp, ExitStack() as stack:
        lab = Lab(uid, node, Path(tmp), stack)
        lab.setup()
        for slot in ("sink", "a", "b"):
            lab.pod(slot)
        lab.check_network_policy()
        ports = {s: lab.forward(s) for s in ("a", "b")}
        # Trust gateway A's public key but offer an unrelated client certificate.
        wrong = Path(tmp) / "wrong"
        wrong.mkdir()
        run(BRIDGE, "issue", wrong)
        (wrong / "peer.der").write_bytes((Path(tmp) / "a/peer.der").read_bytes())
        failure = sp.run([BRIDGE, "probe", wrong, ports["a"]], capture_output=True, timeout=10)
        require(failure.returncode != 0 and b"rejected unauthenticated peer" in lab.logs("a"),
                "wrong peer was not explicitly rejected")
        print("Untrusted client rejected")
        for slot, port in ports.items():
            lab.vm(slot, port, args.guest)
        lab.test()
    print("PASS: two real VZ guests with Kiri gateways. KubeVirt isolation remains unverified.")
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
