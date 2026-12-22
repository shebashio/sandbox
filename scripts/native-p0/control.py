"""Use virtctl's authenticated console with a per-VM signing key and fresh nonces."""
import base64
import gzip
import os
import pty
import re
import select
import subprocess as sp
import time
import tty
from pathlib import Path


def run(*args, data=b"", timeout=120):
    p = sp.run(args, input=data, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed: {p.stderr[-750:]!r}")
    return p.stdout


def k(*args, **kw):
    return run("k3s", "kubectl", *args, **kw)


class Console:
    def __init__(self, ns, key):
        self.ns, self.key = ns, key
        self.uid = self.identity()
        if not self.uid:
            raise RuntimeError("missing VMI")

    def identity(self):
        return k("-n", self.ns, "get", "vmi", "guest", "-o", "jsonpath={.metadata.uid}")

    def command(self, cmd, verify=False, wait=15, reject=False):
        if self.identity() != self.uid:
            raise RuntimeError("VMI replaced")
        master, slave = pty.openpty()
        tty.setraw(slave)
        child = sp.Popen(["virtctl", "console", "-n", self.ns, "guest", "--timeout=1"],
                         stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        buf = bytearray()

        def send(data):
            while data:
                data = data[os.write(master, data[:512]):]

        def expect(pattern, seconds, sync=False):
            end, next_try = time.monotonic() + seconds, 0
            while time.monotonic() < end:
                if sync and time.monotonic() > next_try:
                    send(b"\nHELLO\n")
                    next_try = time.monotonic() + 2
                if select.select([master], [], [], .25)[0]:
                    try:
                        buf.extend(os.read(master, 8192))
                    except OSError:
                        break
                    match = re.search(pattern, bytes(buf))
                    if match:
                        del buf[:match.end()]
                        return match
                    if len(buf) > 131072:
                        del buf[:-65536]
            raise RuntimeError(f"console failed in {self.ns}, status={child.poll()}, bytes={len(buf)}")

        try:
            def challenge():
                return expect(rb"NONCE ([a-f0-9]{64})\r?\n", wait, True)[1]
            nonce = challenge()
            payload = base64.b64encode(cmd.encode())
            signature = run("ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", "sbx-p0",
                            data=nonce + b"." + payload)
            packet = b"JOB " + payload + b" " + base64.b64encode(signature) + b"\n"
            if len(packet) > 62000:
                raise ValueError("job too long")
            send(packet)
            if reject:
                expect(rb"DENIED\r?\n", 5)
                print(self.ns, "stale or cross-VM control key denied")
                return b""
            result = expect(rb"RESULT ([0-9]+) ([A-Za-z0-9+/=]*)\r?\n", 110)
            if verify:
                if nonce == challenge():
                    raise RuntimeError("reused challenge")
                send(packet)
                expect(rb"DENIED\r?\n", 5)
                print(self.ns, "control replay rejected")
            output = base64.b64decode(result[2], validate=True)
            if int(result[1]):
                raise RuntimeError(f"guest failed: {output[-750:]!r}")
            return output
        finally:
            child.terminate()
            os.close(master)
            child.wait(timeout=5)


def seed(key):
    public = Path(str(key) + ".pub").read_text().strip()
    # Only compress the fixed console agent. KubeVirt caps inline user data
    # at 2048 bytes, including the public key and initialization commands.
    code = base64.b64encode(gzip.compress(Path("console_agent.py").read_bytes(), mtime=0)).decode()
    script = f"""#!/bin/bash
set -eu
set -o pipefail
systemctl mask --now serial-getty@ttyS0.service
mkdir -p /lab/wrong /mnt/p0
mount -o ro LABEL=SBXLAB /mnt/p0
cp /mnt/p0/bin /lab/bin
chmod 500 /lab/bin
echo 'controller {public}' >/etc/p0.pub
echo '{code}' | base64 -d | gzip -d >/lab/console.py
systemd-run --unit=sbx-console --property=Restart=on-failure /usr/bin/python3 /lab/console.py
"""
    if len(script.encode()) > 2048:
        raise ValueError("console seed exceeds the cloud-init limit")
    return script
