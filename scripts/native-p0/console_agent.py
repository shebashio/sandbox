"""Signed disposable test jobs over the KubeVirt serial console. No guest TCP listener."""
import base64
import os
import secrets
import subprocess
import tty
from pathlib import Path

os.umask(0o077)
os.chdir("/lab")
with open("/dev/ttyS0", "r+b", buffering=0) as port:
    tty.setraw(port)
    challenge = None
    while True:
        line = port.readline(65536).strip()
        if line == b"HELLO":
            challenge = secrets.token_hex(32).encode()
            port.write(b"\nNONCE " + challenge + b"\n")
        elif challenge and line.startswith(b"JOB "):
            nonce, challenge = challenge, None
            try:
                _, encoded, signature = line.split()
                Path("/run/job.sig").write_bytes(base64.b64decode(signature, validate=True))
                proof = subprocess.run(["ssh-keygen", "-Y", "verify", "-n", "sbx-p0",
                                        "-I", "controller", "-f", "/etc/p0.pub", "-s", "/run/job.sig"],
                                       input=nonce + b"." + encoded, capture_output=True)
                if proof.returncode:
                    port.write(b"\nDENIED\n")
                    continue
                script = base64.b64decode(encoded, validate=True)
                if script == b"exec python3 /lab/pty_guest.py":
                    # Keep terminal input out of the command interpreter. The
                    # guest bridge controls the lifetime of its unprivileged PTY.
                    job = subprocess.run(["/usr/bin/python3", "-I", "/lab/pty_guest.py"],
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, timeout=1900)
                else:
                    job = subprocess.run(["bash", "-se"], input=script, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, timeout=100)
                port.write(b"\nRESULT %d " % job.returncode + base64.b64encode(job.stdout[-8192:]) + b"\n")
            except (ValueError, subprocess.TimeoutExpired):
                port.write(b"\nERROR\n")
