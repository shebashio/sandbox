"""Bounded, unprivileged invocation inside the VM only."""
import base64
import json
import os
import subprocess
import sys

if not os.path.ismount("/workspace"):
    raise SystemExit(1)
argv = json.loads(base64.b64decode(sys.argv[1], validate=True))
env = {"HOME": "/workspace", "USER": "sbxworker", "LANG": "C.UTF-8",
       "PATH": "/opt/sbx/bin:/usr/local/bin:/usr/bin:/bin"}
try:
    # The transient unit caps the entire process tree, including detached children.
    command = ["systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--expand-environment=no",
               "--uid=sbxworker", "--working-directory=/workspace",
               "--property=RuntimeMaxSec=15", "--property=TimeoutStopSec=2", "--property=TasksMax=64",
               "--property=MemoryMax=256M", "--property=NoNewPrivileges=yes",
               "--property=ProtectSystem=strict", "--property=ReadWritePaths=/workspace",
               "--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
               "--property=RestrictSUIDSGID=yes", "--property=LimitCORE=0",
               "--setenv=HOME=/workspace", "--setenv=PATH=" + env["PATH"],
               "--", "/bin/sh", "-c", 'exec "$@"', "sbx-exec", *argv]
    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as job:
        data = job.stdout.read(1025)
        if len(data) > 1024:
            job.stdout.close()
            data = data[:1024] + b"\n[output truncated]"
        status = job.wait(timeout=20)
except subprocess.TimeoutExpired:
    status, data = 124, b"Command timed out"
print(json.dumps(dict(exitCode=status if 0 <= status <= 255 else 1,
                      output=data.decode("utf-8", "replace")), ensure_ascii=False))
