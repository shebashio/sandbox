"""Verify one authenticated Claude response on an explicitly chosen lab guest."""
import argparse
import json
import re
import subprocess
import sys

# No credentials, workspace paths or private contents enter the prompt. The
# result is reduced to a status in the guest, before crossing the serial link.
PROBE = """
import json, os, subprocess, tempfile
from pathlib import Path
import stat
# Even "auth status" initializes the workspace on a fresh installation.
# This lab supports a native Claude login under the encrypted guest home.
credentials = Path.home() / ".claude" / ".credentials.json"
if not credentials.is_file():
    print("login-required")
    raise SystemExit()
info = credentials.lstat()
if (credentials.parent.is_symlink() or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid() or info.st_mode & 0o077):
    raise SystemExit(1)
os.environ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
def invoke(*args):
    return subprocess.run(["/opt/sbx/bin/claude", *args], capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=12)
with tempfile.TemporaryDirectory() as clean:
    os.chdir(clean)
    auth = invoke("auth", "status", "--json")
    if auth.returncode or json.loads(auth.stdout).get("loggedIn") is not True:
        print("login-required")
    else:
        reply = invoke("-p", "Reply with the single word READY.", "--tools", "",
                       "--setting-sources", "", "--disable-slash-commands",
                       "--strict-mcp-config", "--no-session-persistence")
        print("verified" if reply.returncode == 0 and reply.stdout.strip() == b"READY"
              else "unconfirmed")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default="sbx")
    parser.add_argument("--cluster", required=True)
    parser.add_argument("id")
    args = parser.parse_args()
    if not re.fullmatch("[a-f0-9]{32}", args.id):
        parser.error("Expected a complete sandbox ID")

    def api(*argv):
        proc = subprocess.run([args.cli, "kube", "--cluster", args.cluster, "--json", *argv],
                              capture_output=True, timeout=50)
        if proc.returncode:
            raise RuntimeError()
        return json.loads(proc.stdout)

    guests = [s for s in api("list")["sandboxes"] if s["id"] == args.id]
    if len(guests) != 1 or any(guests[0].get(k) != v for k, v in
                              {"template": "claude", "policy": "agent-https", "state": "running"}.items()):
        sys.exit("Expected one running Claude sandbox with the provider gateway.")
    result = api("exec", args.id, "--", "/usr/bin/python3", "-I", "-c", PROBE)
    if result["exitCode"] == 0 and result["output"] == "login-required\n":
        sys.exit("Claude login required in this guest.")
    if result["exitCode"] != 0 or result["output"] != "verified\n":
        sys.exit("Authenticated Claude response unconfirmed.")
    print("Authenticated Claude response verified.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        sys.exit("Could not verify the guest or API response.")
