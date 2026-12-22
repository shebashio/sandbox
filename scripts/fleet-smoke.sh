#!/usr/bin/env bash
# Opt-in only. See docs/fleet-smoke.md for the exclusive-use requirement.
set -euo pipefail
umask 077
ulimit -c 0

die() { printf 'fleet-smoke: %s\n' "$*" >&2; exit 1; }
[[ $# == 5 && $1 == --real-host ]] ||
  die "usage: $0 --real-host SSH_ALIAS ABS_CONFIG REMOTE_SOCKET REMOTE_WORKSPACE"
alias_name=$2 config=$3 socket=$4 workspace=$5
[[ $alias_name =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || die "expected a trusted SSH alias"
[[ $config == /* && -f $config && -r $config ]] || die "expected an absolute readable SSH config"
# Passed as a remote shell argument. Reject shell syntax and ambiguous mount paths.
[[ $workspace =~ ^/[-a-zA-Z0-9_./]+$ ]] || die "expected a dedicated absolute remote directory"
[[ $socket == /* ]] || die "expected an absolute remote socket"
sbx_bin=${SBX_BIN:-sbx}
for tool in "$sbx_bin" ssh jq python3; do
  command -v "$tool" >/dev/null || die "missing $tool"
done
name="fleet-smoke-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
# Match sbxd::daemon::sandbox_id. The SSH check below requires a canonical path.
id=$(python3 -c 'import hashlib,sys; print(hashlib.sha256((sys.argv[1]+"\nbase").encode()).hexdigest()[:12])' "$workspace")
home=$(mktemp -d /tmp/sbx-fleet.XXXXXXXX)
owned=false
controller() { "$sbx_bin" --local --home "$home" "$@"; }
remote() { controller --host smoke "$@" </dev/null; }
inventory() { remote ls --json; }

check_owner() {
  inventory | jq -e --arg id "$id" --arg name "$name" --arg path "$workspace" '
    [ .[] | select(.id == $id or .name == $name) ] |
    length == 1 and .[0].id == $id and .[0].name == $name and
    .[0].workspace == $path and .[0].template == "base"' >/dev/null
}

cleanup() {
  local status=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ $owned == true ]]; then
    if ! check_owner || ! remote rm --force "$name"; then
      printf 'Cleanup unconfirmed. Inspect %s (%s) on %s manually.\n' "$name" "$id" "$alias_name" >&2
      status=1
    fi
  fi
  rm -rf -- "$home"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

controller host approve trusted "$alias_name" --config "$config" --socket "$socket"
controller host add smoke trusted
controller host probe smoke
ssh_opts=(-F "$config" -T -S none -o BatchMode=yes -o StrictHostKeyChecking=yes
  -o ForwardAgent=no -o ControlMaster=no -o ControlPersist=no -o ForkAfterAuthentication=no
  -o PermitLocalCommand=no -o RemoteCommand=none -o ProxyCommand=none -o KnownHostsCommand=none
  -o ExitOnForwardFailure=yes -o ConnectTimeout=10 -o ConnectionAttempts=1)
ssh "${ssh_opts[@]}" -o ClearAllForwardings=yes -- "$alias_name" "sh -s -- $workspace" <<'REMOTE' ||
set -eu
cd -P "$1"
[ "$(pwd -P)" = "$1" ] && [ -r . ] && [ -w . ] || exit 1
entries=$(ls -Aq .)
[ -z "$entries" ]
REMOTE
  die "workspace must be canonical, writable and empty"

printf 'Testing %s (%s) on %s\n' "$name" "$id" "$alias_name"
inventory | jq -e --arg id "$id" --arg name "$name" --arg path "$workspace" '
  type == "array" and all(.[]; .id != $id and .name != $name and .workspace != $path)' >/dev/null ||
  die "inventory unavailable or workspace, ID or name already in use"

# run would start an existing sandbox before we could check its identity.
python3 -I - "$sbx_bin" "$home" "$name" "$workspace" "$id" <<'PY' ||
import http.client
import json
import queue
import re
import signal
import subprocess
import sys
import threading

binary, home, name, workspace, expected_id = sys.argv[1:]
stage = "controller startup"


def interrupt(*_):
    raise KeyboardInterrupt


def capture(pipe, launch):
    # Keep draining diagnostics so a full pipe cannot block the controller.
    for line in pipe:
        match = re.fullmatch(rb"http://127\.0\.0\.1:(\d+)/#t=([0-9a-f]{64})", line.strip())
        if match:
            launch.put(match.groups())
    launch.put(None)


def run(server):
    global stage
    launch = queue.Queue()
    threading.Thread(target=capture, args=(server.stderr, launch), daemon=True).start()
    port, token = launch.get(timeout=30)
    headers = {"Content-Type": "application/json", "X-Sbx-Request": "1",
               "Origin": f"http://127.0.0.1:{int(port)}"}

    def api(method, path, data=None, expected=200):
        global stage
        stage = method + " " + path
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=600)
        try:
            conn.request(method, "/api/v1" + path,
                         None if data is None else json.dumps(data), headers)
            response = conn.getresponse()
            body = response.read()
            if response.status != expected:
                stage += f" returned HTTP {response.status}, expected {expected}"
                raise ValueError
            if path == "/session":
                headers["Cookie"] = response.getheader("Set-Cookie").split(";", 1)[0]
            if expected == 200:
                return json.loads(body)
        finally:
            conn.close()

    api("POST", "/session", {"token": token.decode()}, 204)
    del token

    def route(host):
        if host["name"] != "smoke" or host["profile"] != "trusted" or not re.fullmatch(
                "[0-9a-f]{32}", host["generation"]):
            raise ValueError
        return "/hosts/smoke/" + host["generation"]

    original, = api("GET", "/hosts")["hosts"]
    old = route(original)
    api("DELETE", old, expected=204)
    current = route(api("POST", "/hosts", {"name": "smoke", "profile": "trusted"}))
    if api("POST", current + "/probe", {})["ok"] is not True:
        raise ValueError
    rpc = "/rpc/Sandboxes/"
    api("POST", old + rpc + "List", {}, 404)
    existing = api("POST", current + rpc + "List", {}).get("sandboxes", [])
    if any(s["id"] == expected_id or s["name"] == name or s["workspace"] == workspace
           for s in existing):
        raise ValueError
    request = {"name": name, "workspace": workspace, "template": "base"}
    created = api("POST", current + rpc + "Create", request)
    if created["id"] != expected_id or any(created[k] != v for k, v in request.items()):
        raise ValueError


for sig in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, interrupt)
try:
    server = subprocess.Popen([binary, "--local", "--home", home, "web", "--no-open"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, start_new_session=True)
    try:
        run(server)
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
except (Exception, KeyboardInterrupt):
    # Neither raw controller output nor HTTP exceptions are safe to print.
    sys.exit("Fleet smoke failed during " + stage)
PY
  die "Create unconfirmed. Inspect $name ($id) manually. No automatic removal."
owned=true
check_owner
remote start "$name"
marker="/dev/shm/$name"
# shellcheck disable=SC2016 # Positional parameters belong to the guest shell.
remote exec -T "$name" -- sh -ec 'set -C; printf "%s" "$1" > "$2"' sh "$name" "$marker"
stopped=$(remote stop "$name")
[[ $stopped == "$name stopped" ]] || die "sandbox did not report stopped"
remote start "$name"
value=$(remote exec -T "$name" -- cat "$marker")
[[ $value == "$name" ]] || die "volatile marker did not survive resume"
remote stop "$name"
check_owner
remote rm "$name"
owned=false
inventory | jq -e --arg id "$id" --arg name "$name" '
  type == "array" and all(.[]; .id != $id and .name != $name)' >/dev/null
echo "PASS: fleet create, exec, resume and removal"
