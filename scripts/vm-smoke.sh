#!/usr/bin/env bash
# Boots a real microVM through sbxd and checks template verification and conversion, exec, exit
# codes, the egress policy commands and the gateway that enforces them, workspace mounts and the agent user, --clone and fetching from it with
# git-remote-sbx, stop and rm. The first run pulls the `base` image and builds its disk
# in a builder VM, so it needs network access to ghcr.io and Sigstore's TUF CDN.
# Uses a throwaway SBX_HOME so it never touches your sandboxes.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
target="${CARGO_TARGET_DIR:-${root}/target}"
bin="${target}/${PROFILE:-debug}"
guest="${SBX_SMOKE_GUEST_DIR:-${root}/target/guest}"
# The guest follows the host's architecture (vz on Apple Silicon, kvm on
# Linux arm64 or x86_64), and so does its kernel's file name.
case "$(uname -m)" in
  x86_64) arch=x86_64 kernel=vmlinux ;;
  *) arch=aarch64 kernel=Image ;;
esac
if [[ "$(uname -s)" == Darwin ]]; then
  owner() { stat -f %u "$1"; }
  mode() { stat -f %Lp "$1"; }
else
  owner() { stat -c %u "$1"; }
  mode() { stat -c %a "$1"; }
fi
for f in "${kernel}" builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || { echo "missing ${guest}/${f}; run 'make guest' first" >&2; exit 1; }
done
# Host tools the checks use; without lsof a port check would pass vacuously.
for t in curl git lsof python3; do
  command -v "${t}" >/dev/null || { echo "missing ${t} on this host" >&2; exit 1; }
done

home="$(mktemp -d)"
work="$(mktemp -d)"
work2="$(mktemp -d)"
extra_ro="$(mktemp -d)"
extra_rw="$(mktemp -d)"
repo="$(mktemp -d)"
log="${home}/sbxd.log"
export SBX_HOME="${home}/h"
# Secrets in a file in the throwaway home, never your login keychain.
export SBX_SECRET_STORE=file
cleanup() {
  [[ -n "${http_pid:-}" ]] && kill "${http_pid}" 2>/dev/null || true
  [[ -n "${pid:-}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null || true
  rm -rf "${home}" "${work}" "${work2}" "${extra_ro}" "${extra_rw}" "${repo}"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- sbxd log"; cat "${log}" >&2 || true; find "${SBX_HOME}" -name '*console.log' -exec sh -c 'echo "--- $1"; cat "$1"' _ {} \; >&2; exit 1; }
# Virtualization restores a saved VM only while the user's session is unlocked.
session_locked() { [[ "$(uname -s)" == Darwin && "$(ioreg -n Root -d1)" == *'"CGSSessionScreenIsLocked"=Yes'* ]]; }

"${bin}/sbxd" --guest-dir "${guest}" --log-pretty >"${log}" 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S "${SBX_HOME}/sbxd.sock" ]] && break; sleep 0.1; done
[[ -S "${SBX_HOME}/sbxd.sock" ]] || fail "sbxd did not start"

sbx() { "${bin}/sbx" --local "$@"; }

echo "==> doctor"
sbx doctor || fail "doctor"

echo "==> policy"
set +e; refused="$(sbx run base "${work}" -- true < /dev/null 2>&1)"; code=$?; set -e
[[ ${code} != 0 && "${refused}" == *"sbx policy init"* ]] || fail "run without an egress policy was not refused: ${refused}"
sbx policy init balanced >/dev/null || fail "policy init"
sbx policy check network github.com >/dev/null || fail "balanced does not allow github.com"
set +e; sbx policy check network example.com >/dev/null; code=$?; set -e
[[ ${code} == 1 ]] || fail "check of a denied host exited ${code}, want 1"
[[ "$(sbx policy check network 169.254.169.254:80 || true)" == *"always blocked"* ]] || fail "metadata not hard-denied"
set +e; refused="$(sbx policy allow network example.com 2>&1)"; code=$?; set -e
[[ ${code} != 0 && "${refused}" == *"built-in"* ]] || fail "a built-in default was edited: ${refused}"
sbx policy create smoke --from balanced >/dev/null || fail "policy create"
sbx policy use smoke --default >/dev/null || fail "policy use --default"
sbx policy allow network example.com >/dev/null || fail "policy allow"
sbx policy check network example.com >/dev/null || fail "allowed host still denied"
sbx policy rm network --resource example.com >/dev/null || fail "policy rm"
sbx policy ls | grep -q '^Policy: smoke (custom, from balanced), the default' || fail "policy ls"
sbx policy show | grep -q '^smoke \*' || fail "policy show"

echo "==> run (pulls base, builds its disk, boots the VM)"
start=$(date +%s)
out="$(sbx run base "${work}" "${extra_ro}:/opt/extra:ro" "${extra_rw}" -- uname -sm < /dev/null)" || fail "run"
echo "    ${out} (in $(( $(date +%s) - start ))s)"
[[ "${out}" == "Linux ${arch}" ]] || fail "unexpected uname: ${out}"

name="$(sbx ls | awk 'NR>1 {print $1; exit}')"
id="$(sbx ls | awk 'NR>1 {print $2; exit}')"

echo "==> template"
grep -q '"image.verified"' "${log}" || grep -q 'image.verified' "${log}" || fail "base was not signature-verified"
grep 'image.verified' "${log}" | grep -q 'shebashio/sandbox/.github/workflows/templates.yml@refs/heads/main' \
  || fail "base was not verified against our template workflow"
set +e; refused="$(sbx run docker.io/library/alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab "${work2}" -- true < /dev/null 2>&1)"; code=$?; set -e
[[ ${code} != 0 && "${refused}" == *"no trust rule covers docker.io/library/alpine"* ]] || fail "unsigned image without a trust rule was not refused: ${refused}"
disks=("${SBX_HOME}"/templates/[0-9a-f]*.img)
[[ ${#disks[@]} == 1 && -f "${disks[0]}" ]] || fail "want one template disk, got: ${disks[*]}"
[[ -z "$(ls -A "${SBX_HOME}/templates/builds")" ]] || fail "builder left files behind"
[[ "$(sbx exec -T "${name}" -- sh -c '. /etc/os-release && echo $ID' < /dev/null)" == "wolfi" ]] || fail "root is not the wolfi image"
sbx exec -T "${name}" -- sh -c 'command -v bash git curl jq ssh sudo' < /dev/null >/dev/null || fail "base template tools missing"
[[ "$(sbx exec -T "${name}" -- sudo -n id -u < /dev/null)" == 0 ]] || fail "agent cannot sudo without a password"
[[ "$(sbx exec -T "${name}" -- cat /proc/1/comm < /dev/null)" == "sbx-init" ]] || fail "PID 1 is not sbx-init"
start=$(date +%s)
sbx run base "${work2}" -- true < /dev/null || fail "second run"
took=$(( $(date +%s) - start ))
echo "    second sandbox from the cached disk in ${took}s"
(( took < 10 )) || fail "second sandbox took ${took}s; template cache not used?"
disks=("${SBX_HOME}"/templates/[0-9a-f]*.img)
[[ ${#disks[@]} == 1 ]] || fail "template disk was rebuilt"
second="$(sbx ls | awk -v n="${name}" 'NR>1 && $1 != n {print $1; exit}')"
sbx rm --force "${second}" >/dev/null || fail "rm second"

echo "==> exec"
[[ "$(sbx exec -T "${name}" -- sh -c 'echo $((6*7))' < /dev/null)" == "42" ]] || fail "exec output"
[[ "$(echo hello | sbx exec -T "${name}" -- cat)" == "hello" ]] || fail "stdin"
set +e; sbx exec -T "${name}" -- sh -c 'exit 3' < /dev/null; code=$?; set -e
[[ "${code}" == 3 ]] || fail "exit code ${code}, want 3"
[[ "$(sbx exec -T "${name}" -- cat /proc/sys/kernel/hostname < /dev/null)" == "${name}" ]] || fail "hostname"
sbx exec -T "${name}" -- cat /etc/hosts < /dev/null | grep -Fq "127.0.1.1 ${name} " \
  || fail "guest hostname missing from /etc/hosts"
skew=$(( $(sbx exec -T "${name}" -- date +%s < /dev/null) - $(date +%s) ))
(( skew > -5 && skew < 5 )) || fail "guest clock is ${skew}s off the host"

echo "==> network"
nics="$(sbx exec -T "${name}" -- sh -c 'ls /sys/class/net | grep -vx lo || true' < /dev/null)"
[[ "${nics}" == eth0 ]] || fail "guest network interfaces: ${nics:-none}, want eth0"
[[ "$(sbx exec -T "${name}" -- grep '^nameserver' /etc/resolv.conf < /dev/null)" == "nameserver 10.0.2.2" ]] \
  || fail "resolv.conf does not name the gateway"
# curl's exit codes: 6 could not resolve, 7 connection refused.
gcurl() { set +e; sbx exec -T "${name}" -- curl -sS -m 10 -o /dev/null -w '%{http_code}' "$@" < /dev/null 2>/dev/null; echo " $?"; set -e; }
[[ "$(gcurl https://api.github.com/zen)" == "200 0" ]] || fail "allowed HTTPS (balanced: api.github.com) failed"
[[ "$(gcurl https://example.com/)" == *" 6" ]] || fail "a denied name resolved"
sbx policy allow network example.com:443 >/dev/null || fail "policy allow example.com:443"
[[ "$(gcurl https://example.com/)" == "200 0" ]] || fail "a newly allowed name is not reachable"
[[ "$(gcurl http://example.com/)" == *" 7" ]] || fail "an allowed name on a denied port was not refused"
sbx policy rm network --resource example.com:443 >/dev/null || fail "policy rm example.com:443"
plog="$(sbx policy log "${name}")"
[[ "$(sed -n '/^BLOCKED/,/^ALLOWED/p' <<<"${plog}")" == *"example.com (lookup)"* ]] || fail "policy log: denied lookup not under BLOCKED: ${plog}"
[[ "$(sed -n '/^BLOCKED/,/^ALLOWED/p' <<<"${plog}")" == *"example.com:80 "* ]] || fail "policy log: denied port not under BLOCKED: ${plog}"
[[ "$(sed -n '/^ALLOWED/,$p' <<<"${plog}")" == *"api.github.com:443"* ]] || fail "policy log: allowed HTTPS not under ALLOWED: ${plog}"
sbx policy log --json | python3 -c '
import json, sys
log = json.load(sys.stdin)
gh = [e for e in log["allowed"] if e["host"] == "api.github.com" and e["port"] == 443]
assert gh and gh[0]["bytes_down"] > 0 and gh[0]["sni"] == "api.github.com", gh
assert any(e["host"] == "example.com" and e["lookup"] for e in log["blocked"]), log["blocked"]
' || fail "policy log --json"
sbx policy reset --force >/dev/null && sbx policy init allow-all >/dev/null || fail "switch to allow-all"
[[ "$(gcurl https://example.com/)" == "200 0" ]] || fail "allow-all does not allow example.com"
for raw in http://169.254.169.254/ http://192.168.1.1/ http://10.0.2.2:22/ http://127.0.0.1/; do
  [[ "$(gcurl "${raw}")" == *" 7" ]] || fail "${raw} reachable under allow-all"
done
if sbx exec -T -u root "${name}" -- sh -c 'command -v ping' < /dev/null >/dev/null; then
  sbx exec -T -u root "${name}" -- ping -c 1 -W 2 1.1.1.1 < /dev/null >/dev/null 2>&1 && fail "ping got through"
fi
# The host, through host.docker.internal, only with a localhost:PORT rule.
port=$(( 20000 + RANDOM % 20000 ))
python3 -m http.server "${port}" --bind 127.0.0.1 --directory "${work}" >/dev/null 2>&1 &
http_pid=$!
sleep 1
[[ "$(gcurl "http://host.docker.internal:${port}/")" == *" 7" ]] || fail "host port reachable without a localhost rule"
sbx policy allow network --sandbox "${name}" "localhost:${port}" >/dev/null || fail "policy allow localhost:${port}"
[[ "$(gcurl "http://host.docker.internal:${port}/")" == "200 0" ]] || fail "host port not reachable with a localhost rule"
kill "${http_pid}" 2>/dev/null || true
wait "${http_pid}" 2>/dev/null || true
http_pid=
sbx policy reset --force >/dev/null && sbx policy init balanced >/dev/null || fail "back to balanced"

echo "==> secrets"
placeholder=gho_sbxproxymanaged000000000000000000000
fake=gho_notarealtoken0123456789abcdef012345
[[ "$(sbx secret ls)" == "No secrets stored."* ]] || fail "secret ls is not empty"
printf '%s\n' "${fake}" | sbx secret set github >/dev/null 2>&1 || fail "secret set github"
set +e; printf 'other-value-123\n' | sbx secret set github >/dev/null 2>&1; code=$?; set -e
[[ ${code} != 0 ]] || fail "a piped secret replaced the stored one without --force"
sbx secret ls | grep -Eq '^\(global\) +github +\(stored\)' || fail "secret ls: $(sbx secret ls)"
sbx secret ls --json | grep -q "${fake}" && fail "secret ls --json shows the value"
# The sandbox holds the placeholder; the value is nowhere in it.
[[ "$(sbx exec -T "${name}" -- sh -c 'echo $GH_TOKEN' < /dev/null)" == "${placeholder}" ]] \
  || fail "GH_TOKEN in the sandbox is not the placeholder"
sbx exec -T -u root "${name}" -- sh -c 'cat /proc/[0-9]*/environ; env' < /dev/null 2>/dev/null \
  | tr '\0' '\n' | grep -q "${fake}" && fail "the secret value is inside the sandbox"
# Only the service's own hosts are opened, with the sandbox's CA; others are not.
issuer() { sbx exec -T "${name}" -- sh -c "curl -sv -m 10 -o /dev/null https://$1/ 2>&1 | grep -i 'issuer:'" < /dev/null || true; }
[[ "$(issuer api.github.com)" == *"sbx sandbox ${id} CA"* ]] || fail "api.github.com not intercepted: $(issuer api.github.com)"
[[ "$(issuer registry.npmjs.org)" != *"sbx sandbox"* ]] || fail "registry.npmjs.org was intercepted"
# Re-encrypted to the real api.github.com, verified with the host's trust settings.
[[ "$(gcurl https://api.github.com/zen)" == "200 0" ]] || fail "intercepted HTTPS to api.github.com failed"
# The placeholder is swapped for the stored value: GitHub refuses the fake
# token (401), and the log says the github secret went out.
[[ "$(gcurl -H "Authorization: Bearer ${placeholder}" https://api.github.com/user)" == "401 0" ]] \
  || fail "request with the placeholder did not reach GitHub"
# A connection is logged once it closes, which can trail curl's exit.
logged_secret() {
  sbx policy log --json | python3 -c '
import json, sys
log = json.load(sys.stdin)
sys.exit(0 if any(e["host"] == "api.github.com" and "github" in e["secrets"] for e in log["allowed"]) else 1)
'
}
for _ in 1 2 3 4 5 6 7 8 9 10; do logged_secret && break; sleep 1; done
logged_secret || fail "policy log does not record the github secret: $(sbx policy log --json)"
# A placeholder outside its header is refused by the gateway.
[[ "$(gcurl "https://api.github.com/user?access_token=${placeholder}")" == "403 0" ]] \
  || fail "a placeholder in the URL was not refused"
# Removing it takes effect at once.
sbx secret rm github 2>/dev/null || fail "secret rm"
[[ -z "$(sbx exec -T "${name}" -- sh -c 'echo $GH_TOKEN' < /dev/null)" ]] || fail "GH_TOKEN still set after rm"
[[ "$(issuer api.github.com)" != *"sbx sandbox"* ]] || fail "api.github.com still intercepted after rm"

echo "==> ports"
# A server in the guest on 0.0.0.0 (the template has none: build a tiny one
# and run it from the shared workspace), published on an OS-picked host port.
(cd "${root}" && cargo build -q -p sbx-init --example smoke_server --target "${arch}-unknown-linux-musl") \
  || fail "building the guest test server"
cp "${target}/${arch}-unknown-linux-musl/debug/examples/smoke_server" "${work}/smoke_server"
guest_server() {
  sbx exec -T "${name}" -- sh -c "setsid nohup '$(cd "${work}" && pwd -P)/smoke_server' 8080 from-guest-server >/dev/null 2>&1 &" < /dev/null
}
guest_server || fail "starting a server in the guest"
# From the host; the guest server may take a moment to come up.
hcurl() { curl -sS -m 10 --retry 5 --retry-all-errors --retry-delay 1 "$@"; }
[[ "$(sbx port ls "${name}")" == *"No published ports"* ]] || fail "port ls before publishing"
sbx port publish "${name}" 8080 >/dev/null || fail "port publish"
pub="$(sbx port ls "${name}" --json | python3 -c 'import json,sys; p=json.load(sys.stdin)[0]; assert p["state"]=="active" and p["host_ip"]=="127.0.0.1", p; print(p["bound_port"])')" \
  || fail "port ls --json"
[[ "$(hcurl "http://127.0.0.1:${pub}/")" == from-guest-server ]] || fail "published port does not reach the guest server"
lsof -nP -iTCP:"${pub}" -sTCP:LISTEN | grep -q "127.0.0.1:${pub} (LISTEN)" || fail "published port not bound to loopback only"
[[ "$(sbx ls)" == *"127.0.0.1:${pub}->8080/tcp4"* ]] || fail "sbx ls does not show the port"
fixed=$(( 20000 + RANDOM % 20000 ))
sbx port publish "${name}" "${fixed}:8080" >/dev/null || fail "port publish ${fixed}:8080"
[[ "$(hcurl "http://127.0.0.1:${fixed}/")" == from-guest-server ]] || fail "fixed host port does not reach the guest"
set +e; sbx port publish "${name}" 9090/udp >/dev/null 2>&1; code=$?; set -e
[[ ${code} != 0 ]] || fail "a UDP port was accepted"
[[ "$(sbx port unpublish "${name}" "${pub}:8080")" == "unpublished 127.0.0.1:${pub}->8080/tcp4" ]] || fail "port unpublish"
set +e; curl -sS -m 5 -o /dev/null "http://127.0.0.1:${pub}/" 2>/dev/null; code=$?; set -e
[[ ${code} == 7 ]] || fail "an unpublished port still answers (curl exit ${code})"

echo "==> workspaces"
# Host paths as the guest sees them: canonical, so /var -> /private/var on macOS.
ws="$(cd "${work}" && pwd -P)"
rw="$(cd "${extra_rw}" && pwd -P)"
uid="$(id -u)"
[[ "$(sbx exec -T "${name}" -- pwd < /dev/null)" == "${ws}" ]] || fail "cwd is not the workspace at its host path"
[[ "$(sbx exec -T "${name}" -- sh -c 'id -un; id -u; echo $HOME' < /dev/null)" == $'agent\n'"${uid}"$'\n/home/agent' ]] \
  || fail "commands do not run as agent with the host uid"
[[ "$(sbx exec -T -u root "${name}" -- id -u < /dev/null)" == 0 ]] || fail "-u root"
[[ "$(sbx exec -T -w /opt/extra "${name}" -- pwd < /dev/null)" == /opt/extra ]] || fail "-w"
set +e; sbx exec -T -u nobody "${name}" -- true < /dev/null 2>/dev/null; code=$?; set -e
[[ ${code} != 0 ]] || fail "unknown user was accepted"
mounts="$(sbx exec -T "${name}" -- cat /proc/mounts < /dev/null)"
grep -q "^ws0 ${ws} virtiofs rw," <<<"${mounts}" || fail "primary not mounted rw: ${mounts}"
grep -q "^ws1 /opt/extra virtiofs ro," <<<"${mounts}" || fail "extra not mounted ro: ${mounts}"
grep -q "^ws2 ${rw} virtiofs rw," <<<"${mounts}" || fail "second extra not at its host path: ${mounts}"
echo from-host > "${work}/h.txt"
[[ "$(sbx exec -T "${name}" -- cat h.txt < /dev/null)" == from-host ]] || fail "host write not visible in guest"
sbx exec -T "${name}" -- sh -c 'echo from-guest > g.txt && echo more >> h.txt' < /dev/null || fail "guest write"
[[ "$(cat "${work}/g.txt")" == from-guest && "$(tail -1 "${work}/h.txt")" == more ]] || fail "guest write not visible on host"
[[ "$(owner "${work}/g.txt")" == "${uid}" ]] || fail "guest-created file not owned by the host user"
sbx exec -T -u root "${name}" -- sh -c 'echo root > r.txt' < /dev/null || fail "root write"
[[ "$(owner "${work}/r.txt")" == "${uid}" ]] || fail "root-created file owned by $(owner "${work}/r.txt") on the host"
echo ro > "${extra_ro}/ro.txt"
[[ "$(sbx exec -T "${name}" -- cat /opt/extra/ro.txt < /dev/null)" == ro ]] || fail "read-only extra not readable"
set +e; sbx exec -T -u root "${name}" -- sh -c 'echo x > /opt/extra/new' < /dev/null 2>/dev/null; code=$?; set -e
[[ ${code} != 0 && ! -e "${extra_ro}/new" ]] || fail "read-only extra accepted a write"
sbx exec -T "${name}" -- sh -c "echo rw > '${rw}/rw.txt'" < /dev/null || fail "write second extra"
[[ "$(cat "${extra_rw}/rw.txt")" == rw ]] || fail "second extra write not visible on host"
set +e; refused="$(sbx run base "${work}" "${extra_rw}:ro" -- true < /dev/null 2>&1)"; code=$?; set -e
[[ ${code} != 0 && "${refused}" == *"sbx rm"* ]] || fail "changed mounts on an existing sandbox were not refused: ${refused}"
set +e; refused="$(sbx run base "${HOME}" -- true < /dev/null 2>&1)"; code=$?; set -e
[[ ${code} != 0 ]] || fail "home directory accepted as a workspace"

echo "==> state disk"
[[ -f "$(echo "${SBX_HOME}"/templates/state-*.img)" ]] || fail "no cached empty state disk"
mounts="$(sbx exec -T "${name}" -- cat /proc/mounts < /dev/null)"
grep -q "^/dev/vdb /.sbx/state ext4" <<<"${mounts}" || fail "state disk not mounted: ${mounts}"
grep -q " /root ext4" <<<"${mounts}" || fail "/root not on the state disk"
grep -q " /var/lib/docker ext4" <<<"${mounts}" || fail "/var/lib/docker not on the state disk"
grep -q " /home ext4" <<<"${mounts}" || fail "/home not on the state disk"
sbx exec -T -u root "${name}" -- sh -c 'echo kept > /root/marker && echo kept > /var/lib/docker/marker' < /dev/null || fail "write state"
sbx exec -T "${name}" -- sh -c 'echo kept > ~/marker' < /dev/null || fail "write agent home"

echo "==> command monitor"
[[ "$(sbx inspect --json "${name}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["monitor"])')" == on ]] \
  || fail "command monitor not on: $(sbx inspect "${name}" | grep -i monitor)"
token="smoke$RANDOM$RANDOM"
sbx exec -T "${name}" -- sh -c "TOKEN=${token}; ls /tmp >/dev/null; env false; /bin/echo --password=${token} >/dev/null; curl -sS -m 3 -H 'Authorization: Bearer ${token}' https://smoke.invalid/ 2>/dev/null; uname -m >/dev/null" < /dev/null \
  || fail "exec for the monitor"
activity_has() { sbx activity "${name}" --json -n 1000 | python3 -c "$1" "${token}"; }
for _ in $(seq 20); do activity_has '
import json, sys
ev = [json.loads(l) for l in sys.stdin]
# Earlier network checks also ran curl. Wait for the final command of
# this monitor probe and its matching exit before asserting the sequence.
completed = {e["exec_seq"] for e in ev if e["kind"] == "exit"}
assert any(e["kind"] == "exec" and e["argv"] == ["uname", "-m"]
           and e["seq"] in completed for e in ev)
' 2>/dev/null && break; sleep 0.25; done
activity_has '
import json, sys
token = sys.argv[1]
raw = sys.stdin.read()
assert token not in raw, "a redacted value reached the host"
ev = [json.loads(l) for l in raw.splitlines()]
execs = {e["seq"]: e for e in ev if e["kind"] == "exec"}
assert any("TOKEN=[redacted]; ls /tmp" in a for e in execs.values() for a in e["argv"]), "missing shell separator after redaction"
def ran(prog):
    found = [e for e in execs.values() if e["argv"][:1] == [prog]]
    assert found, (prog, "not recorded", [e["argv"] for e in execs.values()])
    return found[-1]
ls = ran("ls")
assert ls["session"] == "exec" and ls["session_pid"] > 0 and ls["cwd"], ls
ends = {e["exec_seq"]: e for e in ev if e["kind"] == "exit"}
f = ran("false")
assert ends.get(f["seq"], {}).get("code") == 1, ("false did not exit 1", ends.get(f["seq"]))
env = ran("env")
assert env["pid"] == f["pid"] and env["seq"] not in ends, ("env did not become false in place", env, f)
assert ran("/bin/echo")["argv"][1] == "--password=[redacted]", ran("/bin/echo")["argv"]
assert any("Bearer [redacted]" in a for a in ran("curl")["argv"]), ran("curl")["argv"]
# The last command of sh -c runs in the process of the shell, and its exit
# is its own even when it is seen before its exec.
u = ran("uname")
assert u["session"] == "exec" and ends.get(u["seq"], {}).get("code") == 0, ("uname", u, ends.get(u["seq"]))
' || fail "sbx activity: $(sbx activity "${name}" -n 30)"
[[ "$(sbx activity "${name}" --failed)" == *" false"* ]] || fail "activity --failed does not list false"
if find "${SBX_HOME}" -name '*console.log' -exec grep -lE 'cannot lock the audit|command monitor unavailable|cannot add the exec rule' {} + | grep -q .; then
  fail "the guest monitor did not start cleanly"
fi

echo "==> stop / start / rm"
# A plain stop saves the VM; start resumes it, memory (tmpfs) and all. The vz
# driver always can; kvm only where virtiofsd can hand its state over.
saves=1
if [[ "$(uname -s)" != Darwin ]] && ! sbx doctor 2>/dev/null | grep -q 'resumes where it was'; then
  # CI sets SBX_SMOKE_REQUIRE_RESUME=1 so that a host losing resume support
  # fails instead of quietly checking the cold boot.
  [[ "${SBX_SMOKE_REQUIRE_RESUME:-0}" != 1 ]] || fail "resume required, but sbx doctor says this host cannot resume: $(sbx doctor 2>&1)"
  saves=0
fi
sbx exec -T "${name}" -- sh -c 'echo resumed > /tmp/resume-marker' < /dev/null || fail "writing the tmpfs marker"
sbx stop "${name}" | grep -q stopped || fail "stop"
if (( saves )); then
  # A file (vz) or a directory (kvm).
  [[ -e "${SBX_HOME}/sandboxes/${id}/vm.state" ]] || fail "stop did not save the VM"
fi
[[ "$(sbx port ls "${name}")" == *"127.0.0.1:${fixed}->8080/tcp4  inactive"* ]] || fail "published port not kept (inactive) while stopped"
set +e; curl -sS -m 5 -o /dev/null "http://127.0.0.1:${fixed}/" 2>/dev/null; code=$?; set -e
[[ ${code} == 7 ]] || fail "a stopped sandbox's port still answers (curl exit ${code})"
sbx start "${name}" >/dev/null || fail "restart"
start_mode() { grep 'sandbox.start' "${log}" | tail -1 | sed $'s/\x1b\\[[0-9;]*m//g' | grep -o 'mode="[a-z]*"'; }
if (( ! saves )); then
  echo "    this host's virtiofsd cannot hand its state over: checking a cold boot instead of a resume"
  [[ "$(start_mode)" == 'mode="boot"' ]] || fail "start without resume support: $(start_mode)"
  guest_server || fail "restarting the guest server"
elif session_locked; then
  # Virtualization decrypts a saved VM with a Secure Enclave key that only
  # works while the session is unlocked: start falls back to a cold boot.
  echo "    screen locked: checking the cold-boot fallback instead of a resume"
  [[ "$(start_mode)" == 'mode="boot"' ]] || fail "start while locked: $(start_mode)"
  grep -q 'sandbox.resume_skipped' "${log}" || fail "the skipped resume was not logged"
  guest_server || fail "restarting the guest server"
else
  [[ "$(start_mode)" == 'mode="resume"' ]] || fail "start did not resume the saved VM: $(start_mode)"
  [[ "$(sbx exec -T "${name}" -- cat /tmp/resume-marker < /dev/null)" == resumed ]] || fail "guest memory not restored"
fi
[[ ! -e "${SBX_HOME}/sandboxes/${id}/vm.state" ]] || fail "saved VM kept after resuming"
# The monitor picks up where it was: new programs, and nothing twice.
sbx exec -T "${name}" -- uname -n < /dev/null >/dev/null || fail "exec after restart"
for _ in $(seq 20); do sbx activity "${name}" -n 5 | grep -q 'uname -n' && break; sleep 0.25; done
sbx activity "${name}" --json -n 4000 | python3 -c '
import json, sys
ev = [json.loads(l) for l in sys.stdin]
keys = [(e["boot_id"], e["seq"]) for e in ev]
assert len(keys) == len(set(keys)), "an event was delivered twice"
assert any(e["kind"] == "exec" and e["argv"] == ["uname", "-n"] for e in ev), "nothing recorded after restart"
' || fail "activity after restart"
# The guest server kept running through the save; the new gateway reaches it.
[[ "$(hcurl "http://127.0.0.1:${fixed}/")" == from-guest-server ]] || fail "published port not back after resume"
[[ "$(sbx exec -T "${name}" -- curl -sS -m 10 -o /dev/null -w '%{http_code}' https://github.com < /dev/null)" == 200 ]] \
  || fail "no network after resume"
# A forced stop saves nothing: the next start boots, from the disks only.
sbx stop --force "${name}" >/dev/null || fail "stop --force"
[[ ! -e "${SBX_HOME}/sandboxes/${id}/vm.state" ]] || fail "stop --force saved the VM"
sbx start "${name}" >/dev/null || fail "restart after --force"
[[ "$(start_mode)" == 'mode="boot"' ]] || fail "start after --force did not boot: $(start_mode)"
sbx exec -T "${name}" -- test ! -e /tmp/resume-marker < /dev/null || fail "tmpfs survived a cold boot"
guest_server || fail "restarting the guest server"
[[ "$(hcurl "http://127.0.0.1:${fixed}/")" == from-guest-server ]] || fail "published port not back after restart"
[[ "$(sbx exec -T -u root "${name}" -- cat /root/marker /var/lib/docker/marker /home/agent/marker < /dev/null)" == $'kept\nkept\nkept' ]] || fail "state did not survive stop/start"
[[ "$(sbx exec -T "${name}" -- cat h.txt < /dev/null)" == $'from-host\nmore' ]] || fail "workspace not remounted after restart"
sbx rm --force "${name}" >/dev/null || fail "rm"
lsof -nP -iTCP:"${fixed}" -sTCP:LISTEN >/dev/null && fail "rm did not release the published port"
[[ "$(sbx ls | wc -l | tr -d ' ')" == 1 ]] || fail "sandbox still listed"

echo "==> clone"
g() { git -C "${repo}" -c user.name=host -c user.email=host@example.invalid "$@"; }
g init -q -b main
echo one > "${repo}/a.txt"
g add a.txt && g commit -qm one
echo dirty > "${repo}/uncommitted.txt"
sbx run --clone base "${repo}" -- true < /dev/null || fail "run --clone"
cname="$(sbx ls | awk 'NR>1 {print $1; exit}')"
remote="sandbox-${cname}"
rp="$(cd "${repo}" && pwd -P)"
[[ "$(g config --get "remote.${remote}.url")" == "sbx::${cname}" ]] || fail "host remote ${remote} not added"
mounts="$(sbx exec -T "${cname}" -- cat /proc/mounts < /dev/null)"
grep -q "^ws0 /run/sandbox/source virtiofs ro," <<<"${mounts}" || fail "source not mounted read-only: ${mounts}"
grep -q " ${rp} ext4 " <<<"${mounts}" || fail "clone not at the workspace path: ${mounts}"
[[ "$(sbx exec -T "${cname}" -- git log --format=%s < /dev/null)" == one ]] || fail "clone does not have the host history"
[[ "$(sbx exec -T "${cname}" -- git branch --show-current < /dev/null)" == main ]] || fail "clone not on the host's branch"
sbx exec -T "${cname}" -- test ! -e uncommitted.txt < /dev/null || fail "uncommitted host file is in the clone"
sbx exec -T "${cname}" -- sh -c 'echo two > b.txt && git add b.txt && git -c user.name=agent -c user.email=agent@example.invalid commit -qm two' < /dev/null \
  || fail "commit in the sandbox"
[[ ! -e "${repo}/b.txt" ]] || fail "agent's change reached the host working tree"
set +e; sbx exec -T -u root "${cname}" -- sh -c 'echo x > /run/sandbox/source/x' < /dev/null 2>/dev/null; code=$?; set -e
[[ ${code} != 0 && ! -e "${repo}/x" ]] || fail "host repository writable from the sandbox"
PATH="${bin}:${PATH}" g fetch -q "${remote}" || fail "git fetch ${remote}"
[[ "$(g log --format=%s "${remote}/main")" == $'two\none' ]] || fail "agent's commit not fetched"
[[ ! -e "${repo}/b.txt" && "$(g log -1 --format=%s)" == one ]] || fail "fetch changed the host checkout"
set +e; refused="$(PATH="${bin}:${PATH}" g push "${remote}" main 2>&1)"; code=$?; set -e
[[ ${code} != 0 && "${refused}" == *"not supported"* ]] || fail "push into the sandbox was not refused: ${refused}"
sbx stop "${cname}" >/dev/null && sbx start "${cname}" >/dev/null || fail "restart clone"
[[ "$(sbx exec -T "${cname}" -- git log -1 --format=%s < /dev/null)" == two ]] || fail "clone did not survive stop/start"
sbx rm --force "${cname}" >/dev/null || fail "rm clone"
! g config --get "remote.${remote}.url" >/dev/null || fail "rm left remote ${remote} behind"

if [[ ${SBX_SMOKE_FLEET:-0} == 1 ]]; then
  echo "==> SSH fleet (loopback, authenticated API, CLI, save/resume)"
  SBX_BIN="${bin}/sbx" "${root}/scripts/fleet-loopback.sh" "${SBX_HOME}/sbxd.sock" || fail "fleet smoke"
fi

echo "==> audit"
# Everything above went into the hash-chained audit log; the chain holds and
# the stored secret's value never appears in it.
sbx audit verify | grep -q '^audit log intact' || fail "audit verify: $(sbx audit verify 2>&1)"
audit="${SBX_HOME}/audit/audit.jsonl"
for kind in daemon.start policy.init sandbox.create image.verified sandbox.exec sandbox.stop \
  sandbox.start secret.set secret.remove gateway.conn port.publish sandbox.remove guest.exec guest.exit; do
  grep -q "\"kind\":\"${kind}\"" "${audit}" || fail "no ${kind} in the audit log"
done
grep -q "${fake}" "${audit}" && fail "the secret value is in the audit log"
[[ "$(mode "${audit}")" == 600 ]] || fail "audit log is not owner-only"

echo "PASS"
