#!/usr/bin/env bash
# Boots a real microVM through sbxd and checks exec, exit codes, stop and rm.
# Uses a throwaway SBX_HOME so it never touches your sandboxes.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${root}/target/${PROFILE:-debug}"
guest="${root}/target/guest"
[[ -f "${guest}/Image" && -f "${guest}/root.img" ]] || { echo "run 'make guest' first" >&2; exit 1; }

home="$(mktemp -d)"
work="$(mktemp -d)"
log="${home}/sbxd.log"
export SBX_HOME="${home}/h"
cleanup() {
  [[ -n "${pid:-}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null || true
  rm -rf "${home}" "${work}"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- sbxd log"; cat "${log}" >&2 || true; find "${SBX_HOME}" -name console.log -exec sh -c 'echo "--- $1"; cat "$1"' _ {} \; >&2; exit 1; }

"${bin}/sbxd" --guest-dir "${guest}" --log-pretty >"${log}" 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S "${SBX_HOME}/sbxd.sock" ]] && break; sleep 0.1; done
[[ -S "${SBX_HOME}/sbxd.sock" ]] || fail "sbxd did not start"

sbx() { "${bin}/sbx" "$@"; }

echo "==> doctor"
sbx doctor || fail "doctor"

echo "==> run (boots the VM)"
start=$(date +%s)
out="$(sbx run base "${work}" -- uname -sm < /dev/null)" || fail "run"
echo "    ${out} (in $(( $(date +%s) - start ))s)"
[[ "${out}" == "Linux aarch64" ]] || fail "unexpected uname: ${out}"

name="$(sbx ls | awk 'NR>1 {print $1; exit}')"

echo "==> exec"
[[ "$(sbx exec -T "${name}" -- sh -c 'echo $((6*7))' < /dev/null)" == "42" ]] || fail "exec output"
[[ "$(echo hello | sbx exec -T "${name}" -- cat)" == "hello" ]] || fail "stdin"
set +e; sbx exec -T "${name}" -- sh -c 'exit 3' < /dev/null; code=$?; set -e
[[ "${code}" == 3 ]] || fail "exit code ${code}, want 3"
[[ "$(sbx exec -T "${name}" -- cat /proc/sys/kernel/hostname < /dev/null)" == "${name}" ]] || fail "hostname"
skew=$(( $(sbx exec -T "${name}" -- date +%s < /dev/null) - $(date +%s) ))
(( skew > -5 && skew < 5 )) || fail "guest clock is ${skew}s off the host"
nics="$(sbx exec -T "${name}" -- sh -c 'ls /sys/class/net | grep -vx lo || true' < /dev/null)"
[[ -z "${nics}" ]] || fail "guest has network interfaces: ${nics}"

echo "==> stop / start / rm"
sbx stop "${name}" | grep -q stopped || fail "stop"
sbx start "${name}" >/dev/null || fail "restart"
sbx rm --force "${name}" >/dev/null || fail "rm"
[[ "$(sbx ls | wc -l | tr -d ' ')" == 1 ]] || fail "sandbox still listed"

echo "PASS"
