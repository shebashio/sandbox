#!/usr/bin/env bash
# Boots a real microVM through sbxd and checks template verification and conversion, exec, exit
# codes, stop and rm. The first run pulls the `base` image and builds its disk
# in a builder VM, so it needs network access to ghcr.io and Sigstore's TUF CDN.
# Uses a throwaway SBX_HOME so it never touches your sandboxes.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${root}/target/${PROFILE:-debug}"
guest="${root}/target/guest"
for f in Image builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || { echo "missing ${guest}/${f}; run 'make guest' first" >&2; exit 1; }
done

home="$(mktemp -d)"
work="$(mktemp -d)"
work2="$(mktemp -d)"
log="${home}/sbxd.log"
export SBX_HOME="${home}/h"
cleanup() {
  [[ -n "${pid:-}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null || true
  rm -rf "${home}" "${work}" "${work2}"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- sbxd log"; cat "${log}" >&2 || true; find "${SBX_HOME}" -name '*console.log' -exec sh -c 'echo "--- $1"; cat "$1"' _ {} \; >&2; exit 1; }

"${bin}/sbxd" --guest-dir "${guest}" --log-pretty >"${log}" 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S "${SBX_HOME}/sbxd.sock" ]] && break; sleep 0.1; done
[[ -S "${SBX_HOME}/sbxd.sock" ]] || fail "sbxd did not start"

sbx() { "${bin}/sbx" "$@"; }

echo "==> doctor"
sbx doctor || fail "doctor"

echo "==> run (pulls base, builds its disk, boots the VM)"
start=$(date +%s)
out="$(sbx run base "${work}" -- uname -sm < /dev/null)" || fail "run"
echo "    ${out} (in $(( $(date +%s) - start ))s)"
[[ "${out}" == "Linux aarch64" ]] || fail "unexpected uname: ${out}"

name="$(sbx ls | awk 'NR>1 {print $1; exit}')"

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
sbx exec -T "${name}" -- sh -c 'command -v bash git curl jq ssh' < /dev/null >/dev/null || fail "base template tools missing"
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
skew=$(( $(sbx exec -T "${name}" -- date +%s < /dev/null) - $(date +%s) ))
(( skew > -5 && skew < 5 )) || fail "guest clock is ${skew}s off the host"
nics="$(sbx exec -T "${name}" -- sh -c 'ls /sys/class/net | grep -vx lo || true' < /dev/null)"
[[ -z "${nics}" ]] || fail "guest has network interfaces: ${nics}"

echo "==> state disk"
[[ -f "$(echo "${SBX_HOME}"/templates/state-*.img)" ]] || fail "no cached empty state disk"
mounts="$(sbx exec -T "${name}" -- cat /proc/mounts < /dev/null)"
grep -q "^/dev/vdb /.sbx/state ext4" <<<"${mounts}" || fail "state disk not mounted: ${mounts}"
grep -q " /root ext4" <<<"${mounts}" || fail "/root not on the state disk"
grep -q " /var/lib/docker ext4" <<<"${mounts}" || fail "/var/lib/docker not on the state disk"
sbx exec -T "${name}" -- sh -c 'echo kept > /root/marker && echo kept > /var/lib/docker/marker' < /dev/null || fail "write state"

echo "==> stop / start / rm"
sbx stop "${name}" | grep -q stopped || fail "stop"
sbx start "${name}" >/dev/null || fail "restart"
[[ "$(sbx exec -T "${name}" -- cat /root/marker /var/lib/docker/marker < /dev/null)" == $'kept\nkept' ]] || fail "state did not survive stop/start"
sbx rm --force "${name}" >/dev/null || fail "rm"
[[ "$(sbx ls | wc -l | tr -d ' ')" == 1 ]] || fail "sandbox still listed"

echo "PASS"
