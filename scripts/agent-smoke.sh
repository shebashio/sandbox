#!/usr/bin/env bash
# Boots the agent templates on a real microVM and checks the private Docker
# engine and the agent launcher: `sbx run claude` installs Claude Code from npm
# on first use and runs it, dockerd starts at boot with its socket for the
# agent user, containers pull through the egress gateway and obey the policy,
# a running container survives stop/start (the VM is saved and resumed), and
# images and the installed CLI survive a cold boot;
# `sbx run codex` and `sbx run gemini` install and run theirs.
#
# The image is built here from templates/agent's lockfile (scripts/template.sh
# scan, which also Trivy-scans it) and served from a throwaway local registry,
# so this runs before the template is published. Needs docker, network access
# to Wolfi, npm and Docker Hub. Uses a throwaway SBX_HOME.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${root}/target/${PROFILE:-debug}"
guest="${root}/target/guest"
for f in Image builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || { echo "missing ${guest}/${f}; run 'make guest' first" >&2; exit 1; }
done

home="$(mktemp -d)"
work="$(mktemp -d)"
log="${home}/sbxd.log"
registry="sbx-smoke-registry-$$"
export SBX_HOME="${home}/h"
export SBX_SECRET_STORE=file
cleanup() {
  [[ -n "${pid:-}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null || true
  docker rm -f "${registry}" >/dev/null 2>&1 || true
  rm -rf "${home}" "${work}"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- sbxd log"; cat "${log}" >&2 || true; find "${SBX_HOME}" -name '*console.log' -exec sh -c 'echo "--- $1"; tail -50 "$1"' _ {} \; >&2; exit 1; }
# Virtualization restores a saved VM only while the user's session is unlocked.
session_locked() { [[ "$(ioreg -n Root -d1)" == *'"CGSSessionScreenIsLocked"=Yes'* ]]; }

echo "==> build and scan the agent image"
"${root}/scripts/template.sh" scan agent >/dev/null || fail "template.sh scan agent"
# The crane image template.sh pinned and verified.
crane="$(sed -n 's/^CRANE=//p' "${root}/scripts/template.sh")"
[[ "${crane}" == *@sha256:* ]] || fail "no pinned crane image in template.sh"
port=$(( 20000 + RANDOM % 20000 ))
docker run -d --rm --name "${registry}" -p "127.0.0.1:${port}:5000" "${crane}" registry serve --address :5000 >/dev/null \
  || fail "starting the local registry"
docker run --rm --network "container:${registry}" -v "${root}/target/templates:/t:ro" "${crane}" \
  push --insecure /t/agent-aarch64.tar localhost:5000/sandbox/agent:dev >/dev/null \
  || fail "pushing the agent image"
ref="localhost:${port}/sandbox/agent:dev"

"${bin}/sbxd" --guest-dir "${guest}" --log-pretty \
  --allow-unverified-templates --insecure-registry "localhost:${port}" --template "claude=${ref}" --template "codex=${ref}" --template "gemini=${ref}" \
  >"${log}" 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S "${SBX_HOME}/sbxd.sock" ]] && break; sleep 0.1; done
[[ -S "${SBX_HOME}/sbxd.sock" ]] || fail "sbxd did not start"

sbx() { "${bin}/sbx" --local "$@"; }
sbx policy init balanced >/dev/null || fail "policy init"

# Exercise ordinary global installs without the bootstrap flags. A successful
# npm exit alone is insufficient: a skipped postinstall can leave a broken CLI.
check_update() {
  local sandbox=$1 package=$2 command=$3
  sbx exec -T "${sandbox}" -- sh -ec '
    cd "$HOME"
    test "$(id -u)" -ne 0
    test "$(npm prefix -g)" = "$HOME/.local"
    test -w "$(npm root -g)"
    npm install -g --no-audit --no-fund "$1@latest"
    "$2" --version
    npm update -g --no-audit --no-fund "$1"
    "$2" --version
  ' sh "${package}" "${command}" < /dev/null || fail "global npm update: ${command}"
}

echo "==> sbx run claude (builds the disk, boots, installs Claude Code from npm)"
start=$(date +%s)
out="$(sbx run claude "${work}" -- --version < /dev/null 2>"${home}/run.err")" || fail "run claude: $(cat "${home}/run.err")"
echo "    ${out} (in $(( $(date +%s) - start ))s)"
[[ "${out}" == *"Claude Code"* ]] || fail "claude --version printed: ${out}"
grep -q "installing Claude Code" "${home}/run.err" || fail "no install on first run: $(cat "${home}/run.err")"
name="$(sbx ls | awk 'NR>1 {print $1; exit}')"
[[ "$(sbx exec -T "${name}" -- sh -c 'command -v claude' < /dev/null)" == "/home/agent/.local/bin/claude" ]] \
  || fail "claude not installed in the agent's home"

check_update "${name}" @anthropic-ai/claude-code claude

echo "==> docker engine"
dx() { sbx exec -T "${name}" -- "$@" < /dev/null; }
for _ in $(seq 60); do dx docker info >/dev/null 2>&1 && break; sleep 1; done
dx docker info >/dev/null 2>&1 || fail "dockerd not ready: $(sbx exec -T -u root "${name}" -- tail -30 /var/log/dockerd.log < /dev/null)"
# Docker 29 stores images in containerd's overlayfs snapshotter.
[[ "$(dx docker info --format '{{.Driver}} {{.CgroupVersion}}')" =~ ^overlay(fs|2)\ 2$ ]] \
  || fail "storage/cgroups: $(dx docker info --format '{{.Driver}} {{.CgroupVersion}}')"
[[ "$(dx stat -c %g /var/run/docker.sock)" == "$(dx id -g)" ]] || fail "socket is not the agent group's"
[[ "$(dx awk '$2 == "/var/lib/docker" {print $1, $3}' /proc/mounts)" == /dev/vd?" ext4" ]] \
  || fail "/var/lib/docker is not on the state disk: $(dx cat /proc/mounts)"
dx docker run --rm hello-world | grep -q "Hello from Docker!" || fail "docker run hello-world"
# Containers resolve through the sandbox gateway, so the policy applies.
dx docker run --rm busybox nslookup github.com >/dev/null || fail "an allowed name does not resolve in a container"
if dx docker run --rm busybox nslookup example.com >/dev/null 2>&1; then
  fail "a denied name resolves in a container"
fi
dx docker compose version >/dev/null || fail "docker compose"
dx docker buildx version >/dev/null || fail "docker buildx"

echo "==> stop / start"
# A plain stop saves the VM, so start resumes it with dockerd and its
# containers still running.
dx docker run -d --name keep busybox sleep 3600 >/dev/null || fail "starting a container"
sbx stop "${name}" >/dev/null && sbx start "${name}" >/dev/null || fail "restart"
if session_locked; then
  echo "    screen locked: the start cold-booted, so the container stopped"
  for _ in $(seq 60); do dx docker info >/dev/null 2>&1 && break; sleep 1; done
  [[ "$(dx docker inspect -f '{{.State.Running}}' keep)" == false ]] || fail "container state after the cold-boot fallback"
else
  [[ "$(dx docker inspect -f '{{.State.Running}}' keep)" == true ]] || fail "the container did not survive a resume"
fi
# A forced stop boots next time: dockerd starts again, images are on disk.
sbx stop --force "${name}" >/dev/null && sbx start "${name}" >/dev/null || fail "restart after --force"
for _ in $(seq 60); do dx docker info >/dev/null 2>&1 && break; sleep 1; done
[[ -n "$(dx docker image ls -q hello-world)" ]] || fail "images did not survive a cold boot"
[[ "$(dx docker inspect -f '{{.State.Running}}' keep)" == false ]] || fail "container state after a cold boot"
sbx run claude "${work}" -- --version < /dev/null 2>"${home}/run.err" >/dev/null || fail "second run"
! grep -q "installing" "${home}/run.err" || fail "Claude Code was installed again"

sbx rm --force "${name}" >/dev/null || fail "rm"

echo "==> codex, gemini"
for agent in codex gemini; do
  out="$(sbx run "${agent}" "${work}" -- --version < /dev/null 2>"${home}/run.err")" || fail "run ${agent}: $(cat "${home}/run.err")"
  [[ "${out}" =~ [0-9]+\.[0-9]+\.[0-9]+ ]] || fail "${agent} --version printed: ${out}"
  echo "    ${agent}: ${out}"
  name="$(sbx ls | awk -v a="-${agent}" 'NR>1 && index($1, a) {print $1; exit}')"
  if [[ ${agent} == codex ]]; then check_update "${name}" @openai/codex codex; fi
  sbx rm --force "${name}" >/dev/null || fail "rm ${agent}"
done
echo "PASS"
