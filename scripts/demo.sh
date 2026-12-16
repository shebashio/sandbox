#!/usr/bin/env bash
# Records docs/assets/demo.gif, the README's demo, against a real microVM.
#
# Starts a throwaway sbxd, pulls the published `claude` template (signature
# checked as usual), installs Claude Code and caches hello-world in the
# sandbox, stops it, then lets vhs type docs/assets/demo.tape. The API key
# stored for the demo is a fake one: the recording shows the placeholder the
# agent sees, never a value. Needs vhs, the IBM Plex Mono font, network access
# to ghcr.io, npm and Docker Hub, and an unlocked screen (Virtualization only
# restores a saved VM while the session is unlocked).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${root}/target/${PROFILE:-debug}"
guest="${root}/target/guest"

fail() { echo "demo: $*" >&2; exit 1; }
for f in Image builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || fail "missing ${guest}/${f}; run 'make guest' first"
done
command -v vhs >/dev/null || fail "vhs not found (brew install vhs)"
[[ "$(ioreg -n Root -d1)" != *'"CGSSessionScreenIsLocked"=Yes'* ]] \
  || fail "the screen is locked; resume needs an unlocked session"

home="$(mktemp -d)"
work="${home}/webapp"
log="${home}/sbxd.log"
export SBX_HOME="${home}/h"
export SBX_SECRET_STORE=file
cleanup() {
  "${bin}/sbx" rm --force webapp-claude >/dev/null 2>&1 || true
  [[ -n "${pid:-}" ]] && kill "${pid}" 2>/dev/null && wait "${pid}" 2>/dev/null || true
  rm -rf "${home}"
}
trap cleanup EXIT

mkdir -p "${work}"
git -C "${work}" init -q
printf 'console.log("hello from webapp")\n' >"${work}/index.js"

"${bin}/sbxd" --guest-dir "${guest}" --log-pretty >"${log}" 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S "${SBX_HOME}/sbxd.sock" ]] && break; sleep 0.1; done
[[ -S "${SBX_HOME}/sbxd.sock" ]] || { cat "${log}" >&2; fail "sbxd did not start"; }

sbx() { "${bin}/sbx" "$@"; }
echo "==> preparing the sandbox (template pull, Claude Code install, hello-world)"
sbx policy init balanced >/dev/null
printf '%s' 'sk-ant-api03-demo-not-a-real-key' | sbx secret set anthropic >/dev/null
(cd "${work}" && sbx run claude . -- --version </dev/null >/dev/null)
# shellcheck disable=SC2016 # expanded in the guest
sbx exec -T webapp-claude -- sh -c 'for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 1; done; docker pull -q hello-world' </dev/null >/dev/null
# Stopped without a saved state, so the recording starts with a cold boot.
# --force pulls the plug: flush the image layers first.
sbx exec -T -u root webapp-claude -- sync </dev/null
sbx stop --force webapp-claude >/dev/null

echo "==> recording"
cd "${root}"
PATH="${bin}:${PATH}" DEMO_DIR="${work}" vhs docs/assets/demo.tape
echo "wrote docs/assets/demo.gif"
