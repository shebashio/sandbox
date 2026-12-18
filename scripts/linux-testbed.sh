#!/usr/bin/env bash
# linux-testbed.sh up|test|shell|down [DISTRO...]
#
# Linux test hosts for the kvm driver, as Lima VMs on an Apple Silicon Mac
# (vz with nested virtualization, so /dev/kvm works inside; M3 or later,
# macOS 15 or later). DISTRO is one or more of ubuntu-24.04, debian-12 and
# fedora; the default is all three. Each VM is `sbx-<distro>` and sees this
# repository read-only at the same path.
#
#   up     create, provision (build tools, Rust, the kvm group) and start
#   test   build, clippy and test the workspace, fetch the pinned helpers
#          (scripts/fetch-vmm.sh) and run scripts/vm-smoke.sh against them
#   shell  a login shell in one VM, in the repository
#   down   delete the VMs
#
# The smoke test boots the guest in target/guest, so run `make guest` on the
# Mac first. Builds go to ~/target inside each VM (the repository is
# read-only there), so nothing here writes to your checkout.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
all=(ubuntu-24.04 debian-12 fedora)

usage() { echo "usage: $0 up|test|shell|down [ubuntu-24.04|debian-12|fedora ...]" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
cmd="$1"
shift
distros=("$@")
[[ ${#distros[@]} -gt 0 ]] || distros=("${all[@]}")
for d in "${distros[@]}"; do
  [[ " ${all[*]} " == *" ${d} "* ]] || { echo "unknown distro ${d}" >&2; usage; }
done
command -v limactl >/dev/null || { echo "needs Lima: brew install lima" >&2; exit 1; }

vm() { echo "sbx-$1"; }

# Runs a bash script (stdin) as the VM's user, in the repository.
in_vm() { limactl shell --workdir "${root}" "$(vm "$1")" -- bash -l -s; }

provision() {
  in_vm "$1" <<'EOF'
set -euo pipefail
. /etc/os-release
case "${ID}" in
  ubuntu | debian)
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      build-essential pkg-config libseccomp-dev libcap-ng-dev git curl lsof python3 >/dev/null
    ;;
  fedora | rhel | rocky | almalinux)
    sudo dnf install -y -q gcc make pkgconf-pkg-config libseccomp-devel libcap-ng-devel \
      git curl lsof python3 >/dev/null
    ;;
  *) echo "no provisioning for ${ID}" >&2; exit 1 ;;
esac
# /dev/kvm belongs to the kvm group; the group takes effect at the next login
# (the VM is restarted after this).
getent group kvm >/dev/null || sudo groupadd --system kvm
sudo usermod -aG kvm "${USER}"
# Rust as rust-toolchain.toml pins it (rustup reads that file on first use).
if ! command -v rustup >/dev/null && [[ ! -x "${HOME}/.cargo/bin/rustup" ]]; then
  curl -fsSL --proto '=https' --tlsv1.2 https://sh.rustup.rs | sh -s -- -y --default-toolchain none --profile minimal
fi
# Keep the user's systemd manager (and sbxd, if installed) running without a login.
sudo loginctl enable-linger "${USER}"
touch "${HOME}/.sbx-testbed-provisioned"
EOF
}

# Whether provisioning finished (it writes a marker last).
# shellcheck disable=SC2016 # expanded in the VM
provisioned() { limactl shell "$(vm "$1")" -- sh -c 'test -e "${HOME}/.sbx-testbed-provisioned"' 2>/dev/null; }

up() {
  local d="$1" name
  name="$(vm "${d}")"
  if limactl list -q | grep -qx "${name}"; then
    echo "==> ${name} exists; starting it"
    limactl start "${name}" >/dev/null
    # A provisioning run that did not finish (a stalled mirror) runs again.
    provisioned "${d}" && return
  else
    echo "==> creating ${name}"
    limactl create --tty=false --name "${name}" \
      --vm-type vz --set '.nestedVirtualization = true' \
      --cpus 4 --memory 8 --disk 60 \
      --mount-only "${root}" \
      "template:${d}" >/dev/null
    limactl start "${name}" >/dev/null
  fi
  echo "==> provisioning ${name}"
  provision "${d}"
  # The kvm group needs a new login session.
  limactl stop "${name}" >/dev/null
  limactl start "${name}" >/dev/null
  [[ -e "${root}/target/guest/Image" ]] || echo "    note: no guest in target/guest yet; run 'make guest' before '$0 test'"
}

test_vm() {
  local d="$1"
  echo "==> ${d}"
  in_vm "${d}" <<'EOF'
set -euo pipefail
. "${HOME}/.cargo/env"
export CARGO_TARGET_DIR="${HOME}/target"
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "no access to /dev/kvm (is nested virtualization on?)" >&2; exit 1; }
cargo clippy -q --workspace --all-targets -- -D warnings
cargo test -q --workspace
cargo build -q -p sbx -p sbxd
if [[ -z "${SBX_CH:-}" || -z "${SBX_VIRTIOFSD:-}" ]]; then
  [[ -x scripts/fetch-vmm.sh ]] || { echo "needs scripts/fetch-vmm.sh, or SBX_CH and SBX_VIRTIOFSD set in the VM" >&2; exit 1; }
  # Fedora ships no static libcap-ng: link this test host's virtiofsd dynamically.
  [[ "$(cc -print-file-name=libcap-ng.a)" == /* ]] || export VIRTIOFSD_LINK=dynamic
  [[ -x "${HOME}/vmm/cloud-hypervisor" && -x "${HOME}/vmm/virtiofsd" ]] || scripts/fetch-vmm.sh "$(uname -m)" "${HOME}/vmm"
  export SBX_CH="${HOME}/vmm/cloud-hypervisor" SBX_VIRTIOFSD="${HOME}/vmm/virtiofsd"
fi
PATH="${CARGO_TARGET_DIR}/debug:${PATH}" scripts/vm-smoke.sh
EOF
}

case "${cmd}" in
  up) for d in "${distros[@]}"; do up "${d}"; done ;;
  test)
    failed=()
    for d in "${distros[@]}"; do test_vm "${d}" || failed+=("${d}"); done
    if [[ ${#failed[@]} -gt 0 ]]; then
      echo "FAILED on: ${failed[*]}" >&2
      exit 1
    fi
    echo "PASS on: ${distros[*]}"
    ;;
  shell)
    [[ ${#distros[@]} -eq 1 ]] || { echo "shell takes one distro" >&2; exit 2; }
    exec limactl shell --workdir "${root}" "$(vm "${distros[0]}")"
    ;;
  down) for d in "${distros[@]}"; do limactl delete --force "$(vm "${d}")" 2>/dev/null || true; done ;;
  *) usage ;;
esac
