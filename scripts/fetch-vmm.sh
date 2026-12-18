#!/usr/bin/env bash
# fetch-vmm.sh ARCH OUTDIR
#
# Puts the pinned VMM helpers for ARCH (x86_64 or aarch64) into OUTDIR:
#   OUTDIR/cloud-hypervisor                      static release binary
#   OUTDIR/virtiofsd                             built from source at the tag
#   OUTDIR/licenses/cloud-hypervisor/LICENSE-*   licence texts shipped with them
#   OUTDIR/licenses/virtiofsd/LICENSE-*
#
# Versions, URLs and sha256s come from packaging/linux/versions.env. Every
# download is checked against its pinned sha256 and the virtiofsd tag against
# its pinned commit; any mismatch stops the script and leaves nothing behind.
#
# Runs on Linux of the same ARCH (virtiofsd is built natively) with git, curl,
# a C toolchain, pkg-config, libseccomp-dev and libcap-ng-dev. virtiofsd links
# libseccomp and libcap-ng statically, so it needs only glibc at run time.
#
# VIRTIOFSD_LINK=dynamic links them dynamically instead, for a local test
# host whose distribution ships no static libcap-ng (Fedora, RHEL). Release
# packages never use it.
set -euo pipefail

usage() { echo "usage: $0 x86_64|aarch64 OUTDIR" >&2; exit 2; }
[[ $# -eq 2 ]] || usage
arch="$1"
out="$2"
case "${arch}" in
  x86_64 | aarch64) ;;
  *) usage ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=packaging/linux/versions.env
source "${root}/packaging/linux/versions.env"

[[ "$(uname -s)" == Linux ]] || { echo "fetch-vmm.sh runs on Linux (virtiofsd is built from source)" >&2; exit 1; }
[[ "$(uname -m)" == "${arch}" ]] || { echo "fetch-vmm.sh builds natively: this host is $(uname -m), not ${arch}" >&2; exit 1; }

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

# fetch URL SHA256 DEST: download to DEST, or fail and remove it.
fetch() {
  local url="$1" want="$2" dest="$3" got
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${dest}.part" "${url}"
  got="$(sha256_of "${dest}.part")"
  if [[ "${got}" != "${want}" ]]; then
    rm -f "${dest}.part"
    echo "checksum mismatch for ${url}: got ${got}, want ${want}" >&2
    exit 1
  fi
  mv "${dest}.part" "${dest}"
}

mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
rm -rf "${out}/cloud-hypervisor" "${out}/virtiofsd" "${out}/licenses"
# Outside the repository: cargo would take the virtiofsd checkout for a
# member of this workspace.
work="$(mktemp -d)"
mkdir -p "${work}/licenses/cloud-hypervisor" "${work}/licenses/virtiofsd"
trap 'rm -rf "${work}"' EXIT

echo "==> Cloud Hypervisor ${CH_VERSION} (${arch})"
if [[ "${arch}" == x86_64 ]]; then
  asset="${CH_ASSET_X86_64}" sha="${CH_SHA256_X86_64}"
else
  asset="${CH_ASSET_AARCH64}" sha="${CH_SHA256_AARCH64}"
fi
fetch "${CH_URL_BASE}/${asset}" "${sha}" "${work}/cloud-hypervisor"
fetch "${CH_LICENSE_URL_BASE}/Apache-2.0.txt" "${CH_LICENSE_APACHE_SHA256}" \
  "${work}/licenses/cloud-hypervisor/LICENSE-APACHE"
fetch "${CH_LICENSE_URL_BASE}/BSD-3-Clause.txt" "${CH_LICENSE_BSD3_SHA256}" \
  "${work}/licenses/cloud-hypervisor/LICENSE-BSD-3-Clause"
chmod 755 "${work}/cloud-hypervisor"
"${work}/cloud-hypervisor" --version

echo "==> virtiofsd ${VIRTIOFSD_VERSION} (${arch})"
src="${work}/virtiofsd"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "${VIRTIOFSD_VERSION}" \
  "${VIRTIOFSD_GIT_URL}" "${src}"
got="$(git -C "${src}" rev-parse 'HEAD^{commit}')"
if [[ "${got}" != "${VIRTIOFSD_COMMIT}" ]]; then
  echo "virtiofsd ${VIRTIOFSD_VERSION} is commit ${got}, want ${VIRTIOFSD_COMMIT}" >&2
  exit 1
fi
# Static libseccomp and libcap-ng (from the -dev packages) keep the binary's
# run-time dependencies to glibc, like sbx and sbxd.
libdir() {
  local a
  a="$(cc -print-file-name="$1")"
  [[ "${a}" == /* ]] || { echo "${1} not found: install libseccomp-dev and libcap-ng-dev" >&2; exit 1; }
  dirname "${a}"
}
link="${VIRTIOFSD_LINK:-static}"
case "${link}" in
  static)
    seccomp_dir="$(libdir libseccomp.a)"
    capng_dir="$(libdir libcap-ng.a)"
    link_env=(LIBSECCOMP_LINK_TYPE=static "LIBSECCOMP_LIB_PATH=${seccomp_dir}"
      LIBCAPNG_LINK_TYPE=static "LIBCAPNG_LIB_PATH=${capng_dir}")
    ;;
  dynamic)
    echo "    linking libseccomp and libcap-ng dynamically: for this host only, not for packages"
    link_env=()
    ;;
  *) echo "VIRTIOFSD_LINK must be static or dynamic, not '${link}'" >&2; exit 2 ;;
esac
# With this repository's pinned compiler (rust-toolchain.toml).
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "${root}/rust-toolchain.toml")"
(
  cd "${src}"
  env RUSTUP_TOOLCHAIN="${toolchain}" "${link_env[@]}" \
    cargo build --quiet --release --locked \
      --target-dir "${work}/virtiofsd-target"
)
cp "${work}/virtiofsd-target/release/virtiofsd" "${work}/virtiofsd.bin"
cp "${src}/LICENSE-APACHE" "${src}/LICENSE-BSD-3-Clause" "${work}/licenses/virtiofsd/"
if [[ "${link}" == static ]] && readelf -d "${work}/virtiofsd.bin" | grep -E 'NEEDED.*(libseccomp|libcap-ng)'; then
  echo "virtiofsd links libseccomp or libcap-ng dynamically" >&2
  exit 1
fi
"${work}/virtiofsd.bin" --version

mv "${work}/licenses" "${out}/licenses"
install -m 755 "${work}/cloud-hypervisor" "${out}/cloud-hypervisor"
install -m 755 "${work}/virtiofsd.bin" "${out}/virtiofsd"
echo "==> ${out}"
ls -l "${out}/cloud-hypervisor" "${out}/virtiofsd"
