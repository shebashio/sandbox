#!/usr/bin/env bash
# Builds the Linux release for this host's architecture into target/dist:
#   sbx-<version>-linux-<arch>.tar.gz          tarball with install.sh
#   shebash-sbx_<version>-1_<amd64|arm64>.deb  cargo-deb
#   shebash-sbx-<version>-1.<arch>.rpm         cargo-generate-rpm
#   SHA256SUMS-linux-<arch>
#
# Layout (packages under /usr, the tarball under its PREFIX):
#   bin/{sbx,sbxd,git-remote-sbx}
#   libexec/sbx/{cloud-hypervisor,virtiofsd}
#   share/sbx/guest/{Image|vmlinux,kernel.config,builder.img,sbx-init}
#   share/sbx/apparmor/shebash-sbx-virtiofsd   (.deb postinst installs it)
#   lib/systemd/user/sbxd.service
#   share/doc/sbx/third-party/{cloud-hypervisor,virtiofsd}/LICENSE-*
#
# Runs on Linux (x86_64 or aarch64), natively: build on the oldest glibc the
# packages support (Ubuntu 22.04). Needs cargo-deb and cargo-generate-rpm
# (versions pinned in .github/workflows/release.yml), plus what
# scripts/fetch-vmm.sh needs.
#
# Environment:
#   GUEST_DIR  guest for this arch (default target/guest)
#   VMM_DIR    output of scripts/fetch-vmm.sh (default target/vmm/<arch>;
#              fetched if it does not hold both helpers)
#   VERSION    package version (default: the sbx crate's)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "${root}"

[[ "$(uname -s)" == Linux ]] || { echo "package-linux.sh runs on Linux" >&2; exit 1; }
arch="$(uname -m)"
case "${arch}" in
  x86_64) kernel=vmlinux ;;
  aarch64) kernel=Image ;;
  *) echo "unsupported architecture ${arch}" >&2; exit 1 ;;
esac

meta="$(cargo metadata --no-deps --format-version 1)"
version="${VERSION:-$(python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "sbx"))' <<<"${meta}")}"
target_dir="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])' <<<"${meta}")"
guest="${GUEST_DIR:-${root}/target/guest}"
vmm="${VMM_DIR:-${root}/target/vmm/${arch}}"
dist="${root}/target/dist"
# cargo-deb and cargo-generate-rpm read `target/release/` in the asset lists
# in crates/sbx/Cargo.toml as the real target directory.
pkgdir="${target_dir}/release/linux-pkg"
pkgroot="${pkgdir}/root"
name="sbx-${version}-linux-${arch}"
tarroot="${pkgdir}/${name}"
# The newest glibc symbol version the binaries may need: RHEL 9's.
max_glibc=2.34

for f in "${kernel}" kernel.config builder.img sbx-init; do
  [[ -f "${guest}/${f}" ]] || { echo "missing ${guest}/${f}: the ${arch} guest (make guest)" >&2; exit 1; }
done
for tool in cargo-deb cargo-generate-rpm; do
  command -v "${tool}" >/dev/null || { echo "${tool} not found (cargo install --locked ${tool})" >&2; exit 1; }
done

if [[ ! -x "${vmm}/cloud-hypervisor" || ! -x "${vmm}/virtiofsd" ]]; then
  scripts/fetch-vmm.sh "${arch}" "${vmm}"
fi

echo "==> building ${name}"
# A package always carries the browser UI: no web/dist (make web) is an error.
SBX_WEB_REQUIRE_UI=1 cargo build --release --locked -p sbx -p sbxd
bins=("${target_dir}/release/sbx" "${target_dir}/release/sbxd" "${target_dir}/release/git-remote-sbx")
[[ "$("${bins[0]}" --version)" == "sbx ${version}" ]] || { echo "sbx --version does not say ${version}" >&2; exit 1; }

echo "==> checking glibc symbol versions (<= ${max_glibc})"
for b in "${bins[@]}" "${vmm}/virtiofsd"; do
  need="$(objdump -T "${b}" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/GLIBC_//' | sort -uV | tail -n1)"
  if [[ "$(printf '%s\n%s\n' "${need}" "${max_glibc}" | sort -V | tail -n1)" != "${max_glibc}" ]]; then
    echo "$(basename "${b}") needs glibc ${need}; build on an older distro (Ubuntu 22.04)" >&2
    exit 1
  fi
  echo "    $(basename "${b}"): glibc ${need}"
done

# stage PREFIX EXECSTART: the install tree under PREFIX.
stage() {
  local p="$1" exec_start="$2"
  install -d "${p}/bin" "${p}/libexec/sbx" "${p}/share/sbx/guest" "${p}/share/sbx/apparmor" \
    "${p}/lib/systemd/user" "${p}/share/doc/sbx/third-party"
  install -m 755 "${bins[@]}" "${p}/bin/"
  install -m 755 "${vmm}/cloud-hypervisor" "${vmm}/virtiofsd" "${p}/libexec/sbx/"
  install -m 644 "${guest}/${kernel}" "${guest}/kernel.config" "${guest}/builder.img" "${p}/share/sbx/guest/"
  install -m 755 "${guest}/sbx-init" "${p}/share/sbx/guest/"
  install -m 644 packaging/linux/apparmor/shebash-sbx-virtiofsd "${p}/share/sbx/apparmor/"
  sed "s|^ExecStart=.*|ExecStart=${exec_start}|" packaging/linux/sbxd.service > "${p}/lib/systemd/user/sbxd.service"
  chmod 644 "${p}/lib/systemd/user/sbxd.service"
  cp -R "${vmm}/licenses/." "${p}/share/doc/sbx/third-party/"
  find "${p}/share/doc" -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
}

rm -rf "${pkgdir}"
mkdir -p "${dist}"
rm -f "${dist}/${name}.tar.gz" "${dist}"/shebash-sbx[-_]*.{deb,rpm} "${dist}/SHA256SUMS-linux-${arch}"

echo "==> tarball"
# Unpacked by hand, the tarball's unit points at /usr/local; install.sh
# rewrites ExecStart for the PREFIX it installs into.
stage "${tarroot}" /usr/local/bin/sbxd
sed -e "s/@VERSION@/${version}/g" -e "s/@ARCH@/${arch}/g" packaging/linux/install.sh > "${tarroot}/install.sh"
chmod 755 "${tarroot}/install.sh"
tar -C "${pkgdir}" --owner=0 --group=0 --numeric-owner --sort=name \
  -czf "${dist}/${name}.tar.gz" "${name}"

echo "==> .deb and .rpm"
stage "${pkgroot}/usr" /usr/bin/sbxd
deb_version=()
rpm_version=()
if [[ -n "${VERSION:-}" ]]; then
  deb_version=(--deb-version "${VERSION}-1")
  rpm_version=(--set-metadata "version = \"${VERSION}\"")
fi
cargo deb -p sbx --no-build --no-strip "${deb_version[@]}" --output "${dist}/"
cargo generate-rpm -p crates/sbx "${rpm_version[@]}" --output "${dist}/"

rm -rf "${pkgdir}"
(
  cd "${dist}"
  sha256sum -- "${name}.tar.gz" shebash-sbx[-_]"${version}"*.deb shebash-sbx-"${version}"*.rpm \
    > "SHA256SUMS-linux-${arch}"
  cat "SHA256SUMS-linux-${arch}"
)
echo "==> ${dist}"
