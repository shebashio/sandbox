#!/usr/bin/env bash
# Builds the guest for one architecture: the kernel, the builder VM disk
# (builder.img) and the guest init (sbx-init).
#
#   guest/build.sh [arm64|x86_64]     (default: $ARCH, else the build host's)
#
#   arch     kernel                    for
#   arm64    Image                     Virtualization.framework (macOS)
#   x86_64   vmlinux (ELF, PVH entry)  Cloud Hypervisor on KVM (Linux)
#
# The build host's own architecture goes to target/guest, which `make
# guest-install`, the smoke scripts and scripts/package.sh read; the other one
# to target/guest-<arch>, so both can sit side by side.
#
# The kernel source is fetched from kernel.org and checked against a pinned
# sha256 (taken from kernel.org's signed sha256sums.asc). The build runs in
# Docker, natively on either kind of build host; nothing is installed on the
# host.
set -euo pipefail

KERNEL_VERSION="6.18.68"
KERNEL_SHA256="9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"

host_arch() {
  case "$(uname -m)" in
    arm64 | aarch64) echo arm64 ;;
    x86_64 | amd64) echo x86_64 ;;
    *) echo "unsupported build host architecture $(uname -m)" >&2; exit 1 ;;
  esac
}

host="$(host_arch)"
arch="${1:-${ARCH:-${host}}}"
case "${arch}" in
  arm64)
    platform=linux/arm64 apk_arch=aarch64 rust_target=aarch64-unknown-linux-musl kernel=Image ;;
  x86_64)
    platform=linux/amd64 apk_arch=x86_64 rust_target=x86_64-unknown-linux-musl kernel=vmlinux ;;
  *)
    echo "unknown guest architecture '${arch}': use arm64 or x86_64" >&2
    exit 2 ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${arch}" == "${host}" ]]; then
  out="${root}/target/guest"
else
  out="${root}/target/guest-${arch}"
fi
ctx="${out}/context"
src="${root}/target/guest-src"
tarball="${src}/linux-${KERNEL_VERSION}.tar.xz"

mkdir -p "${ctx}" "${src}"
# Earlier builds kept the tarball inside the Docker context; move it out so
# it is not sent to Docker on every build.
if [[ -f "${ctx}/cache/linux-${KERNEL_VERSION}.tar.xz" && ! -f "${tarball}" ]]; then
  mv "${ctx}/cache/linux-${KERNEL_VERSION}.tar.xz" "${tarball}"
fi
rm -rf "${ctx}/cache"

sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }

if [[ ! -f "${tarball}" ]] || [[ "$(sha256_of "${tarball}")" != "${KERNEL_SHA256}" ]]; then
  echo "==> fetching Linux ${KERNEL_VERSION}"
  curl -fL --proto '=https' --tlsv1.2 -o "${tarball}.part" "${KERNEL_URL}"
  mv "${tarball}.part" "${tarball}"
fi
got="$(sha256_of "${tarball}")"
if [[ "${got}" != "${KERNEL_SHA256}" ]]; then
  echo "kernel tarball checksum mismatch: got ${got}, want ${KERNEL_SHA256}" >&2
  rm -f "${tarball}"
  exit 1
fi

echo "==> building sbx-init (${rust_target})"
(cd "${root}" && cargo build -q -p sbx-init --release --target "${rust_target}")
cp "${root}/target/${rust_target}/release/sbx-init" "${ctx}/sbx-init"
rm -rf "${ctx}/kernel"
cp -R "${root}/guest/kernel" "${ctx}/"

echo "==> building the ${arch} kernel and builder disk in Docker"
docker buildx build \
  --platform "${platform}" \
  --file "${root}/guest/Dockerfile" \
  --build-context "kernel-src=${src}" \
  --build-arg "KERNEL_VERSION=${KERNEL_VERSION}" \
  --build-arg "GUEST_ARCH=${arch}" \
  --build-arg "APK_ARCH=${apk_arch}" \
  --target export \
  --output "type=local,dest=${out}" \
  "${ctx}"

echo "==> ${arch} guest in ${out}"
ls -lh "${out}/${kernel}" "${out}/builder.img" "${out}/sbx-init"
