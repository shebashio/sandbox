#!/usr/bin/env bash
# Builds the guest kernel (Image), the builder VM disk (builder.img) and the
# guest init (sbx-init) into target/guest.
#
# The kernel source is fetched from kernel.org and checked against a pinned
# sha256 (taken from kernel.org's signed sha256sums.asc). The build runs in
# Docker; nothing is installed on the host.
set -euo pipefail

KERNEL_VERSION="6.18.68"
KERNEL_SHA256="9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${root}/target/guest"
ctx="${out}/context"
cache="${ctx}/cache"
tarball="${cache}/linux-${KERNEL_VERSION}.tar.xz"

mkdir -p "${cache}"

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

echo "==> building sbx-init (aarch64-unknown-linux-musl)"
(cd "${root}" && cargo build -q -p sbx-init --release --target aarch64-unknown-linux-musl)
cp "${root}/target/aarch64-unknown-linux-musl/release/sbx-init" "${ctx}/sbx-init"
cp -R "${root}/guest/kernel" "${ctx}/"

echo "==> building kernel and builder disk in Docker"
docker buildx build \
  --platform linux/arm64 \
  --file "${root}/guest/Dockerfile" \
  --build-arg "KERNEL_VERSION=${KERNEL_VERSION}" \
  --target export \
  --output "type=local,dest=${out}" \
  "${ctx}"

echo "==> guest assets in ${out}"
ls -lh "${out}/Image" "${out}/builder.img" "${out}/sbx-init"
