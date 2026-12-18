# syntax=docker/dockerfile:1.7
#
# Builds the guest kernel and the builder VM's root disk for one guest
# architecture (GUEST_ARCH: arm64 or x86_64). Nothing from this file ships as
# a container image: the `export` stage writes the kernel (Image on arm64,
# vmlinux on x86_64), kernel.config, builder.img and sbx-init to the host
# (docker build --output). See guest/build.sh, which also supplies the kernel
# tarball as the `kernel-src` build context. Sandbox root disks are not built
# here: sbxd makes them from OCI template images inside a builder VM
# (crates/sbxd/src/templates.rs).
#
# --platform is the guest's (build.sh sets it). Nothing runs under emulation
# on a build host of the other architecture: the x86_64 kernel is
# cross-compiled with clang, and the builder disk is assembled from outside.

# Chainguard wolfi-base, pinned by digest (standard `containers`). Public
# cgr.dev/chainguard for now: the org registry cgr.dev/shebash.io needs a pull
# token on the build host. Switching registries is part of LAB-6.
ARG WOLFI=cgr.dev/chainguard/wolfi-base@sha256:cfff18f50a493b2187d38f35387a4ba2c906ecbc9fc80c3434fdb526837ed063
ARG GUEST_ARCH=arm64

# Kernel toolchains, one per guest architecture. KMAKE is the make
# invocation, KTARGET the image target and KIMAGE where make leaves it.
#
# arm64: gcc, on the guest's platform (native on Apple Silicon and on
# ubuntu-24.04-arm).
FROM ${WOLFI} AS toolchain-arm64
RUN apk add --no-cache build-base bc bison flex openssl-dev elfutils-dev perl linux-headers xz diffutils findutils
ENV KMAKE="make ARCH=arm64" KTARGET=Image KIMAGE=arch/arm64/boot/Image

# x86_64: clang and lld, on the build host's own platform. LLVM is a cross
# compiler for every target it was built with, so this is the same build on
# an arm64 Mac as on an x86_64 runner. The uncompressed vmlinux is the ELF
# Cloud Hypervisor loads (PVH entry).
FROM --platform=$BUILDPLATFORM ${WOLFI} AS toolchain-x86_64
RUN apk add --no-cache build-base clang lld llvm bc bison flex openssl-dev elfutils-dev perl linux-headers xz diffutils findutils
ENV KMAKE="make ARCH=x86_64 LLVM=1" KTARGET=vmlinux KIMAGE=vmlinux

FROM toolchain-${GUEST_ARCH} AS kernel
WORKDIR /src
ARG KERNEL_VERSION
COPY --from=kernel-src linux-${KERNEL_VERSION}.tar.xz /tmp/linux.tar.xz
RUN tar -xf /tmp/linux.tar.xz --strip-components=1 && rm /tmp/linux.tar.xz
ARG GUEST_ARCH
COPY kernel/sbx.config kernel/sbx-${GUEST_ARCH}.config /tmp/
RUN cat /tmp/sbx.config "/tmp/sbx-${GUEST_ARCH}.config" > sbx.config \
 && ${KMAKE} KCONFIG_ALLCONFIG=sbx.config allnoconfig >/dev/null \
 && missing="$(grep '^CONFIG_.*=y$' sbx.config | while read -r opt; do grep -qx "$opt" .config || echo "$opt"; done)" \
 && if [ -n "$missing" ]; then echo "kernel options that did not apply:"; echo "$missing"; exit 1; fi
RUN ${KMAKE} -j"$(nproc)" "${KTARGET}" \
 && mkdir /out \
 && cp "${KIMAGE}" "/out/${KTARGET}" \
 && cp .config /out/kernel.config

# The builder VM: formats template disks (e2fsprogs) and extracts the
# flattened image onto them (busybox tar). It boots with its root read-only.
# Its root is the guest platform's wolfi-base plus e2fsprogs, which apk
# installs into it from a container on the build host (--root, --arch), so
# a build host of the other architecture needs no emulation. apk then runs
# the package hooks in the tree (`busybox --install -s`, `ldconfig`), which
# it can only do natively. Cross, they are skipped: e2fsprogs adds no
# busybox applet, and the dynamic loader finds its libraries in /usr/lib,
# its default directory, without an ld.so.cache entry.
FROM ${WOLFI} AS builder-base

FROM --platform=$BUILDPLATFORM ${WOLFI} AS disk
ARG APK_ARCH BUILDARCH TARGETARCH
RUN apk add --no-cache e2fsprogs
COPY --from=builder-base / /rootfs
RUN if [ "${BUILDARCH}" = "${TARGETARCH}" ]; then hooks=""; else hooks="--no-scripts --no-commit-hooks"; fi \
 && apk add --no-cache --root /rootfs --arch "${APK_ARCH}" ${hooks} e2fsprogs
COPY --chmod=0755 sbx-init /rootfs/.sbx/sbx-init
ARG BUILDER_DISK_SIZE=512M
RUN mkfs.ext4 -q -L sbx-builder -d /rootfs /builder.img "${BUILDER_DISK_SIZE}" \
 && e2fsck -fn /builder.img

FROM scratch AS export
COPY --from=kernel /out/ /
COPY --from=disk /builder.img /
COPY --from=disk /rootfs/.sbx/sbx-init /sbx-init
