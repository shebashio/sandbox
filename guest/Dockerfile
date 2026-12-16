# syntax=docker/dockerfile:1.7
#
# Builds the guest kernel and the builder VM's root disk. Nothing from this
# file ships as a container image: the `export` stage writes Image,
# kernel.config, builder.img and sbx-init to the host (docker build --output).
# See guest/build.sh. Sandbox root disks are not built here: sbxd makes them
# from OCI template images inside a builder VM (crates/sbxd/src/templates.rs).

# Chainguard wolfi-base, pinned by digest (standard `containers`). Public
# cgr.dev/chainguard for now: the org registry cgr.dev/shebash.io needs a pull
# token on the build host. Switching registries is part of LAB-6.
ARG WOLFI=cgr.dev/chainguard/wolfi-base@sha256:cfff18f50a493b2187d38f35387a4ba2c906ecbc9fc80c3434fdb526837ed063

FROM ${WOLFI} AS kernel
RUN apk add --no-cache build-base bc bison flex openssl-dev elfutils-dev perl linux-headers xz diffutils findutils
WORKDIR /src
ARG KERNEL_VERSION
COPY cache/linux-${KERNEL_VERSION}.tar.xz /tmp/linux.tar.xz
RUN tar -xf /tmp/linux.tar.xz --strip-components=1 && rm /tmp/linux.tar.xz
COPY kernel/sbx.config /src/sbx.config
RUN make ARCH=arm64 KCONFIG_ALLCONFIG=sbx.config allnoconfig >/dev/null \
 && missing="$(grep '^CONFIG_.*=y$' sbx.config | while read -r opt; do grep -qx "$opt" .config || echo "$opt"; done)" \
 && if [ -n "$missing" ]; then echo "kernel options that did not apply:"; echo "$missing"; exit 1; fi
RUN make ARCH=arm64 -j"$(nproc)" Image \
 && cp arch/arm64/boot/Image /Image \
 && cp .config /kernel.config

# The builder VM: formats template disks (e2fsprogs) and extracts the
# flattened image onto them (busybox tar). It boots with its root read-only.
FROM ${WOLFI} AS builder
RUN apk add --no-cache e2fsprogs
COPY --chmod=0755 sbx-init /.sbx/sbx-init

FROM ${WOLFI} AS disk
RUN apk add --no-cache e2fsprogs
COPY --from=builder / /rootfs
ARG BUILDER_DISK_SIZE=512M
RUN mkfs.ext4 -q -L sbx-builder -d /rootfs /builder.img "${BUILDER_DISK_SIZE}" \
 && e2fsck -fn /builder.img

FROM scratch AS export
COPY --from=kernel /Image /kernel.config /
COPY --from=disk /builder.img /
COPY --from=builder /.sbx/sbx-init /sbx-init
