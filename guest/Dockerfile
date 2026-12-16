# syntax=docker/dockerfile:1.7
#
# Builds the guest kernel and root disk. Nothing from this file ships as a
# container image: the `export` stage writes Image, kernel.config and
# root.img to the host (docker build --output). See guest/build.sh.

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

FROM ${WOLFI} AS rootfs
COPY --chmod=0755 sbx-init /sbin/sbx-init

FROM ${WOLFI} AS disk
RUN apk add --no-cache e2fsprogs
COPY --from=rootfs / /rootfs
ARG ROOT_DISK_SIZE=1G
RUN mkfs.ext4 -q -L sbx-root -d /rootfs /root.img "${ROOT_DISK_SIZE}" \
 && e2fsck -fn /root.img

FROM scratch AS export
COPY --from=kernel /Image /kernel.config /
COPY --from=disk /root.img /
