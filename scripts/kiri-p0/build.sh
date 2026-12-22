#!/usr/bin/env bash
# Build only the local test tools. No installation, image push or cluster access.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "$(uname -sm)" != "Darwin arm64" ]]; then
    echo "The hybrid Kiri lab requires Apple Silicon." >&2
    exit 1
fi

cargo build --locked -p sbx --bin sbx
cargo build --locked -p sbx-gateway -p sbxd --example kiri_gateway --example kiri_vm

# Use the configured Linux cross compiler, or explicitly opt into Zig.
if [[ -n "${ZIG:-}" ]]; then
    export ZIG
    wrappers=$(mktemp -d)
    trap 'rm -f "$wrappers/cc" "$wrappers/ar"; rmdir "$wrappers"' EXIT
    cat >"$wrappers/cc" <<'CC'
#!/usr/bin/env bash
exec "$ZIG" cc -fsanitize-trap=undefined -target aarch64-linux-musl \
    "${@/--target=aarch64-unknown-linux-musl/--target=aarch64-linux-musl}"
CC
    cat >"$wrappers/ar" <<'AR'
#!/bin/sh
exec "$ZIG" ar "$@"
AR
    chmod 700 "$wrappers/cc" "$wrappers/ar"
    export CC_aarch64_unknown_linux_musl="$wrappers/cc"
    export AR_aarch64_unknown_linux_musl="$wrappers/ar"
    export CFLAGS_aarch64_unknown_linux_musl="-fsanitize-trap=undefined"
fi
cargo build --locked --target aarch64-unknown-linux-musl --release -p sbx-gateway --example kiri_gateway
