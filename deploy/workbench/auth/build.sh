#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
rev=8da42b2348b0351c6284a2940a9c5eec3d4cd3fd
src=$(mktemp -d ./source.XXXXXXXX)
trap 'rm -rf -- "$src"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --max-time 120 \
    "https://codeload.github.com/authelia/authelia/tar.gz/$rev" -o "$src/source.tgz"
echo "00dce2ae35720e60b99ed390b148e80b7a5abeba26bdb71193eae6b4b3959423  $src/source.tgz" | sha256sum -c -
tar xzf "$src/source.tgz" -C "$src" --strip-components=1
docker build --platform linux/amd64 -t sbx-authelia:4.39.28-p1 -f Dockerfile "$src"
