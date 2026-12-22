#!/bin/sh
# out/ceesshd-musl: the server as a static program, built from the source archive as a port builds it.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
"$root/tools/dist.sh" "$root/out/dist.tar.gz" > /dev/null
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$root/out/dist.tar.gz" -C "$work" --strip-components=1
make -s -j"$(nproc)" -C "$work" CC="${CC:-musl-gcc}" LDFLAGS="-static -s" ceesshd
cp "$work/ceesshd" "$root/out/ceesshd-musl"
