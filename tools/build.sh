#!/bin/sh
# Builds ceesshd into unix/out/ceesshd: `tools/build.sh`, or `tools/build.sh -g` for a debug build.
# _GNU_SOURCE: ceesafec compiles with -std=c11, under which the C library's headers leave out most of POSIX.
set -e
cd "$(dirname "$0")/../unix"
[ -f ceesafe.lock ] || ceesafec fetch
exec ceesafec build --split --cflag -D_GNU_SOURCE "$@"
