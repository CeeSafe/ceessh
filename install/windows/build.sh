#!/bin/sh
# Builds the icon's program and the settings window for Windows, with their icon, on Linux or macOS with ceesafec and zig:
#
#   install/windows/build.sh <x64|arm64> <out folder>      ceessh-tray.exe and ceessh-settings.exe in it
#
# tools/windows.sh makes the server.
set -eu
usage="usage: build.sh <x64|arm64> <out folder>"
case ${1:?$usage} in
    x64) arch=x86_64 target=x86_64-windows-gnu ;;
    arm64) arch=arm64 target=aarch64-windows-gnu ;;
    *) echo "$usage" >&2; exit 2 ;;
esac
mkdir -p "${2:?$usage}"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$here" && zig rc -- app.rc "$work/app.res")
for name in tray settings; do
    mkdir "$work/$name"
    (cd "$root/$name" && { [ -f ceesafe.lock ] || ceesafec fetch >/dev/null; } &&
        ceesafec build --target windows --arch "$arch" --emit c --split -o "$work/$name")
    cd "$work/$name"
    find . -name '*.c' -print0 | xargs -0 -P"$(getconf _NPROCESSORS_ONLN)" -I{} \
        zig cc -target "$target" -std=c11 -O2 -D_WIN32_WINNT=0x0A00 -w -I. -c {} -o {}.o
    find . -name '*.o' > objects
    # The libraries that the C names for Microsoft's compiler.
    libraries=$(grep -rhoE 'comment\(lib, *"[^"]+' . | sed 's/.*"//; s/\.lib$//' | tr A-Z a-z | sort -u | sed 's/^/-l/')
    # $libraries is left unquoted: one argument each.
    zig cc -target "$target" -s -Wl,--subsystem,windows -o "$out/ceessh-$name.exe" @objects "$work/app.res" \
        $libraries -lws2_32 -ladvapi32 -lbcrypt -lole32 -luuid
    rm -f "$out/ceessh-$name.pdb"
    ls -l "$out/ceessh-$name.exe"
done
