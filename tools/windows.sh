#!/bin/sh
# out/ceesshd.exe, made on Linux or macOS with a C compiler for Windows:
#   CC    that compiler: MinGW-w64's (the default for x86_64), or "zig cc -target x86_64-windows-gnu"
#   ARCH  x86_64 (the default), or arm64 with a CC for it, such as "zig cc -target aarch64-windows-gnu"
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
arch=${ARCH:-x86_64}
case $arch in
    x86_64) cc=${CC:-x86_64-w64-mingw32-gcc} ;;
    arm64) cc=${CC:-aarch64-w64-mingw32-gcc} ;;
    *) echo "windows.sh: ARCH is x86_64 or arm64, not $arch" >&2; exit 2 ;;
esac
command -v "${cc%% *}" > /dev/null || { echo "windows.sh: no ${cc%% *}: set CC to a C compiler for Windows" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$root/windows" && ceesafec build --target windows --arch "$arch" --emit c --split -o "$work")
cd "$work"
# $cc is left unquoted: it may be a command with arguments.
find . -name '*.c' -print0 | xargs -0 -P"$(getconf _NPROCESSORS_ONLN)" -I{} \
    $cc -std=c11 -O2 -D_WIN32_WINNT=0x0A00 -w -ffunction-sections -fdata-sections -I. -c {} -o {}.o
find . -name '*.o' > objects
mkdir -p "$root/out"
$cc -static -s -Wl,--gc-sections -o "$root/out/ceesshd.exe" @objects \
    -lws2_32 -ladvapi32 -luserenv -lsecur32 -lbcrypt -lmswsock -liphlpapi -lntdll
echo "$root/out/ceesshd.exe"
