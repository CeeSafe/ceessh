#!/bin/sh
# out/ceesshd.exe, made on Linux with MinGW-w64. The widths of C's types are those of the system ceesafec runs on, so the
# C must come from Windows' ceesafec, run by Wine:
#   CEESAFEC_EXE  that ceesafec.exe
#   WINE          the command that runs it (wine64); as an ordinary user, who must be able to write this folder's copy
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
: "${CEESAFEC_EXE:?the path of the Windows ceesafec.exe}"
cc=${CC:-x86_64-w64-mingw32-gcc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$root" && git ls-files -co --exclude-standard | tar -cf - -T -) | tar -xf - -C "$work"
chmod -R a+rwX "$work"
(cd "$work/windows" && ${WINE:-wine64} "$CEESAFEC_EXE" build --emit c --split -o out/emit)
cd "$work/windows/out/emit"
find . -name '*.c' -print0 | xargs -0 -P"$(nproc)" -I{} \
    "$cc" -std=c11 -O2 -D_WIN32_WINNT=0x0A00 -w -ffunction-sections -fdata-sections -I. -c {} -o {}.o
find . -name '*.o' > objects
mkdir -p "$root/out"
"$cc" -static -s -Wl,--gc-sections -o "$root/out/ceesshd.exe" @objects \
    -lws2_32 -ladvapi32 -luserenv -lsecur32 -lbcrypt -lmswsock -liphlpapi -lntdll
echo "$root/out/ceesshd.exe"
