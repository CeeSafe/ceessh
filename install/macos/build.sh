#!/bin/sh
# Builds the server, the menu bar app and the settings app for both of macOS's processors, on a Mac with ceesafec:
#
#   install/macos/build.sh <out folder>      ceesshd, ceessh-tray and ceessh-settings in it
set -eu
mkdir -p "${1:?usage: build.sh <out folder>}"
out=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
export MACOSX_DEPLOYMENT_TARGET=13.0
one() { # folder, name, processor
    (cd "$root/$1" && { [ -f ceesafe.lock ] || ceesafec fetch >/dev/null; } &&
        ceesafec build --arch "$3" --cflag -arch --cflag "$3" -o "$out/$2-$3") || { echo "build: $2 for $3 failed" >&2; exit 1; }
}
jobs=
for arch in arm64 x86_64; do
    one unix ceesshd "$arch" &
    jobs="$jobs $!"
    one tray ceessh-tray "$arch" &
    jobs="$jobs $!"
    one settings ceessh-settings "$arch" &
    jobs="$jobs $!"
done
for job in $jobs; do wait "$job"; done
for name in ceesshd ceessh-tray ceessh-settings; do
    lipo -create -output "$out/$name" "$out/$name-arm64" "$out/$name-x86_64"
    file "$out/$name" | head -1
done
