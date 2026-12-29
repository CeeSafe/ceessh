#!/bin/sh
# Makes ceessh's .pkg for macOS, on a Mac.
#
#   install/macos/pkg.sh <ceesshd> <ceessh-tray> <ceessh-settings> <out folder>
#
# SIGN_APP and SIGN_PKG name the certificates (security find-identity -v): "Developer ID Application" and "Developer ID
# Installer". Without them the programs are signed ad hoc and the package not at all, which is good for tests only.
# NOTARIZE=1 has Apple notarize the package, with the key in ~/.appstoreconnect (ASC_DIR): that sends it to Apple.
set -eu
usage="usage: pkg.sh <ceesshd> <ceessh-tray> <ceessh-settings> <out folder>"
server=${1:?$usage}
tray=${2:?$usage}
settings=${3:?$usage}
mkdir -p "${4:?$usage}"
out=$(cd "$4" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/unix/ceesafe.toml")
# The notices are of the CeeUI that is in the program.
rev=$(sed -n 's/^ceeui = .*rev = "\([0-9a-f]*\)".*/\1/p' "$root/settings/ceesafe.toml")
[ -n "$rev" ] && grep -q "$rev" "$root/settings/NOTICES.txt" ||
    { echo "pkg: settings/NOTICES.txt is not of the CeeUI in settings/ceesafe.toml: renew it" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022
export COPYFILE_DISABLE=1

top=$work/root
app=$top/Applications/ceessh.app/Contents
mkdir -p "$top/opt/ceessh" "$app/MacOS" "$app/Resources" "$top/Library/LaunchDaemons" "$top/Library/LaunchAgents" "$top/private/etc/paths.d"
install -m 755 "$server" "$top/opt/ceessh/ceesshd"
install -m 755 "$root/install/ceesshctl" "$top/opt/ceessh/ceesshctl"
install -m 644 "$root/install/sshd_config" "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$root/dist/COPYING" "$root/dist/COPYING.RUNTIME" \
    "$root/settings/NOTICES.txt" "$top/opt/ceessh/"
install -m 755 "$tray" "$app/MacOS/ceessh"
sed "s/VERSION/$version/" "$here/Info.plist" > "$app/Info.plist"
install -m 644 "$here/ceessh.icns" "$app/Resources/"
# The settings app is one of its own, inside the menu bar's, which has no window and no place in the Dock.
form="$app/Helpers/ceessh Settings.app"
mkdir -p "$form/Contents/MacOS" "$form/Contents/Resources"
install -m 755 "$settings" "$form/Contents/MacOS/ceessh-settings"
sed "s/VERSION/$version/" "$here/Settings.plist" > "$form/Contents/Info.plist"
install -m 644 "$here/ceessh.icns" "$form/Contents/Resources/"
install -m 644 "$here/com.ceesafe.ceesshd.plist" "$top/Library/LaunchDaemons/"
install -m 644 "$here/com.ceesafe.ceessh.tray.plist" "$top/Library/LaunchAgents/"
echo /opt/ceessh > "$top/private/etc/paths.d/ceessh"
chmod 775 "$top/Applications"

sign() {
    if [ -n "${SIGN_APP:-}" ]; then
        codesign --force --options runtime --timestamp --identifier "$1" -s "$SIGN_APP" "$2"
    else
        codesign --force --identifier "$1" -s - "$2"
    fi
    codesign --verify --strict "$2"
}
sign com.ceesafe.ceesshd "$top/opt/ceessh/ceesshd"
sign com.ceesafe.ceessh.settings "$form"
sign com.ceesafe.ceessh.tray "$top/Applications/ceessh.app"

mkdir "$work/scripts" "$work/resources"
install -m 755 "$here/postinstall" "$work/scripts/postinstall"
cp "$here/conclusion.txt" "$work/resources/"
# The app goes to /Applications even where a copy of it is found elsewhere.
pkgbuild --analyze --root "$top" "$work/components.plist" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$work/components.plist" 2>/dev/null ||
    /usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" "$work/components.plist"
pkgbuild --quiet --root "$top" --component-plist "$work/components.plist" --scripts "$work/scripts" \
    --identifier com.ceesafe.ceessh --version "$version" --ownership recommended "$work/ceessh.pkg"
cat > "$work/distribution.xml" <<END
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>ceessh $version</title>
    <options customize="never" require-scripts="false" hostArchitectures="$(lipo -archs "$server" | tr ' ' ',')"/>
    <domains enable_localSystem="true" enable_anywhere="false" enable_currentUserHome="false"/>
    <volume-check><allowed-os-versions><os-version min="13.0"/></allowed-os-versions></volume-check>
    <conclusion file="conclusion.txt"/>
    <choices-outline><line choice="ceessh"/></choices-outline>
    <choice id="ceessh" title="ceessh"><pkg-ref id="com.ceesafe.ceessh"/></choice>
    <pkg-ref id="com.ceesafe.ceessh" version="$version">ceessh.pkg</pkg-ref>
</installer-gui-script>
END
pkg=$out/ceessh-$version.pkg
rm -f "$pkg"
if [ -n "${SIGN_PKG:-}" ]; then set -- --sign "$SIGN_PKG" --timestamp; else set --; fi
productbuild --quiet --distribution "$work/distribution.xml" --package-path "$work" --resources "$work/resources" "$@" "$pkg"

if [ "${NOTARIZE:-}" = 1 ]; then
    asc=${ASC_DIR:-$HOME/.appstoreconnect}
    key=$(ls "$asc"/private_keys/AuthKey_*.p8 | head -1)
    id=$(basename "$key" .p8 | sed 's/^AuthKey_//')
    result=$(xcrun notarytool submit "$pkg" --key "$key" --key-id "$id" --issuer "$(cat "$asc/issuer-id.txt")" --wait 2>&1)
    echo "$result" | grep -E '^  (id|status):'
    echo "$result" | grep -q 'status: Accepted' || { echo "pkg: Apple did not accept it" >&2; exit 1; }
    xcrun stapler staple "$pkg"
fi
ls -l "$pkg"
