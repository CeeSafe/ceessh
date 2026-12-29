#!/bin/sh
# Makes ceessh's .msi from the programs for one machine type. Needs wixl (msitools).
#
#   install/windows/msi.sh <ceesshd.exe> <ceessh-tray.exe> <ceessh-settings.exe> <x64|arm64> <out folder>
set -eu
usage="usage: msi.sh <ceesshd.exe> <ceessh-tray.exe> <ceessh-settings.exe> <x64|arm64> <out folder>"
server=${1:?$usage}
tray=${2:?$usage}
settings=${3:?$usage}
arch=${4:?$usage}
mkdir -p "${5:?$usage}"
out=$(cd "$5" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/unix/ceesafe.toml")
# The notices are of the CeeUI that is in the program.
rev=$(sed -n 's/^ceeui = .*rev = "\([0-9a-f]*\)".*/\1/p' "$root/settings/ceesafe.toml")
[ -n "$rev" ] && grep -q "$rev" "$root/settings/NOTICES.txt" ||
    { echo "msi: settings/NOTICES.txt is not of the CeeUI in settings/ceesafe.toml: renew it" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$server" "$work/ceesshd.exe"
# The same program is an rsync client under this name.
cp "$server" "$work/rsync.exe"
cp "$tray" "$work/ceessh-tray.exe"
cp "$settings" "$work/ceessh-settings.exe"
cp "$here/setup.ps1" "$here/sshd_config" "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$root/dist/COPYING" "$root/dist/COPYING.RUNTIME" "$root/settings/NOTICES.txt" "$work/"
msi="$out/ceessh-$version-$arch.msi"

rm -f "$msi"
wixl -a x64 -D "Version=$version" -D "Files=$work" -o "$msi" "$here/ceessh.wxs"

# setup.ps1 as the system, deferred: 34 is a program by its path, 1024 deferred, 2048 as the system, 64 goes on after a
# failure. It takes the service down before the files go, and sets it up once they are there.
shell='"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "[INSTALLDIR]setup.ps1"'
msiinfo tables "$msi" | grep -qx CustomAction || msibuild "$msi" -q "CREATE TABLE \`CustomAction\` (\`Action\` CHAR(72) NOT NULL, \`Type\` SHORT NOT NULL, \`Source\` CHAR(72), \`Target\` CHAR(255), \`ExtendedType\` LONG PRIMARY KEY \`Action\`)"
action() {
    msibuild "$msi" -q "INSERT INTO \`CustomAction\` (\`Action\`, \`Type\`, \`Source\`, \`Target\`) VALUES ('$1', $2, 'INSTALLDIR', '$shell $3')"
    msibuild "$msi" -q "INSERT INTO \`InstallExecuteSequence\` (\`Action\`, \`Condition\`, \`Sequence\`) VALUES ('$1', '$4', $5)"
}
action SetUp 3106 'install -User [UserSID] -Replace [REPLACE_OPENSSH]' 'NOT REMOVE' 6500
action TakeDown 3170 remove 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE' 3400
# wixl knows x64 alone; the package's summary says which machine it is for.
[ "$arch" = x64 ] || msibuild "$msi" -s "ceessh" "CeeSafe" "Arm64;1033"
ls -l "$msi"
