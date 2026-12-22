#!/bin/sh
# Makes ceessh's .deb and .rpm for one machine type from a static ceesshd. Needs dpkg-deb and rpmbuild.
#
#   install/linux/packages.sh <ceesshd> <x86_64|arm64> <out folder>
set -eu
usage="usage: packages.sh <ceesshd> <x86_64|arm64> <out folder>"
server=${1:?$usage}
case "${2:?$usage}" in
    x86_64) deb=amd64 rpm=x86_64 ;;
    arm64) deb=arm64 rpm=aarch64 ;;
    *) echo "$usage" >&2; exit 2 ;;
esac
mkdir -p "${3:?$usage}"
out=$(cd "$3" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/unix/ceesafe.toml")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022

top=$work/root
install -D -m 755 "$server" "$top/usr/sbin/ceesshd"
install -D -m 755 "$root/install/ceesshctl" "$top/usr/bin/ceesshctl"
install -D -m 644 "$here/ceesshd.service" "$top/usr/lib/systemd/system/ceesshd.service"
install -D -m 644 "$root/install/sshd_config" "$top/usr/share/ceessh/sshd_config"
for f in README.md LICENSE-APACHE LICENSE-MIT dist/COPYING dist/COPYING.RUNTIME; do
    install -D -m 644 "$root/$f" "$top/usr/share/doc/ceessh/$(basename "$f")"
done

rpmbuild -bb --quiet --target "$rpm-linux" --define "ceessh_version $version" --define "ceessh_root $top" \
    --define "_topdir $work/rpm" --define "_rpmdir $out" --define '_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' \
    "$here/ceessh.spec"

mkdir "$top/DEBIAN"
cat > "$top/DEBIAN/control" <<END
Package: ceessh
Version: $version
Architecture: $deb
Maintainer: CeeSafe (https://github.com/CeeSafe/ceessh)
Section: net
Priority: optional
Installed-Size: $(du -sk "$top/usr" | cut -f1)
Homepage: https://github.com/CeeSafe/ceessh
Description: an SSH server in CeeSafe, compatible with OpenSSH's
 ceesshd serves SSH, SFTP and port forwarding, and reads the configuration and
 keys that OpenSSH's server reads. It does not take the place of an SSH server
 that already runs, until 'ceesshctl replace' says so.
END
cat > "$top/DEBIAN/postinst" <<'END'
#!/bin/sh
set -e
[ "$1" = configure ] || exit 0
if [ -n "${2:-}" ]; then /usr/bin/ceesshctl installed upgrade; else /usr/bin/ceesshctl installed; fi
END
cat > "$top/DEBIAN/prerm" <<'END'
#!/bin/sh
set -e
[ "$1" != remove ] || /usr/bin/ceesshctl removing
END
cat > "$top/DEBIAN/postrm" <<'END'
#!/bin/sh
set -e
[ "$1" != purge ] || rm -rf /etc/ceessh /var/lib/ceessh
[ ! -d /run/systemd/system ] || systemctl daemon-reload
END
chmod 755 "$top/DEBIAN/postinst" "$top/DEBIAN/prerm" "$top/DEBIAN/postrm"
dpkg-deb --root-owner-group -b "$top" "$out/ceessh_${version}_$deb.deb" >/dev/null
ls -l "$out"
