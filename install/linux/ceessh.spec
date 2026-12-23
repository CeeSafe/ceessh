%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
Name: ceessh
Version: %{ceessh_version}
Release: 1
Summary: An SSH server in CeeSafe, compatible with OpenSSH's
License: (MIT OR Apache-2.0) AND LicenseRef-CeeSafe-Runtime
URL: https://github.com/CeeSafe/ceessh
AutoReqProv: no
Requires(post): systemd
Requires(preun): systemd

%description
ceesshd serves SSH, SFTP and port forwarding, and reads the configuration and
keys that OpenSSH's server reads. It does not take the place of an SSH server
that already runs, until 'ceesshctl replace' says so.

%install
cp -a %{ceessh_root}/. %{buildroot}/

%files
/usr/sbin/ceesshd
/usr/bin/ceesshctl
/usr/lib/systemd/system/ceesshd.service
/usr/share/ceessh
/usr/share/doc/ceessh

%post
if [ "$1" = 1 ]; then /usr/bin/ceesshctl installed; else /usr/bin/ceesshctl installed upgrade; fi

%preun
if [ "$1" = 0 ]; then /usr/bin/ceesshctl removing; fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
