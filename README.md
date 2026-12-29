# ceessh

An SSH server written in CeeSafe, with no C library but the operating system's, and no C source of its own but the calls
whose types differ between Linux and macOS (`unix/c`). The plan, the
checklist of features and what is left out are in [docs/PLAN.md](docs/PLAN.md).

**It has had no outside review. Do not use it to protect anything yet.**

- `src/` is the protocol, with no I/O: bytes in, bytes and events out (`Server`).
- `unix/` is `ceesshd` for Linux, CosmoOS and macOS.
- `windows/` is `ceesshd` for Windows 10 1809 and later.
- `tray/` is an icon in Windows' notification area and macOS's menu bar that starts and stops the server.
- `settings/` is the window that the icon's "Settings..." opens: the server's configuration as a form.
- `install/` makes the packages: [install/README.md](install/README.md).

```sh
tools/build.sh                         # unix/out/ceesshd
ceesafec test                          # the library's tests; CEESSH_FUZZ=5000 for more damaged input
python3 -I tools/interop.py            # against OpenSSH's, dropbear's and PuTTY's clients, and paramiko
python3 -I tools/sftp_check.py         # the SFTP server's answers beside those of OpenSSH's
python3 -I tools/rsync_check.py        # rsync both ways beside a real rsync, and clients that break its protocol (needs rsync)
python3 -I tools/hostile.py            # against clients that break the protocol (needs paramiko)
python3 -I tools/settings_check.py     # its settings, logins and forwarding, with OpenSSH's tools (as root, for a test user)
python3 -I tools/timing.py             # whether the new cryptography's time depends on its secrets
```

It reads OpenSSH's `sshd_config`, and stops at a keyword that it does not support. As root it serves every user; as
anyone else, that user. To try it:

```sh
unix/out/ceesshd -K /tmp/hostkey
printf 'Port 2222\nHostKey /tmp/hostkey\nSubsystem sftp internal-sftp\n' > /tmp/ceesshd.conf
unix/out/ceesshd -D -e -f /tmp/ceesshd.conf     # -D stays in the foreground, -e logs here and not to syslog
```

With `Subsystem rsync internal-rsync` it answers `rsync` itself, both ways, with no rsync on this side:
[docs/RSYNC.md](docs/RSYNC.md). That works on Linux, macOS, Windows and CosmoOS. A login can be limited to it, to one
folder and to reading: [how](docs/RSYNC.md#a-login-for-one-folder).

`ceesshd -S` is the SFTP server alone, for another SSH server to run in place of OpenSSH's `sftp-server`.

## Settings

The icon's "Settings..." opens a window with most of the configuration in nine groups, from the port to the log. It
changes the lines of `sshd_config` that you change and no others: comments, `Match` blocks and keywords it does not show
stay. The server's own reader checks each value.

Saving asks for an administrator. The server checks the whole file first, the old one stays beside it as
`sshd_config.before-settings`, and the server restarts, which leaves open connections alone. If it does not stay up, the
old file comes back.

```sh
cd settings && ceesafec build                  # needs ceesafec 0.95.127 or later, for CeeUI
out/ceessh_settings /tmp/ceesshd.conf          # another file, saved as the user who runs this
```

## Windows

```sh
tools/windows.sh                                                # out/ceesshd.exe, on Linux or macOS with MinGW-w64
CC="zig cc -target x86_64-windows-gnu" tools/windows.sh         # the same with zig
python3 -I tools/windows_check.py --server out/ceesshd.exe …    # OpenSSH's client against it, on Windows or Wine
python3 -I tools/rsync_windows_check.py --host me@pc            # rsync from here to a test server that it starts on a PC
```

As an administrator, on Windows:

```bat
ceesshd -I
ceesshd -K C:\ProgramData\ssh\ssh_host_ed25519_key
net start ceesshd
```

A password is checked by Windows itself. It reads what Windows' own OpenSSH server reads: `C:\ProgramData\ssh\sshd_config`, each user's
`.ssh\authorized_keys`, `administrators_authorized_keys` for administrators, and the registry's `DefaultShell`. The log
is `C:\ProgramData\ssh\logs\ceesshd.log`. A user can also run `ceesshd -f config` for themselves, without the service.

## Packages

[`install/`](install/README.md) makes a `.deb` and a `.rpm` for Linux, an `.msi` for Windows and a `.pkg` for macOS.

`tools/dist.sh` makes an archive of generated C and a Makefile, for systems without this ceesafec: CosmoOS's port builds
from the one in [`dist/`](dist/README.md). `tools/musl.sh` makes a static Linux program.

CosmoOS has ceessh 0.1.6 as an optional package. Its own SSH server stays dropbear until you switch:

```sh
pkg install ceessh
svc start ceesshd      # stops dropbear and takes port 22
```

What CeeSafe lacked on the way is in [CEESAFE_GAPS.md](CEESAFE_GAPS.md).

## License

ceessh is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you state otherwise, a contribution you submit for inclusion is
licensed as above, without any additional terms.

The settings window contains CeeUI, and work of others in it: [settings/NOTICES.txt](settings/NOTICES.txt).

`tests/vectors/p521.txt` and `mlkem768.txt` are taken from Project Wycheproof, which is under the Apache License, Version
2.0. The keys in `tests/vectors/files` were made for the tests and open nothing.

The archive that `tools/dist.sh` makes also holds the runtime and core library of CeeSafe, which are GPL-2.0-only with an
exception for the programs they are compiled into (`dist/COPYING`, `dist/COPYING.RUNTIME`).
