# ceessh

An SSH server written in CeeSafe: no C source of its own, and no C library but the operating system's. The plan, the
checklist of features and what is left out are in [docs/PLAN.md](docs/PLAN.md).

**It has had no outside review. Do not use it to protect anything yet.**

- `src/` is the protocol, with no I/O: bytes in, bytes and events out (`Server`).
- `unix/` is `ceesshd` for Linux and CosmoOS (macOS to come).
- `windows/` is `ceesshd` for Windows 10 1809 and later. **It has only run under Wine so far, never on Windows.**

```sh
tools/build.sh                         # unix/out/ceesshd
ceesafec test                          # the library's tests
python3 -I tools/interop.py            # against OpenSSH's, dropbear's and PuTTY's clients
python3 -I tools/sftp_check.py         # the SFTP server's answers beside those of OpenSSH's
python3 -I tools/hostile.py            # against clients that break the protocol (needs paramiko)
```

To try it:

```sh
unix/out/ceesshd -K /tmp/hostkey
printf 'Port 2222\nHostKey /tmp/hostkey\nSubsystem sftp internal-sftp\n' > /tmp/ceesshd.conf
unix/out/ceesshd -f /tmp/ceesshd.conf
```

`ceesshd -S` is the SFTP server alone, for another SSH server to run in place of OpenSSH's `sftp-server`.

## Windows

```sh
CEESAFEC_EXE=…/ceesafec.exe tools/windows.sh                    # out/ceesshd.exe, on Linux with MinGW-w64 and Wine
python3 -I tools/windows_check.py --server out/ceesshd.exe …    # OpenSSH's client against it, on Windows or Wine
```

As an administrator, on Windows:

```bat
ceesshd -I
ceesshd -K C:\ProgramData\ssh\ssh_host_ed25519_key
net start ceesshd
```

It reads what Windows' own OpenSSH server reads: `C:\ProgramData\ssh\sshd_config`, each user's
`.ssh\authorized_keys`, `administrators_authorized_keys` for administrators, and the registry's `DefaultShell`. The log
is `C:\ProgramData\ssh\logs\ceesshd.log`. A user can also run `ceesshd -f config` for themselves, without the service.

## Packages

`tools/dist.sh` makes an archive of generated C and a Makefile, for systems without this ceesafec: CosmoOS's port builds
from it. `tools/musl.sh` makes a static Linux program.

What CeeSafe lacked on the way is in [CEESAFE_GAPS.md](CEESAFE_GAPS.md).
