# ceessh

An SSH server written in CeeSafe: no C source of its own, and no C library but the operating system's. The plan, the
checklist of features and what is left out are in [docs/PLAN.md](docs/PLAN.md).

**It has had no outside review. Do not use it to protect anything yet.**

- `src/` is the protocol, with no I/O: bytes in, bytes and events out (`Server`).
- `unix/` is `ceesshd`, the server for Linux (macOS and CosmoOS to come).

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

What CeeSafe lacked on the way is in [CEESAFE_GAPS.md](CEESAFE_GAPS.md).
