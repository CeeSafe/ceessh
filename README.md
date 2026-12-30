# ceessh

An SSH server for Windows, macOS, Linux and CosmoOS, **with rsync built in**. Copy folders to and from a Windows PC with
the rsync you already have: the PC needs no Cygwin, no WSL and no rsync of its own.

```sh
rsync -av ./photos me@pc:Pictures/
```

It reads the `sshd_config`, `authorized_keys` and host keys that you have for OpenSSH, and works with the usual clients:
`ssh`, `scp`, `sftp`, `rsync`, PuTTY.

> **It has had no outside review. Do not use it to protect anything yet.** It is young, its releases are pre-releases, and
> some of its cryptography is new code. [What is tested, and what is not](docs/PLAN.md#7-security)

[Download](https://github.com/CeeSafe/ceessh/releases) · [Install](#install) · [rsync on Windows](#rsync-on-windows) ·
[Settings](#settings) · [Build](#build)

## What it does

- **rsync, both ways, without rsync on the server:** on Windows, macOS, Linux and CosmoOS. Off until you turn it on.
- **`rsync` as a command on Windows:** a PC can start copies too, to and from any computer with SSH and rsync.
- **Files:** SFTP and `scp`, with OpenSSH's extensions.
- **Sessions:** shells and commands on a real terminal, on Windows too, with PowerShell or `cmd`.
- **Logins:** keys, certificates, security keys and passwords, or several of them together.
- **Encryption:** what current OpenSSH uses, with the post-quantum key exchanges `mlkem768x25519` and `sntrup761x25519`.
- **Forwarding:** ports both ways; Unix sockets, the agent and X11 on Linux and macOS.
- **Configuration:** OpenSSH's `sshd_config`, with `Match` and `Include`. A keyword that ceessh does not support is an
  error that names it, never ignored.
- **A window for the settings** on Windows and macOS, and an icon that starts and stops the server.

It is written in [CeeSafe](https://ceesafe.github.io/CeeSafe/), a memory-safe language, and uses no C library but the
operating system's. The full list, and what is left out, such as PAM on Linux and Kerberos: [docs/PLAN.md](docs/PLAN.md).

## rsync on Windows

Windows has no rsync, and `scp` is slow with many small files and copies everything again each time. ceessh answers rsync
itself, so the PC needs nothing else. You start the copy on the other computer, a Mac, Linux, or anything with rsync; or
[on the PC](#rsync-from-windows).

**Turn it on,** in one of two ways:

- **Settings...** in the menu of ceessh's icon, then **Files and commands**, **Copy folders with rsync**.
- This line in `C:\ProgramData\ssh\sshd_config`, before any `Match`, and a restart of the service `ceesshd`:

  ```
  Subsystem rsync internal-rsync
  ```

**Then, from the other computer:**

```sh
rsync -av ./project me@pc:Documents/                        # up, into your own folder there
rsync -av ./project me@pc:D:/work/                          # to another drive
rsync -av --no-perms me@pc:C:/Users/me/Documents/ ./backup/ # down
rsync -avn --delete ./site/ me@pc:C:/www/                   # what a mirror would copy and delete; without n it does so
```

A slash at the end of the source means "what is in this folder"; without it, the folder itself is copied. Write paths with
`/`, also those of Windows.

**How fast?** To a laptop 460 ms away, 100 files of 4 KB:

| | ceessh's rsync | `scp -r` |
|---|---|---|
| Up | 4.4 s | 198 s |
| Down | 6.2 s | 206 s |

Only what has changed crosses the line: after a change of 4 KB in a file of 8 MB, the next copy took 2.9 s and not 8.0 s.

**What it takes care of on Windows:**

- **A broken connection** leaves the old file as it was: a new one takes its place only when it is whole and checked.
- **Who may open a file** stays as it was when the file is replaced.
- **Links and junctions** below the target are never followed, not even when somebody swaps a folder for one during a copy.
- **A file that another program has open** is replaced if that program allows it. Otherwise it stays, and rsync says so.
- **Names that Windows cannot have,** such as `a:b` or `CON`, are left out and reported.

**Good to know:**

- Windows has no Unix permissions or owners: only the read-only mark is kept. That is why the download above has `--no-perms`.
- Folders on other computers (`\\server\share`) are not reached.
- Some options are refused by name, and nothing is copied then: `-A` and `-X`, for example.
- It is tested on Windows 10 22H2 and Windows 11, on x64. Nobody has tried it on ARM64.

Every option, the differences from rsync, and more numbers: [docs/RSYNC.md](docs/RSYNC.md).

### rsync from Windows

The installer also brings a command `rsync`, for PowerShell and `cmd`. It copies to and from any computer that you reach by
SSH and that has rsync, or ceessh with the line above. (After the installation, open a new window.)

```bat
rsync -av .\project me@server:backup/
rsync -av me@server:backup/project C:\work\
rsync -avn --delete C:\www\ me@server:/srv/www/
```

- **It uses Windows' own `ssh`,** with your keys and its `config`, and asks for a password as that does. For another port or
  key: `-e "ssh -p 2222 -i C:\keys\id"`.
- **Leave out the last `\` between quotes:** Windows reads `"C:\My files\"` as if the quote belonged to the name. Write
  `"C:\My files/"`.
- **`-a` is `-rlt` here:** Windows has no Unix permissions or owners, so files on the server keep theirs.
- **One side has to be another computer.** Between two folders of one PC, use Windows' `robocopy`.

`rsync --help` has the options, and [docs/RSYNC.md](docs/RSYNC.md#the-client-for-windows) the rest. If another rsync is
installed, that one stays the command.

### A login for backups only

A key can be limited to rsync in one folder, on every system. In `authorized_keys`:

```
command="internal-rsync -d D:/backup/laptop",restrict ssh-ed25519 AAAA… laptop
```

Whoever has this key can copy to and from that folder, and do nothing else: no shell, no SFTP, no other folder. With `-R` it
can only read. Do not give write access to a home folder this way:
[why, and the rest](docs/RSYNC.md#a-login-for-one-folder).

## Install

On macOS and Linux (Debian, Ubuntu, Fedora and their kin), in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/CeeSafe/ceessh/main/install/web/install.ps1 | iex
```

Each downloads the newest release's package for the system, checks it against the release's `SHA256SUMS`, and installs it,
for which the system asks for an administrator. The same line updates ceessh later.
[install/README.md](install/README.md#the-one-line-installers) has the options, and how to remove it.

Or take the package yourself from the [releases](https://github.com/CeeSafe/ceessh/releases):

| System | File |
|---|---|
| Windows 10 1809 and later | `.msi`, for x64 or ARM64 |
| macOS 13 and later, Apple and Intel | `.pkg` |
| Debian, Ubuntu | `.deb`, for x86-64 or ARM64 |
| Fedora and its kin | `.rpm`, for x86-64 or ARM64 |

The macOS package is signed and notarized. The others are not signed, so Windows warns about the `.msi`; `SHA256SUMS`
beside them has the checksums.

**An SSH server that has port 22 keeps it.** To put ceessh in its place, with its keys and configuration:

| | In its place | Back |
|---|---|---|
| Windows, as an administrator | `msiexec /i ceessh-VERSION-x64.msi REPLACE_OPENSSH=1` | remove ceessh |
| macOS | `sudo /opt/ceessh/ceesshctl replace` | `sudo /opt/ceessh/ceesshctl restore` |
| Linux | `sudo ceesshctl replace` | `sudo ceesshctl restore` |

Or give ceessh another port and keep both. If that is on Windows, allow the port in the firewall: the installer opens 22 only.
More, and what nobody has tried yet: [install/README.md](install/README.md).

**CosmoOS** has ceessh 0.1.10 as an optional package. Its own server stays dropbear until you switch:

```sh
pkg install ceessh
svc start ceesshd      # stops dropbear and takes port 22
```

### Where things are

| | Configuration | Log |
|---|---|---|
| Windows | `C:\ProgramData\ssh\sshd_config` | `C:\ProgramData\ssh\logs\ceesshd.log` |
| macOS | `/etc/ceessh/sshd_config` | `/Library/Logs/ceesshd.log` |
| Linux | `/etc/ceessh/sshd_config` | `journalctl -u ceesshd` |

On Windows each line of the log has the time, and the log says with what status a session ended, and when a connection closed.

On Windows it reads what Windows' own OpenSSH server reads: also each user's `.ssh\authorized_keys`,
`administrators_authorized_keys` for administrators, and the registry's `DefaultShell`. Windows itself checks passwords.

## Settings

![The settings window, with the switch for rsync in the group Files and commands](docs/settings.png)

On Windows and macOS, **Settings...** in the icon's menu shows most of the configuration in nine groups, from the port to
the log.

- **Only the lines that you change are changed.** Comments, `Match` blocks and keywords that it does not show stay.
- **The server's own reader checks each value,** and the whole file before it is saved.
- **Saving asks for an administrator** and restarts the server. Open connections stay.
- **There is a way back:** the old file stays beside the new one as `sshd_config.before-settings`, and returns by itself if
  the server does not stay up.

## Build

It needs `ceesafec`, CeeSafe's compiler. The repository is five packages:

| Folder | What it is |
|---|---|
| `src/` | the protocol as a library, with no I/O: bytes in, bytes and events out |
| `unix/` | `ceesshd` for Linux, macOS and CosmoOS |
| `windows/` | `ceesshd` for Windows |
| `tray/` | the icon in Windows' notification area and macOS's menu bar |
| `settings/` | the settings window; needs ceesafec 0.95.127 or later, for CeeUI |

```sh
tools/build.sh                                            # unix/out/ceesshd
CC="zig cc -target x86_64-windows-gnu" tools/windows.sh   # out/ceesshd.exe, on Linux or macOS; without CC, by MinGW-w64
install/windows/build.sh x64 out                          # the icon and the settings window for Windows, with zig
cd settings && ceesafec build                             # the settings window for this system
```

[install/README.md](install/README.md) says how the packages are made. `tools/musl.sh` makes a static Linux program, and
`tools/dist.sh` an archive of generated C for systems without this ceesafec: CosmoOS's port builds from the one in
[`dist/`](dist/README.md). The only C written by hand is a few calls to the operating system.

### Try it without installing

As root it serves every user; as anyone else, that user.

```sh
unix/out/ceesshd -K /tmp/hostkey
printf 'Port 2222\nHostKey /tmp/hostkey\nSubsystem sftp internal-sftp\nSubsystem rsync internal-rsync\n' > /tmp/ceesshd.conf
unix/out/ceesshd -D -e -f /tmp/ceesshd.conf     # -D stays in the foreground, -e logs here and not to syslog
settings/out/ceessh_settings /tmp/ceesshd.conf  # the same file in the settings window
```

`ceesshd -S` is the SFTP server alone, for another SSH server to run in place of OpenSSH's `sftp-server`.

On Windows, as an administrator and without the installer:

```bat
ceesshd -I
ceesshd -K C:\ProgramData\ssh\ssh_host_ed25519_key
net start ceesshd
```

A user can also run `ceesshd -f config` there for themselves, without the service. A copy of `ceesshd.exe` that is named
`rsync.exe` is the rsync client: it needs no installation.

### Test it

```sh
ceesafec test                          # the library's tests; CEESSH_FUZZ=5000 for more damaged input
python3 -I tools/interop.py            # against OpenSSH's, dropbear's and PuTTY's clients, and paramiko
python3 -I tools/sftp_check.py         # the SFTP server's answers beside those of OpenSSH's
python3 -I tools/rsync_check.py        # rsync both ways beside a real rsync, and clients that break its protocol (needs rsync)
python3 -I tools/hostile.py            # against clients that break the protocol (needs paramiko)
python3 -I tools/settings_check.py     # its settings, logins and forwarding, with OpenSSH's tools (as root, for a test user)
python3 -I tools/timing.py             # whether the new cryptography's time depends on its secrets

python3 -I tools/windows_check.py --server out/ceesshd.exe …    # OpenSSH's client against it, on Windows or Wine
python3 -I tools/rsync_windows_check.py --host me@pc            # rsync from here to a test server that it starts on a PC
python3 -I tools/rsync_client_check.py --host me@pc             # rsync.exe on a PC, to and from a test server here
```

`ceesafec test` in `settings/` runs that package's tests. What CeeSafe lacked on the way is in
[CEESAFE_GAPS.md](CEESAFE_GAPS.md).

## License

ceessh is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you state otherwise, a contribution you submit for inclusion is
licensed as above, without any additional terms.

The settings window contains CeeUI, and work of others in it: [settings/NOTICES.txt](settings/NOTICES.txt).

`tests/vectors/p521.txt` and `mlkem768.txt` are taken from Project Wycheproof, which is under the Apache License, Version
2.0. The keys in `tests/vectors/files` were made for the tests and open nothing.

The archive that `tools/dist.sh` makes also holds the runtime and core library of CeeSafe, which are GPL-2.0-only with an
exception for the programs they are compiled into (`dist/COPYING`, `dist/COPYING.RUNTIME`).
