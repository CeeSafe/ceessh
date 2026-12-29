# Installers

| System | Package | Made with | Starts and stops it |
|---|---|---|---|
| Debian, Ubuntu (x86-64, ARM64) | `ceessh_VERSION_ARCH.deb` | `linux/packages.sh` (needs dpkg-deb, rpmbuild) | `ceesshctl`, systemd |
| Fedora and its kin (x86-64, ARM64) | `ceessh-VERSION-1.ARCH.rpm` | the same | the same |
| Windows 10 1809 and later (x64, ARM64) | `ceessh-VERSION-ARCH.msi` | `windows/build.sh` (needs zig), `windows/msi.sh` (needs wixl) | the icon in the notification area |
| macOS 13 and later (Apple and Intel) | `ceessh-VERSION.pkg` | `macos/build.sh`, `macos/pkg.sh` (on a Mac) | the icon in the menu bar, `ceesshctl` |

**An SSH server that has port 22 keeps it.** Installing ceessh beside one leaves it as it is; taking its place is a step
of its own, and can be taken back:

| | In place of OpenSSH's server | Back |
|---|---|---|
| Linux | `sudo ceesshctl replace` | `sudo ceesshctl restore`, or removing the package |
| macOS | `sudo /opt/ceessh/ceesshctl replace` | `sudo /opt/ceessh/ceesshctl restore`, or `… uninstall` |
| Windows | `msiexec /i ceessh-VERSION-x64.msi REPLACE_OPENSSH=1` | removing ceessh |

Where no server has the port, ceessh starts at once and with the system.

On Linux and macOS its configuration is `/etc/ceessh/sshd_config`; `replace` makes it from OpenSSH's, says what it leaves
out, and changes nothing if ceessh cannot serve what remains. It uses the host keys in `/etc/ssh`, and makes one if there
is none. On Windows it reads what Windows' own OpenSSH server reads, in `C:\ProgramData\ssh`.

## What to know

- **Linux: no PAM.** `UsePAM yes`, which the distributions set, is left out: no second factor by PAM, no limits from
  `pam_limits`, and no session of systemd's. Accounts that are locked cannot log in with a key either, and `replace`
  refuses while an account with a key is locked, for that could lock somebody out.
- **macOS** asks PAM about passwords and accounts, as the service `sshd`, so "Allow access for" in Remote Login's settings
  holds. It opens no PAM session. Folders that macOS protects need Full Disk Access for `/opt/ceessh/ceesshd`.
- **The icon** runs without an administrator's rights. The Windows installer gives the user who installs the rights to
  start and stop this one service; the macOS one lets that user run `ceesshctl start` and `ceesshctl stop` as root
  without a password, and nothing else. Quit leaves the server as it is.
- **Settings** (the icon's "Settings...") runs without those rights too, and asks for an administrator each time it saves:
  Windows runs `ceessh-settings --install` as one, macOS `ceesshctl configure`. The Linux packages do not have the window.
- **`rsync` on Windows** is `bin\rsync.exe`, the server's program under another name, at the end of the PATH. Windows that are
  open do not know of it yet.
- **Windows' server** can be made on Linux or macOS (`tools/windows.sh`), with ceesafec 0.95.124 or later.
- **Signing.** `SIGN_APP`, `SIGN_PKG` and `NOTARIZE=1` are for `macos/pkg.sh`. The Windows and Linux packages are not
  signed.

## Not tried yet

- macOS: `ceesshctl replace` and `restore`, a login of another user than the one at the screen, and that ceessh, left off
  at installation because of Remote Login, stays off when the Mac restarts.
- Windows: the ARM64 `.msi`, and removing ceessh. "Open log" in the tray needs an administrator, which the tray is not.
- Linux: the x86-64 `.rpm`.
