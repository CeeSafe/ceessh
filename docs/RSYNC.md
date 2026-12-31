# rsync built into ceessh

Written on 2026-12-24 as a plan, on ceessh 0.1.3 (`cffe96d`), after section 3 of [SPEED.md](SPEED.md). **All
five steps are built, on Linux, macOS, Windows and CosmoOS: uploads and downloads, and logins limited to one folder.**
The next section says what they do; the rest is the plan, corrected where the work showed it wrong.

## What works now

With this line in the configuration, off by default, `rsync -a folder/ host:folder` and `rsync -a host:folder/ folder`
need no rsync on the server:

    Subsystem rsync internal-rsync

- **Options:** `-r -l -t -p -o -g -n -v -i -c -z -u -I -W -O`, `--delete` with all its timings, `--delete-excluded`,
  `--max-delete`, `--force`, `--exclude`, `--include`, `--filter` with rules in files (`-F`), `--partial`, `--inplace`,
  `--numeric-ids`, `--size-only`, `--existing`, `--ignore-existing`, `--modify-window`, `--mkpath`, `--timeout`.
  Any other that reaches the server is refused by name, and nothing changes.
- **Downloads** take these too, and `-H -L -k -x -d -S -b -D`, `--bwlimit`, `--safe-links`, `--link-dest` and what else
  only the client has to know. Several files can be named, and wildcards work as in a shell: `host:'dir/*.txt'`.
  Refused by name: `-R`, `--files-from`, `--append`, `--remove-source-files`, `--copy-unsafe-links`, `-s`, `-A`, `-X`.
- **To use the rsync that is installed on the server,** for one of those: `--rsync-path=/usr/bin/rsync` on the client. A
  transfer in a terminal (`ssh -t`) goes to the user's shell as before.
- **Speed:** as with a real rsync over the same connection. Uploads, on one Mac: 1 GB in 5.4 s, 10,000 files of 4 KB in
  3.5 s (rsync: 5.4 and 3.3 s). Downloads, on the same Mac while it was busy with other work: 10.1 s and 5.1 s (rsync:
  9.6 and 5.0 s). With `-z`, two rsyncs of version 3.5.1 are much faster than protocol 29 can be, because they use zstd:
  186 MB of text took 1.0 s and not 4.7 s.
- **After a small change in a file of 200 MB,** 28 to 142 KB cross the line, either way.

- **Linux before kernel 5.6,** such as Ubuntu 20.04's or RHEL 8's, needs ceessh 0.1.6 or later: with an earlier one rsync
  reports errors and copies nothing. Those kernels have no `openat2`, so CeeSafe's library, from ceesafec 0.95.124 on, opens
  the folders of a path one by one. Tried on a newer kernel with that call blocked, not on such a system.
- **CosmoOS** has it from its ceessh 0.1.6 package on (`f13788d2`, 26 December 2026): its boot test copies a tree there
  and back three times with each rsync of the host. Before, CosmoOS refused every `open` with `O_PATH`, which that way
  of opening folders uses (until `0b58a871`), and its package was 0.1.5, which lacks the same change as on old kernels.
  A login for one folder works there from the 0.1.10 package on (`3cda9108`, 30 December 2026), which the boot test
  tries too, with `-d` in `authorized_keys`; `-R` and `ForceCommand` were not tried there.
- **Accounts without a shell:** like `internal-sftp`, it does not run the login shell. An account that has `nologin` or
  `git-shell` as its shell, and a key or password to log in with, can copy both ways once this line is there. A `Match`
  block with `ForceCommand` prevents it.
- **If the connection breaks,** the old file stays as it was. `--partial` keeps what has come under the file's name,
  dated 1970 or before, so that the next run finishes it; `--inplace` leaves a damaged file dated the same way.

- **If a disk is taken away while the server reads it** for a download, the client is told that the list is not whole, and
  deletes nothing.

Where it differs from rsync on purpose:

| | rsync | ceessh |
|---|---|---|
| `-x` with `--delete` | with protocol 29, can empty a folder of the target where the source has another disk mounted | refused |
| A file of rules (`-F`) that cannot be understood | ends the transfer | copies everything, stops deleting at that point, exit 23 |
| The same, in a download | ends the transfer | the same: such a file may say what must not be sent |
| Devices, sockets and pipes | made, for root | in an upload, left out with a message; in a download, sent as rsync does |
| A download with `-L` where a link leads back to a folder around it | goes round until the names are too long | says so, leaves that link out, exit 23 |
| A download with `--delete` where one of several named files is missing | deletes in the folders that did come | the same, but macOS's client then deletes nothing |
| A rule for the receiver alone (`P`, `-r`), sent by macOS's client | also keeps the file from being sent | sends it, as the manual says |
| `--inplace` when the first try fails | sends differences again | asks for the whole file, because macOS's client refers to parts already overwritten: a real rsync then leaves a damaged file, with exit 23 |

**Do not download with `-x` and `--delete` together** where the client's copy has files of its own in a folder that is
another disk's on the server: they are deleted. That is how protocol 29 works, with a real rsync too; from protocol 30 on
they stay. rsync 3.5.1 does not tell the server of `--delete`, so ceessh cannot refuse it; macOS's client does, and is
refused.

**macOS's client with `--inplace` and `-u`** can leave a file with the right content but today's date, when bytes in it have
moved by less than a block. It does that with a real rsync too.

In wildcards `?` stands for one byte, so `é` needs two. `{a,b}` is refused, because not every shell reads it alike.

`tools/rsync_check.py` compares it with a real rsync.

### On Windows

- **Paths:** `pc:/C:/Users/me/x`, `pc:C:/Users/me/x`, `pc:x` and `pc:~/x` from the user's own folder. `pc:'C:\x'` works for
  uploads from rsync 3.2.4 and later; write `/`. What is on another computer (`\\server\share`) is not reached.
- **Windows 10** needs ceessh 0.1.7 or later: with an earlier one every copy ends with "a part of its path is a link". To
  the call that follows no links, Windows 10 counts the letter of the drive as one, and Windows 11 does not. Now the top
  of the drive is opened first and the rest is named from there. Tried on Windows 10 22H2.
- **Permissions and owners** of Unix do not exist there. Only the read-only mark is kept: a file arrives as 0644 or 0444, a
  folder as 0755. When you download with `-a` to Unix and want the usual permissions, add `--no-perms`.
- **Who may open a file** stays as it was when the file is replaced, so a key that only you may read stays so. A new file
  gets its folder's rules.
- **Names that Windows cannot have** (`a:b`, `CON`, `x.` and others) are reported and left out, exit 23.
- **Links** are made if the user may do that, as administrators may. Links and junctions that are there are never followed
  below the target.
- **A file that another program has open** is replaced if that program lets it be. Otherwise it stays, "another program is
  using it", exit 23.
- **On exFAT** there are no links, times are kept to two seconds (use `--modify-window=1`), and a file that is open cannot be
  replaced.
- **`--delete` at the top of a drive** also meets Windows' own folders there, such as `$RECYCLE.BIN`. Copy into a folder.
- **Speed**, to a laptop 460 ms away: 100 files of 4 KB up in 4.4 s, with `scp -r` 198 s; down in 6.2 s, with `scp -r`
  206 s. 8 MB went up in 8.0 s, and after a change of 4 KB in 2.9 s.

`tools/rsync_windows_check.py` tests it from a Mac or Linux with a Windows computer that it can reach by SSH; with
`--account`, as a user there who is no administrator.

### The client for Windows

`rsync.exe` starts copies on a Windows computer, up and down. It is `ceesshd.exe` under another name, and speaks the same
protocol 29 from the other end. The installer puts it in `C:\Program Files\ceessh\bin`, at the end of the PATH.

- **The other side:** rsync 2.6.4 or later, macOS's rsync, or ceessh with the `Subsystem` line; all through SSH. Not
  `rsync://` or `host::module`, and not two folders of one computer.
- **The program that connects:** Windows' own `ssh`, or what `-e` or `RSYNC_RSH` says. A program without a path is looked for
  in the PATH, and never in the folder you are in.
- **Paths here:** `.\x`, `C:\x`, `C:/x` and `~\x`. `*` and `?` are read by the client, since Windows' shells do not. A `[` is one
  of the name. A host with a name of one letter needs a user before it: `me@c:x`.
- **Paths there** are taken as you write them, with blanks and `$`; only `~` in front, and `*`, `?` and `[…]` in what you
  download, mean something to the server's shell.
- **Options:** `-r -l -t -p -o -g -c -z -u -I -W -O -J -x -L -k -n -v -i -q -P -F -f -e`, `-a` as `-rlt`, the kinds of `--delete`,
  `--max-delete`, `--force`, `--ignore-errors`, `--exclude`, `--include`, both with `-from`, `--filter`, `--existing`,
  `--ignore-existing`, `--size-only`, `--modify-window`, `--inplace`, `--partial`, `--mkpath`, `--numeric-ids`, `--bwlimit`,
  `--timeout`, `--compress-level`, `--stats`, `--progress`, `--rsync-path`. Any other is refused by name, and nothing is copied.
- **`-a` leaves out `-p -o -g -D`:** to Windows every file is 0644 or 0444, and `-p` would take the right to run from a
  script on the server.
- **A server cannot add files:** what you did not ask for, by the first name of its path, ends the copy before anything is
  written. Within a folder that you asked for, it can still send what it likes.
- **Ctrl+C** ends the copy as a broken connection does: the old file stays.
- **A connection that dies silently** ends the copy after about 80 seconds with status 255: `ssh` is started with
  `ServerAliveInterval=20`, which one in `-e` replaces, but not one in your `ssh` configuration.
- **A server that is there and does nothing** ends it after 5 minutes in which nothing moves, with status 30. `--timeout=S`
  sets another limit, `--timeout=0` none, and with `-c` there is none unless you set one: a server may read a large file for
  long. Until the server has said something there is no limit either, as `ssh` may be asking for a password.
- **Not within a session of Microsoft's SSH server without a terminal:** there Windows' `ssh` never reads from a pipe, and even
  `echo x| ssh me@server cat` hangs. With a terminal (`ssh -t`), in a window, or started outside of the session, it works.
- **The exit status** is rsync's: 0, or 23 if something was left out, 24 if a file went meanwhile, 255 if `ssh` could not
  connect.

`tools/rsync_client_check.py` tests it.

### A login for one folder

From ceessh 0.1.8 on, `internal-rsync` can also be all that a login may do, in `authorized_keys` or after `ForceCommand` in the configuration:

    command="internal-rsync -d /srv/backup/laptop",restrict ssh-ed25519 AAAA… laptop

    Match User mirror
        ForceCommand internal-rsync -R -d /srv/www
        DisableForwarding yes

- **`-d DIR`:** this folder is all there is. For the client it is `/`, and also `~` and where paths begin that have no
  slash in front: `rsync -a x/ host:/x` writes to `DIR/x`. `%d` stands for the user's home folder, `%u` for the user's name,
  and a folder with blanks needs quotes. DIR itself may be reached through links.
- **`-R`:** only downloads.
- **Without either,** the login is for rsync only, with all files that the user may reach.
- **Anything else is refused:** a shell, a terminal, SFTP, another command, and the rsync that is installed
  (`--rsync-path`). The `Subsystem` line is not needed for this.
- **`..` and links that lead out of the folder are refused,** also with `-L`. A link that stays within it works. The answer
  is the same whether or not there is something at the other end. Links are copied as they are, wherever they lead, so
  another program that follows them may leave the folder.
- **An option that is not known, or a folder that is not there,** stops every transfer of that login; the reason is in the
  server's log on Unix.

What it does not do:

- **Forwarding is another matter:** `restrict` for a key, or `DisableForwarding yes`, turns it off.
- **An earlier ceessh does not know these lines.** With `internal-rsync` as its command such a login can do nothing there.
- **On the `Subsystem` line the same options are no protection:** `Subsystem rsync internal-rsync -d DIR` limits the rsync
  built in here, but such a user still has a shell and SFTP.
- **Do not give a home folder to write to** (`-d %d` without `-R`): who can write `.ssh/authorized_keys` or `.profile` there
  can get a full login.
- **Limits are for the login, not the disk:** hard links and mounted disks in the folder are part of it.

## In short

- **What:** when a client runs `rsync --server …`, ceessh answers itself, as it does for SFTP. People keep their own
  rsync as the client; the server needs none.
- **For whom:** Windows and CosmoOS, which have no rsync. Where both sides have rsync, it already works through
  ceessh, and this adds nothing.
- **Protocol 29**, not 27 as SPEED.md first said: with 27, macOS's own client can delete files it was told to protect.
- **The largest danger is lost files, not break-ins:** a mistake in `--delete` erases what it should keep.
- **Off unless one line of the configuration turns it on.**
- **Order:** uploads on Unix, downloads on Unix, Windows, CosmoOS, then accounts limited to one folder. Each step is
  of use by itself, and is a place to stop.

## What was tried

rsync 3.5.1 (Homebrew) and macOS's own `/usr/bin/rsync` (openrsync, protocol 29) as clients, against rsync 3.5.1 made
to speak an older protocol with `--protocol`.

**An old protocol costs no speed.** Through ceessh 0.1.3 with 100 ms there and back, the login taken off, the middle
of 3 runs, up / down in seconds:

| | 27 | 29 | 31 | 32 |
|---|---|---|---|---|
| 100 files of 4 KB | 0.43 / 0.53 | 0.48 / 0.52 | 0.72 / 0.76 | 0.65 / 0.82 |
| 2000 files of 4 KB | 1.30 / 1.66 | 1.34 / 1.46 | 1.31 / 1.75 | 1.72 / 1.58 |
| 64 MB, 4 KB of it changed | 0.89 / 1.05 | 0.88 / 0.88 | 0.71 / 0.93 | 0.89 / 1.17 |

`scp -r` took 46.9 s for the same 100 files.

**Below 29, filter rules are lost.** `--delete --filter='P keep'` asks to keep the file `keep`:

| Client | Server speaks 27 or 28 | Server speaks 29 or later |
|---|---|---|
| macOS's | **deletes `keep`, says nothing, exit 0** | keeps it |
| rsync 3.5.1 | keeps it | keeps it |

rsync 3.5.1 also refuses `-F` (rules in files) below 29: "filter rules are too modern for remote rsync".

**What 29 cannot do:** ACLs (`-A`) and extended attributes (`-X`). rsync 3.5.1 says so and stops. Times are whole
seconds, from 1970 to 2106.

**The rest works with 29 from both clients**, where the client has the option: `-a`, `-z`, `-c`, `-H`, `-S`,
`--delete` and `--delete-after`, `--exclude`, `--inplace` with `--partial`, `--append`, `--backup`, `--numeric-ids`,
`--link-dest`. These trials show that the protocol allows it, not that ceessh will do all of it.

## What to build

### Turning it on

    Subsystem rsync internal-rsync

This is a line OpenSSH's `sshd` can read too, so a shared configuration keeps working. With it, a command whose first
two words are `rsync --server` is answered inside ceessh, in the user's own process and with the user's rights.
Without it, everything is as today.

- **A real rsync stays within reach:** `--rsync-path=/usr/bin/rsync` on the client, since only the bare name is
  caught. SPEED.md suggested using a real rsync by itself where there is one. An explicit line is better: the same
  command then always reaches the same program.
- **`ForceCommand` and a key's `command=` come first**, as for SFTP. An account limited to `internal-sftp` gets no
  rsync.

### Options

| | |
|---|---|
| **First** | done: see [What works now](#what-works-now) |
| **Later, if missed** | `-R`, `--append`, `--files-from`, `-s`; for uploads also `-H`, `-S`, `--backup`, `--link-dest` |
| **Not** | `-A`, `-X`, protocol 30 and later, the rsync daemon, `--fake-super`, writing devices |

- **An option that is not known stops the transfer** before anything changes, with its name in the message. Ignoring
  one could lose files. rsync shows such a message from the server, followed by its own "connection unexpectedly
  closed".
- **`-z` moves from "not at first" to "first"**, since `rsync -avz` is what most people type. `lib/std` has the
  compression; the old form of it, where unchanged blocks also enter the dictionary, has to be tried early.
- **`-a` asks for devices (`-D`).** They are skipped with a message, and the rest is copied.
- **Owners** are set only when root logs in, as rsync does.

### Without a shell

Today the user's shell reads the command. ceessh would have to do that part itself, on Windows too:

- the quoting that rsync adds: a file `zz y` arrives as `zz\ y`;
- `~` and `~/`;
- the wildcards of a download, `host:dir/*.txt`, which arrive as typed.

Nothing else: no variables, no `$(…)`, no `;`. Text that needs them is refused, not run.

### In the code

- `src/`: the protocol without I/O, as `sftp.cee` is: options, rules, the file list, matching, and MD4, which protocol
  29 needs and `lib/std` does not have. It works on a trait for files, as SFTP does.
- `unix/` and `windows/`: that trait, and the loop that moves the bytes. One process, which must never wait to write
  while the client waits to write too.
- An estimate: 3000 to 4000 lines with the tests, against 1000 for SFTP's protocol.

**Sources.** Apple's openrsync implements 29, and the older openrsync documents 27 in `rsync(5)`; both have the ISC
licence. gokrazy/rsync (BSD) is a second one to compare with. rsync itself is under the GPL: use its manual, its
release notes and its behaviour, not its code.

## Keeping files safe

Someone who logs in can already change everything that this could change, with SFTP or a shell. So the first question
is not what an attacker gains but what a mistake destroys.

**`--delete`:**

1. Nothing is deleted until the whole file list and every rule have arrived and been understood.
2. Nothing is deleted if the client reports that it could not read some of its own files, as rsync does.
3. Deleting stays in folders that the list names, never above the target, and never goes through a link.
4. On disks where `Photo` and `photo` are one file (Windows, macOS), names are compared as the disk does. Otherwise a
   new spelling could delete the file that was just copied.

**Copying:** a new file is written beside the old one, checked against the client's checksum, and only then takes its
name. With `--inplace` that is impossible, as in rsync.

## Keeping attackers out

rsync's own release notes list what went wrong there: 3.4.0, 3.4.3, 3.5.0 (33 problems) and 3.5.2. What of it applies:

| What went wrong in rsync | What ceessh does |
|---|---|
| Another user of the computer swaps a folder for a link during a transfer, and files are read or written elsewhere. Matters most when root copies. | The target that the client names may be reached through links. Below it none is followed: CeeSafe's file calls take `noSymbolicLinks` (Linux, macOS), and Windows' `NtCreateFile` takes `OBJ_DONT_REPARSE`. |
| Names that lead out of the target: `../x`, `/x` | The list is refused as a whole. On Windows also names with `\` or `:`, and those of devices such as `CON`. |
| Lengths and counts from the client that overflow | Every one has a limit. CeeSafe stops the program where C would write past the end. |
| Checksums made to collide, so that each byte costs a long search | A limit on the blocks compared at each position, and on the work done for nothing in a file: after that, the rest is sent as it is |
| Compressed data that grows without end | Unpacked in pieces, straight to the disk: it can fill the user's disk, as any upload can, not the memory |
| Lists that fill the memory | Limits: 10 million files, 1 GB of names, 1 MB of rules, 200,000 users and groups |
| A folder that a login is limited to (`-d`), left through `..` or a link | The part that does the protocol is given that folder as `/` and never sees a path above it. Links are resolved one name at a time, only within the folder; the call that then opens the file follows none. |
| Rules that name a file to read (`merge`), and errors that repeat its text | Read only below the target; errors give file and line, not the text |
| Control characters in names, shown in logs | Escaped, as for SFTP |

**Windows was the open question.** `NtCreateFile` with `OBJ_DONT_REPARSE` answers it. On a PC with Windows 11, while folders
were swapped for junctions all the time, it opened nothing outside in 30,786 successful tries; the ordinary call went
outside 9,357 times. It is as fast. A file is renamed relative to its open folder, since Windows follows links in a
longer name there.

MD4 and rsync's short block checksums are weak. They detect damage; SSH is what protects the data on its way.

## Order of work

| Step | What | Done when |
|---|---|---|
| 1 | **Uploads, Linux and macOS**, with `--delete`, rules and `-z`. **Done.** | both clients give the same result as with a real rsync |
| 2 | **Downloads, Linux and macOS**, with wildcards. **Done.** | the same, the other way |
| 3 | **Windows**, both ways, beginning with the trial of `NtCreateFile`. **Done.** | the same tests pass on the PC |
| 4 | **CosmoOS** and a release. **Done.** | its boot test copies a folder both ways, changes it, copies again |
| 5 | **Accounts limited to one folder**: `internal-rsync -d DIR`, and `-R` for reading only. **Done.** | tests that try to get out fail to |

Unix comes first although it needs this least, because there a real rsync can do the same job beside it for
comparison.

**Tests**, from step 1 on:

- **Beside a real rsync:** random folders, changes and options, sent to ceessh and to rsync; both must leave the same
  files.
- **Files that must survive:** every way of asking `--delete` to keep something, from both clients.
- **Damage:** lists, rules, checksums and data changed at random, as for SFTP (`CEESSH_FUZZ`).
- **Hostile clients:** one test for each row of the table above, and links swapped during a transfer.
- **Broken connections** at every stage: the old file is still whole.

Nobody outside has reviewed ceessh, and this would add much code that handles files. That is why it stays off by
default.

## What else could be done

- **Nothing:** `scp` and SFTP work on Windows and CosmoOS, slowly with many small files.
- **CosmoOS alone:** packaging the real rsync, if it builds there, is probably less work than steps 1, 2 and 4. It
  would not help Windows. Not tried.
- **Windows alone:** the rsync builds I know of need Cygwin or MSYS2 beside them, and have to be installed on each PC.

So this is worth building if Windows matters. If only CosmoOS does, try the package first.

## Sources

- rsync's [release notes](https://github.com/RsyncProject/rsync/blob/master/NEWS.md), [security
  policy](https://github.com/RsyncProject/rsync/blob/master/SECURITY.md) and
  [manual](https://download.samba.org/pub/rsync/rsync.1), read on 2026-12-24
- [Apple's openrsync](https://github.com/apple-oss-distributions/rsync), protocol 29
- [openrsync's rsync(5)](https://github.com/kristapsdz/openrsync/blob/master/rsync.5), protocol 27
- [gokrazy/rsync](https://github.com/gokrazy/rsync), protocol 27
