# Making ceessh fast at copying files

Research of 2026-12-24, on ceessh 0.1.1 (`054e1a2`) with ceesafec 0.95.121. The first step, faster uploads, is built; the
rest is not.

## In short

1. **Uploads over a long link are now several times as fast**, with a change to the server alone. At 100 ms, 96 MB went up
   at 72 MB/s with `ssh` instead of 18, and at 44 MB/s with `scp` instead of 12.
2. **AES-GCM is about three times as fast as ChaCha20**, which OpenSSH's client asks for first. A line of configuration
   gives this today.
3. **rsync already works through ceessh** where both machines have it. At 100 ms, 100 small files took 1.6 s with rsync and
   46 s with `scp`. Windows and CosmoOS have no rsync: a receiver and sender built into ceessh would give it to them.
4. **Downloads over a long link are limited by the client.** Only several connections at once, or another client, get
   past that.

## What was measured

An Apple M1, busy with other work, so treat differences under about 20% as noise. macOS's own `sshd` (OpenSSH 10.6) is
the comparison, and OpenSSH's client is used throughout. Not measured: Linux, CosmoOS, a real long
link; Windows (x86-64) only for uploads, in section 1.

**On one machine** (512 MB, best of 2 runs, MB/s; the two halves are from different runs, under different load):

| | ceessh, ChaCha20 | OpenSSH, ChaCha20 | ceessh, AES-128-GCM | OpenSSH, AES-128-GCM |
|---|---|---|---|---|
| `ssh` download | 162 | 157 | 530 | 474 |
| `scp` download | 61 | 94 | 232 | 185 |
| `ssh` upload | 298 | 282 | 837 | 1151 |
| `scp` upload | 189 | 215 | 385 | 376 |

ceessh is about level with OpenSSH, but for `ssh` uploads with AES-GCM, where its server used 0.71 s of CPU against 0.50 s.

**With 100 ms of delay added** (both ways together, by a local proxy, AES-128-GCM):

| | ceessh | OpenSSH |
|---|---|---|
| `scp` download, 128 MB | 15 MB/s | 16 MB/s |
| `scp` upload, 128 MB | 13 MB/s | 16 MB/s |
| `scp -r`, 100 files of 4 KB, down / up | 48 s / 46 s | 46 s / 46 s |
| rsync, the same files, up | 1.6 s | 2.2 s |
| rsync, 128 MB already there with 4 KB changed, up | 1.4 s | 1.5 s |

`tar` through `ssh` took the 100 files in 0.9 s.

## Where the time goes

- **The window.** A client could have 2 MB on its way before the server must answer (`WINDOW` in `src/server.cee`), and at
  100 ms that is 20 MB/s at best, whatever the line can carry. OpenSSH's windows are 2 MB too. Downloads still have this
  limit: there it is the client's window.
- **Moving memory.** In an `ssh` upload, 52% of the network process's time was `memmove`, against 11% for AES-GCM: the queue
  to a program was shifted down after every partial write. No longer (section 1).
- **ChaCha20's checksum is worked out twice.** `lib/std` has fast ChaCha20 only together with a checksum of another form
  than SSH's, so `applyBody` throws that one away and `ceetls` computes the right one with slower code. The thrown-away
  one is 17% of the time, and the slow one about 22%.
- **Small files.** `scp` waits for each file's answers before it starts the next: about 4.5 round trips a file. The server
  cannot change that.
- **Small pipes.** The SFTP process passes 255 KB answers through a 64 KB pipe, and spends nearly all its time in `read` and
  `write`.

## What to do

### 1. Faster uploads, in the server (built)

- **The window grows**, from 2 MB to at most 16 MB, when it is what holds the client back (`src/growth.cee`). The server times
  how long a whole window takes. On a long link that is one round trip, however large the window; where something else is
  the limit, twice the window takes twice as long. So it doubles when even the fastest of three took 25 ms or more, and
  goes on only while doubling helps. It does not grow for a program that is slower than the link.
- **Memory has a limit.** A program that stops reading leaves at most its window in memory, and all channels of a
  connection have at most 32 MB beyond the 2 MB that each starts with.
- **The client hears after 256 KB** that it may send more, not after 512 KB.
- **The queues do not shift** (`src/queue.cee`): they keep a start position, and move the rest only when at least half is
  used.

With delay added by a local proxy. The Mac used AES-128-GCM, and its speeds leave the login out; the PC used the client's
first choice of cipher, and its times include the login:

| | before | now |
|---|---|---|
| Mac, 100 ms, `ssh` upload, 96 MB | 18 MB/s | **72 MB/s** |
| Mac, 100 ms, `scp` upload, 96 MB | 12 MB/s | **44 MB/s** |
| Windows, 100 ms, `ssh` upload, 160 MB | 9.4 s | **2.7 s** |
| Windows, 100 ms, `scp` upload, 160 MB | 10.5 s | **3.5 s** |
| Windows, 30 ms, `ssh` upload, 160 MB | 3.2 s | **1.4 s** |
| Windows, 30 ms, `scp` upload, 160 MB | 3.6 s | **1.9 s** |
| Windows, no delay, `scp` upload, 160 MB | 1.20 s | 1.18 s |

- The window needs about a second at 100 ms to grow, so small files gain nothing, and larger ones than these gain more.
- On Windows the client was Git's. **Microsoft's own `ssh` and `scp` 9.5 gain little** (`scp`
  13 to 16 MB/s at 100 ms): there the client is the limit.
- On one machine, `ssh` uploads with AES-GCM take about half the time in the server's own code (0.31 s of CPU instead of
  0.59 s for 512 MB; the system's part is the same), and `scp` is as fast as before.
- **Growing whenever the program keeps up is wrong.** The first version did, and `scp` on Windows without delay took a
  third longer; 4 MB were enough for part of that. Hence the clock.

### 2. Faster encryption

- **Today, by configuration:** `Ciphers ^aes128-gcm@openssh.com` in the client's `~/.ssh/config`. Or in the server's
  `sshd_config`, `Ciphers aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes256-ctr`, which every client then follows; a client with
  none of these cannot connect. Only worth it where the processor has AES instructions, as nearly all PCs and Macs do.
- **In CeeSafe:** offer ChaCha20 without the checksum, and the fast Poly1305 by itself, in `lib/std`. By the profile, the
  server's CPU time with ChaCha20 would fall by about a fifth (an estimate).
- **Several threads for one connection**, as HPN-SSH does for ChaCha20 (it reports about 90% more): not yet. It is a lot of
  new code in the most sensitive place, and AES-GCM already gives more.

### 3. rsync built in

rsync over SSH is the client running `rsync --server …` on the other side. ceessh could answer that command itself, as it
does SFTP, in the user's process and with the user's rights.

- **What it gives:** differences only, many small files at once, resuming, deleting what is gone, on Windows and CosmoOS
  with nothing to install, and with people's own rsync as the client.
- **How much:** protocol 27 first. OpenBSD's openrsync implements it and documents it in `rsync(5)`; gokrazy/rsync is another
  implementation to compare with. Files, folders, links, times, permissions, `--delete`, `--partial` and `--checksum`;
  not at first: ACLs, extended attributes, hard links, compression, or the rsync daemon.
- **The risk is security.** rsync 3.4.0 fixed a heap overflow in checksum lengths, and 3.5.0 (August 2026) fixed 33 problems,
  most of them about paths and symbolic links that lead out of the folder; two later ones let a client use up the CPU
  with crafted checksums. CeeSafe stops the first kind, not the others. So: open files relative to the target folder
  without following links, limit the work a checksum list can cause, and fuzz it like the SFTP server.
- **Off unless asked for** at first, with a real `rsync` used where there is one.

### 4. A copying client of our own

The way to fast downloads. OpenSSH's client allows 2 MB on its way and has no setting for more. Several connections add
up, with OpenSSH's client at 100 ms (96 MB, login not counted; the prototype server, which sends as today's does):

| connections | 1 | 4 | 8 |
|---|---|---|---|
| download | 19 MB/s | 54 MB/s | 74 MB/s |

`mscp` does this today against any SFTP server. One of ours could use one connection with a large window, send small files
without waiting between them, resume, and verify. It is the largest piece: ceessh has only the server's side of the
protocol, and `docs/PLAN.md` leaves client programs out.

### Not worth doing

- **The SFTP `check-file` extension** (hashes of blocks, from an old draft), as the base for sending differences: OpenSSH's
  `scp` and `sftp` do not use it, so nothing would get faster without a client of our own.
- **No encryption** (HPN-SSH's NONE): AES-GCM is 11 to 18% of the server's time.

## Also found: abandoned downloads

When the program that reads a download goes away, as in `ssh host 'cat big' | head -c 1000`, OpenSSH's server ends at
once. With ceessh 0.1.2 the client receives the rest for nothing, and an endless program never ends: one was still there
after four minutes.

**ceessh's part is built.** The client says that it has stopped reading (`eow@openssh.com`), and the server closes the
program's pipes, so that the program ends. What the client still sends goes on to the program. A program at a terminal
goes on until it is interrupted, and nothing more of it is sent.

**OpenSSH's client does not say it to ceessh yet.** It does so only to a server whose name begins with `OpenSSH`, because
some old servers broke on the message, and ceessh is `ceessh_0.1`. Tried with a build that calls itself
`OpenSSH.compatible_ceessh_0.1` (on Windows, with a hyphen for the dot): on macOS `cat /dev/zero` into `head -c 1000` ended
after 0.1 s, and on Windows a `type` of 500 MB after 0.1 to 0.3 s. Nothing was left running. As `ceessh_0.1` both were still
open when the trial gave up after 10 and 12 s.

What else the name would do, from the clients' sources of 2026-12-24:

- OpenSSH's client changes one more thing: it says that it wants no further sessions, which ceessh already obeys.
- WinSCP sends a symbolic link's two paths in OpenSSH's order, the reverse of the draft's, only to a server of this name.
  ceessh reads them in OpenSSH's order, so by WinSCP's source its links are now made the wrong way round (not tried).
- PuTTY, libssh, libssh2, Go's `x/crypto`, JSch and ssh2 (Node) look for a version after `OpenSSH_` and find none. The name
  must therefore not be `OpenSSH_` with something else after it: Go would take that for a version before 6.
- Scanners may count the server as OpenSSH.

The other way is to ask OpenSSH to add ceessh to the names its client knows, as its `PROTOCOL` file offers. That would help
only with clients released after that.

Two cases stay as they are with any name. OpenSSH's client says nothing for `ssh -W`. On Windows, a program that ignores
that its output is closed, such as an endless loop in PowerShell, runs on until the connection ends.

## Order

1. The window and the queues, on Unix and Windows: done. 2. Abandoned downloads: the server's part done, the name to be
decided. 3. The ChaCha20 functions, asked of CeeSafe. 4. rsync's receiver, then its sender. 5. A client, only if fast
downloads over long links matter.

## Sources

- OpenSSH: [sftp-client.c](https://github.com/openssh/openssh-portable/blob/master/sftp-client.c) (64 requests, their size from
  `limits@openssh.com`), [channels.h](https://github.com/openssh/openssh-portable/blob/master/channels.h) (2 MB windows),
  [nchan.c](https://github.com/openssh/openssh-portable/blob/master/nchan.c) and
  [PROTOCOL](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL) (`eow`)
- [HPN-SSH's README](https://github.com/rapier1/hpn-ssh/blob/master/HPN-README)
- [mscp](https://github.com/upa/mscp)
- rsync: [security advisories](https://rsync.samba.org/security.html), [NEWS](https://download.samba.org/pub/rsync/NEWS)
- [openrsync's rsync(5)](https://github.com/kristapsdz/openrsync/blob/master/rsync.5), [gokrazy/rsync](https://github.com/gokrazy/rsync)
- [draft-ietf-secsh-filexfer-extensions-00](https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-extensions-00)
