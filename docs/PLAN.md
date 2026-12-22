# ceessh: an SSH server in CeeSafe

The plan, 2026-12-22. An SSH-2 server that does what OpenSSH's `sshd` does, written in CeeSafe, in a repository of its
own, for Linux, macOS, Windows and CosmoOS. "ceessh" is a working name.

**What "pure CeeSafe" means here.** No C source file, and no C library except the operating system's own (libc on Unix,
the Win32 DLLs on Windows), called through `extern "C"`. The protocol, the cryptography, SFTP, the configuration
language and the key formats are CeeSafe.

## 1. Where CosmoOS is today (main at d3584f74)

- The base system's SSH server is **dropbear** 2026.94, in C (`ports/dropbear/`): keys only (Ed25519, RSA), no
  forwarding. `/etc/dropbear/start` makes the host key at first boot.
- **OpenSSH** 10.6p1, in C (`ports/openssh/`), gives the base system `sftp-server`, and two optional packages:
  `openssh-client`, and `openssh-server`, which takes port 22 from dropbear. No OpenSSL, so no RSA or ECDSA keys.
- `sshd_config` there: keys only, root by key, no forwarding, no login records, the `sftp` subsystem.
- Both are static musl programs that run through CosmoOS's Linux personality. `make test-ports` (step s) logs in, runs a
  command and copies a file both ways.

## 2. What already exists in CeeSafe

| Needed | Where it is |
|---|---|
| SHA-1, SHA-256, HMAC-SHA-256, AES-128/256 (block, CTR, GCM), constant-time compare | CeeSafe's `lib/std` |
| SHA-384/512, HMAC-SHA-512, ChaCha20, Poly1305, X25519, Ed25519, ECDH and ECDSA on P-256 and P-384, RSA sign, verify and key generation | `ceetls` (MIT or Apache-2.0), tested with Project Wycheproof's vectors, against OpenSSL, and for timing |
| Blowfish (for encrypted private keys) | CeeSafeLibs `bcrypt` |
| Sockets, files, threads, channels, processes with pipes | CeeSafe's `lib/std` |

New cryptography to write: AES-192, SHA-3/SHAKE and ML-KEM-768, sntrup761, P-521, finite-field Diffie-Hellman, UMAC,
bcrypt-pbkdf. New system code: pseudo-terminals, switching user, ConPTY and the Windows service.

## 3. The design

- **`ceessh`, a library with no I/O:** bytes in, bytes and events out. Packets, key exchange, authentication, channels,
  SFTP's messages, key files. Every part is tested without a socket, and fuzzed.
- **`ceessh_crypto`:** the new cryptography, apart, so it can be reviewed alone and later move to `ceetls`.
- **`ceesshd`, the program:** the configuration, the listener, sessions, and one platform layer with a Unix and a
  Windows implementation. CosmoOS uses the Unix one through its Linux personality.
- **One process per connection.** The listener accepts and starts a new process of the same program for each connection,
  as OpenSSH does. A failed CeeSafe check ends that connection and no other. On Unix the part that talks to a client not
  yet authenticated runs as an unprivileged user, and a small privileged part holds the host keys and answers a fixed set
  of questions.

## 4. Order of work

Each stage ends with something that runs and is tested against stock clients. Stages 1 to 4 are built; what is left of 3
and 4 is CosmoOS on AArch64 and a real Windows machine.

1. **Log in and run a command, on Linux.** Version exchange, strict key exchange (the Terrapin fix), Curve25519, Ed25519
   host key and logins, ChaCha20-Poly1305, AES-GCM, AES-CTR with HMAC, rekeying, commands, shells on a terminal, exit
   status and signals. Host key generation.
2. **Files.** SFTP version 3 built in, with OpenSSH's extensions, so `scp` and `sftp` work; old-protocol `scp` where the
   system has one.
3. **CosmoOS.** The package, its service, and `make test-ports` running against it. Same limits as today's
   `sshd_config`, so it can replace the C package.
4. **Windows.** Building, ConPTY terminals, starting a session as the user who logged in, `administrators_authorized_keys`,
   running as a service.
5. **Configuration and keys.** `sshd_config` with `Match` and `Include`, `-t` and `-T`, `authorized_keys` options, RSA and
   ECDSA keys, certificates, ML-KEM-768 with X25519.
6. **Hardening.** Privilege separation, `chroot`, login limits (`MaxStartups`, `LoginGraceTime`, `PerSourcePenalties`), logs.
7. **Forwarding.** Local and remote TCP, Unix sockets, agent, X11, with every `Permit...` rule.
8. **Passwords.** Password and keyboard-interactive logins, `AuthenticationMethods`, host-based logins.
9. **The rest of the list below**, then macOS packaging.

## 5. The feature checklist

`[1]` is the stage that does it.

**Transport**
- [x] Key exchange: `curve25519-sha256`, `ecdh-sha2-nistp256/384` [1]
- [x] `mlkem768x25519-sha256` [5]
- [ ] `sntrup761x25519-sha512`, `ecdh-sha2-nistp521`, `diffie-hellman-group14/16/18`, group exchange [9]
- [x] Strict key exchange, `ext-info`, `server-sig-algs`, rekeying by bytes [1]
- [x] Ciphers: `chacha20-poly1305@openssh.com`, `aes128/256-gcm@openssh.com`, `aes128/256-ctr` [1]
- [ ] `aes192-ctr`, rekeying by time [9]
- [x] MACs: `hmac-sha2-256/512` and their `-etm` forms [1]
- [ ] `umac-64/128`, `hmac-sha1` (off by default) [9]
- [ ] Compression `zlib@openssh.com` [9]
- [x] Host keys: Ed25519, ECDSA, several keys [1]
- [ ] Host keys: RSA, host certificates, host key rotation (`hostkeys-00`) [5];
  an agent holding the host key [9]

**Logging in**
- [x] Public keys: Ed25519, ECDSA, RSA (SHA-2 signatures only) [1]
- [ ] OpenSSH certificates [5]; FIDO keys (`sk-`) [9]
- [ ] `authorized_keys` with all its options, `AuthorizedKeysCommand`, principals, `TrustedUserCAKeys`, `RevokedKeys` [5];
  binary revocation lists (KRL) [9]
- [ ] Password, keyboard-interactive, `AuthenticationMethods`, host-based [8]
- [ ] `AllowUsers`, `DenyUsers`, groups, `PermitRootLogin`, `MaxAuthTries` [5]

**Sessions**
- [x] Shell, command, subsystem, terminal with modes and window size, environment (`AcceptEnv`), signals, exit
  status, several sessions on one connection [1]
- [x] SFTP version 3 with `posix-rename`, `statvfs`, `hardlink`, `fsync`, `lsetstat`, `limits`, `expand-path`,
  `copy-data`, `home-directory`, `users-groups-by-id`; `internal-sftp` with `-R`, `-d` and `-u` [2]
- [ ] `internal-sftp` with `ChrootDirectory` [6], its log of transfers (`-f`, `-l`) [5], `-P` and `-p` [9]
- [ ] `ForceCommand`, `PermitTTY`, `PermitUserRC`, `Banner`, message of the day [5]; last login and login records [9]

- [x] CosmoOS package and service [3]; Windows: ConPTY terminals, sessions as the user who logged in,
  `administrators_authorized_keys`, the service, SFTP on its drives [4]

**Forwarding** [7]
- [ ] Local, remote, Unix sockets, agent, X11; `PermitOpen`, `PermitListen`, `GatewayPorts`, `DisableForwarding`
- [ ] `PermitTunnel` (tun devices) [9]

**Running the server**
- [ ] `sshd_config`: every keyword read; one that is not supported is an error that names it, never ignored [5]
- [ ] `Match`, `Include`, `-t`, `-T`, `-D`, `-d`, `-e`, `-f`, `-p`, `-h`, `-o` [5]; reload on SIGHUP [6]
- [ ] Keep-alives, idle timeouts (`ChannelTimeout`, `UnusedConnectionTimeout`) [6]
- [ ] Syslog and the Windows event log [6]

## 6. Left out, and why

- **PAM and Kerberos (GSSAPI).** Both are C libraries loaded into the server. Passwords are checked against the system's
  own password file instead. They could come later as calls to the system's library, which would no longer be pure.
- **SSH 1 and DSA keys.** OpenSSH has removed both.
- **PKCS#11 smart cards for host keys.** Vendors ship these as C libraries. An agent holding the host key covers much of it.
- **The client programs** (`ssh`, `sftp`, `ssh-agent`, `ssh-add`, and `ssh-keygen` beyond making and showing keys).
  You asked for the server; `openssh-client` stays the C package on CosmoOS.
- **Solaris, AIX and SELinux support.**

## 7. Security

An SSH server is open to the whole network before anyone logs in, and this one has new cryptographic code. CeeSafe's
checks stop memory errors. They do not stop these:

- **Wrong answers.** A key exchange or signature check that accepts something it must refuse. Most likely in ML-KEM,
  sntrup761, P-521 and Diffie-Hellman, which are new.
- **Timing.** Code whose speed depends on a secret can leak a host key. CeeSafe has a value barrier, but the C compiler
  has the last word.
- **Protocol order.** Accepting a message at the wrong time (Terrapin in 2023, libssh's login bypass in 2018).
- **No outside review.** `ceetls` says of itself that it has had none and should not protect anything until it has. The
  same is true of this.

How it is tested:

- **Published vectors:** the RFCs', NIST's for SHA-3 and ML-KEM, Project Wycheproof's for the curves, RSA and ML-KEM.
- **Against others:** OpenSSH's, dropbear's and PuTTY's clients, for every algorithm, both ways.
- **Hostile clients:** a test client that sends messages out of order, cut short, oversized or altered.
- **Fuzzing** of every parser, and the allocation-failure sweep.
- **Timing tests** (dudect's method, `ceetls`'s tool) on every operation with a secret.

**Advice:** keep dropbear as CosmoOS's default until someone outside has reviewed this. Until then it is an optional
package that you choose to install.

## 8. Risks to the plan

- **Two compiler versions.** `ceetls` needs ceesafec 0.95.77 or later and CosmoOS is pinned to 0.95.69. The CosmoOS port
  would build from a source archive that carries the generated C, as `make dist` does, so the pin can stay.
- **CosmoOS's 1.3 rules** do not list this work, so its pull request will say you chose it.
- **Windows** needs a real Windows machine for the last tests: GitHub's runners, or yours.
