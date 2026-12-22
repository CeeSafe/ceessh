"""Checks what sshd_config, authorized_keys and certificates do, with OpenSSH's own programs as the client's side.

    python3 -I tools/settings_check.py [--only NAME]

Run as root, with a user to log in as (--user, made with `useradd -m`): much of this is about becoming a user."""

import argparse, os, pwd, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


def run(command, ok=0, timeout=30, **kw):
    r = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kw)
    if ok is not None and r.returncode != ok:
        raise AssertionError(f"{' '.join(map(str, command))}\nstatus {r.returncode}, not {ok}\n{r.stdout[-500:]}\n{r.stderr[-1500:]}")
    return r


def same(got, want):
    if got != want:
        raise AssertionError(f"got {got!r}, not {want!r}")


def holds(text, what):
    if isinstance(text, bytes): text = text.decode(errors="replace")
    if what not in text:
        raise AssertionError(f"{what!r} is not in {text[-1500:]!r}")


class Bed:
    """A folder with keys, and servers with configurations of their own."""

    def __init__(self, server, user, folder):
        self.server, self.user, self.dir = server, user, Path(folder)
        os.chmod(folder, 0o755)
        for name, kind in (("host", "ed25519"), ("host_rsa", "rsa"), ("key", "ed25519"), ("rsa", "rsa"), ("other", "ed25519"),
                           ("ca", "ed25519"), ("ca_rsa", "rsa"), ("ca_other", "ecdsa")):
            run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", name, "-f", self.dir / name])
        self.count, self.lock = 0, threading.Lock()

    def path(self, name):
        with self.lock:
            self.count += 1
            return self.dir / f"{self.count}-{name}"

    def pub(self, name):
        return (self.dir / f"{name}.pub").read_text().strip()

    def write(self, text, name="file", mode=0o644):
        p = self.path(name)
        p.write_text(text)
        os.chmod(p, mode)
        return p

    def certificate(self, *options, key="key", ca="ca", id="an id"):
        """A certificate for a copy of `key`, whose path it gives."""
        p = self.path(key)
        for ending in ("", ".pub"): shutil.copy(self.dir / (key + ending), str(p) + ending)
        os.chmod(p, 0o600)
        run(["ssh-keygen", "-q", "-s", self.dir / ca, "-I", id, *options, str(p) + ".pub"])
        return p


class Server:
    def __init__(self, bed, config, keys=None, options=("-De",), wait=True):
        self.bed = bed
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        keys = bed.pub("key") if keys is None else keys
        self.keys = bed.write(keys + "\n", "keys")
        base = f"Port {self.port}\nListenAddress 127.0.0.1\nStrictModes no\n"
        if "HostKey" not in config: base += f"HostKey {bed.dir}/host\n"
        if "AuthorizedKeysFile" not in config: base += f"AuthorizedKeysFile {self.keys}\n"
        if "PerSourcePenalties" not in config: base += "PerSourcePenalties no\n"
        self.config = bed.write(base + config + "\n", "config")
        self.logfile = bed.path("log")
        self.log = open(self.logfile, "wb")
        self.process = subprocess.Popen([bed.server, *options, "-f", self.config], stderr=self.log, stdin=subprocess.DEVNULL,
                                        stdout=self.log)
        end = time.time() + 10
        while wait:
            try:
                with socket.create_connection(("127.0.0.1", self.port), 1) as s: s.recv(100)
                break
            except OSError:
                if time.time() > end:
                    raise AssertionError("the server does not listen: " + self.text())
                time.sleep(0.05)

    def __enter__(self): return self

    def __exit__(self, *a):
        self.process.terminate()
        self.process.wait()

    def text(self): return self.logfile.read_text(errors="replace")

    def options(self, key="key"):
        key = key if isinstance(key, Path) else self.bed.dir / key
        return ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", str(key)]

    def ssh(self, *command, key="key", more=(), user=None, **kw):
        return run(["ssh", *self.options(key), "-p", self.port, *more, f"{user or self.bed.user}@127.0.0.1", *command], **kw)

    def refused(self, *a, **kw): return self.ssh(*(a or ("true",)), ok=255, **kw)


@check
def certificates(bed):
    ca = bed.write(bed.pub("ca") + "\n" + bed.pub("ca_rsa") + "\n", "cas")
    with Server(bed, f"TrustedUserCAKeys {ca}\nMatch User root\nAuthorizedPrincipalsFile {bed.write('# who\nboss\nrestrict helper\n')}",
                keys=f'cert-authority,principals="x,y*" {bed.pub("ca_other")}\n') as s:
        u = bed.user
        same(s.ssh("echo in", key=bed.certificate("-n", u)).stdout, b"in\n")
        holds(s.text(), 'certificate "an id" serial 0 CA SHA256:')
        same(s.ssh("echo in", key=bed.certificate("-n", f"a,{u}", key="rsa", ca="ca_rsa")).stdout, b"in\n")
        s.refused(key="key")  # without its certificate
        s.refused(key=bed.certificate("-n", "somebody"))
        s.refused(key=bed.certificate("-n", u, "-V", "-2h:-1h"))
        s.refused(key=bed.certificate("-n", u, "-V", "+1h:+2h"))
        s.refused(key=bed.certificate("-n", u, "-h"))  # a host's
        s.refused(key=bed.certificate("-n", u, ca="other"))
        s.refused(key=bed.certificate())  # for nobody
        same(s.ssh("echo no", key=bed.certificate("-n", u, "-O", "force-command=echo forced $SSH_ORIGINAL_COMMAND")).stdout,
             b"forced echo no\n")
        s.ssh("true", key=bed.certificate("-n", u, "-O", "source-address=10.0.0.0/8,127.0.0.0/8"))
        s.refused(key=bed.certificate("-n", u, "-O", "source-address=10.0.0.0/8"))
        s.refused(key=bed.certificate("-n", u, "-O", "critical:unknown@x=1"))
        s.ssh("true", key=bed.certificate("-n", u, "-O", "extension:unknown@x=1"))
        tty = lambda *o: s.ssh("tty", key=bed.certificate("-n", u, *o), more=["-tt"], ok=None, stdin=subprocess.DEVNULL).stdout
        holds(tty(), "/dev/")
        assert b"/dev/" not in tty("-O", "no-pty")
        # In authorized_keys, with principals of its line's.
        s.ssh("true", key=bed.certificate("-n", "yes", ca="ca_other"))
        s.refused(key=bed.certificate("-n", u, ca="ca_other"))
        # The names of AuthorizedPrincipalsFile, and not the user's.
        s.ssh("true", key=bed.certificate("-n", "boss"), user="root")
        s.refused(key=bed.certificate("-n", "root"), user="root")
        assert b"/dev/" not in s.ssh("tty", key=bed.certificate("-n", "helper"), user="root", more=["-tt"], ok=None,
                                     stdin=subprocess.DEVNULL).stdout


@check
def host_certificates(bed):
    host, rsa = (bed.certificate("-h", "-n", "127.0.0.1", key=k) for k in ("host", "host_rsa"))
    lines = "".join(f"HostKey {p}\nHostCertificate {p}-cert.pub\n" for p in (host, rsa))
    with Server(bed, lines) as s:
        known = bed.write(f"@cert-authority * {bed.pub('ca')}\n", "known")
        for a in ("ssh-ed25519-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com"):
            more = ["-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes", "-o", f"HostKeyAlgorithms={a}"]
            options = s.options()
            options[options.index("StrictHostKeyChecking=no")] = "StrictHostKeyChecking=yes"
            options[options.index("UserKnownHostsFile=/dev/null")] = f"UserKnownHostsFile={known}"
            run(["ssh", *options, "-o", f"HostKeyAlgorithms={a}", "-p", s.port, f"{bed.user}@127.0.0.1", "true"])


@check
def new_host_keys_are_learned(bed):
    with Server(bed, f"HostKey {bed.dir}/host\nHostKey {bed.dir}/host_rsa") as s:
        known = bed.write(f"[127.0.0.1]:{s.port} {bed.pub('host')}\n[127.0.0.1]:{s.port} {bed.pub('other')}\n", "known")
        options = s.options()
        options[options.index("UserKnownHostsFile=/dev/null")] = f"UserKnownHostsFile={known}"
        run(["ssh", *options, "-o", "UpdateHostKeys=yes", "-o", "HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512", "-p", s.port,
             f"{bed.user}@127.0.0.1", "sleep 0.5"])
        after = known.read_text()
        holds(after, bed.pub("host_rsa").split()[1])
        assert bed.pub("other").split()[1] not in after, "the key the server no longer has is still there"


@check
def revoked(bed):
    ca = bed.write(bed.pub("ca"), "cas")
    good = bed.certificate("-n", bed.user, "-z", "5", id="good", key="other")
    bad = bed.certificate("-n", bed.user, "-z", "7", id="bad", key="other")
    named = bed.certificate("-n", bed.user, "-z", "9", id="named", key="other")
    def krl(spec):
        p = bed.path("krl")
        run(["ssh-keygen", "-q", "-k", "-f", p, "-s", str(bed.dir / "ca.pub"), bed.write(spec, "spec")])
        return p
    for list_, out, in_ in ((bed.write(bed.pub("other") + "\n" + bed.pub("key") + "\n"), [good, "key"], ["rsa"]),
                            (bed.write(bed.pub("ca") + "\n"), [good], ["key"]),
                            (krl("serial: 7\nid: named\n"), [bad, named], [good, "key"]),
                            (krl("serial: 6-1000\nserial: 1\n"), [bad, named], [good]),
                            (krl("serial: 1\nserial: 3\nserial: 7\nserial: 9\nserial: 12\n"), [bad, named], [good]),
                            (krl(f"key: {bed.pub('rsa')}\n"), ["rsa"], ["key", good]),
                            (krl(f"sha1: {bed.pub('rsa')}\nsha256: {bed.pub('other')}\n"), ["rsa", good], ["key"]),
                            (bed.dir / "nothing here", ["key", good], []),
                            (bed.write("SSHKRL\n\0broken", "krl"), ["key"], [])):
        with Server(bed, f"TrustedUserCAKeys {ca}\nRevokedKeys {list_}", keys=bed.pub("key") + "\n" + bed.pub("rsa")) as s:
            try:
                for k in out: s.refused(key=k)
                for k in in_: s.ssh("true", key=k)
            except AssertionError as e:
                raise AssertionError(f"{list_}: {Path(list_).read_bytes()[:300]}\n{e}")


@check
def commands_for_keys(bed):
    # Programs that root trusts stand where only root can put them.
    d = Path("/usr/local/libexec/ceessh-check")
    d.mkdir(parents=True, exist_ok=True)
    try:
        keys, principals, slow = d / "keys", d / "principals", d / "loose"
        keys.write_text(f'#!/bin/sh\necho "ran as $(id -un): $*" >&2\necho "$*" > /tmp/ceessh-check-args\n[ "$1" = {bed.user} ] && echo "$3 $4"\n')
        principals.write_text('#!/bin/sh\necho "team-$1"\n')
        slow.write_text(f"#!/bin/sh\necho '{bed.pub('key')}'\n")
        for p, mode in ((keys, 0o755), (principals, 0o755), (slow, 0o777)): os.chmod(p, mode)
        with Server(bed, f"AuthorizedKeysFile none\nAuthorizedKeysCommand {keys} %u %U %t %k\nAuthorizedKeysCommandUser nobody\n"
                         f"TrustedUserCAKeys {bed.write(bed.pub('ca'))}\nAuthorizedPrincipalsCommand {principals} %u\n"
                         f"AuthorizedPrincipalsCommandUser nobody") as s:
            s.ssh("true")
            holds(Path("/tmp/ceessh-check-args").read_text(), f"{bed.user} {pwd.getpwnam(bed.user).pw_uid} ssh-ed25519 AAAA")
            same(pwd.getpwuid(os.stat("/tmp/ceessh-check-args").st_uid).pw_name, "nobody")
            s.refused(user="root")
            s.ssh("true", key=bed.certificate("-n", f"team-{bed.user}", key="other"))
        with Server(bed, f"AuthorizedKeysFile none\nAuthorizedKeysCommand {slow}\nAuthorizedKeysCommandUser nobody") as s:
            s.refused()
            holds(s.text(), "others than root can change it")
    finally:
        shutil.rmtree(d)
        Path("/tmp/ceessh-check-args").unlink(missing_ok=True)


@check
def options_of_keys(bed):
    key = bed.pub("key")
    for options, good in (('from="10.0.0.0/8"', False), ('from="10.0.0.0/8,127.0.0.1"', True), ('expiry-time="20200101"', False),
                          ('expiry-time="20990101"', True), ('unknown-option', False)):
        with Server(bed, "", keys=f"{options} {key}") as s:
            (s.ssh if good else s.refused)("true")
    with Server(bed, "PermitUserEnvironment A*", keys=f'environment="ABC=1",environment="LD_X=2" {key}') as s:
        same(s.ssh("echo $ABC/$LD_X").stdout, b"1/\n")
    with Server(bed, "", keys=f'environment="ABC=1" {key}') as s:
        same(s.ssh("echo $ABC/").stdout, b"/\n")


@check
def match_blocks(bed):
    included = bed.write("Match User nobody\nForceCommand echo nobody\n")
    with Server(bed, f"Include {included}\nForceCommand echo main\nMatch User {bed.user} Address 127.0.0.0/8\nForceCommand echo \"block  %\"\n"
                     f"Match Group root\nForceCommand echo by-group\nPermitTTY no\nMatch LocalPort 1\nForceCommand echo port") as s:
        same(s.ssh("x").stdout, b"block  %\n")
        same(s.ssh("x", user="root").stdout, b"by-group\n")
    for line, good in ((f"AllowUsers {bed.user}@127.0.0.1", True), (f"AllowUsers {bed.user}@10.*", False), ("AllowGroups nosuch", False),
                       (f"AllowGroups {bed.user}", True), (f"DenyGroups {bed.user}", False), ("DenyUsers root", True),
                       (f"DenyUsers {bed.user}@127.0.0.0/8", False)):
        with Server(bed, line) as s: (s.ssh if good else s.refused)("true")


@check
def root_logins(bed):
    key = bed.pub("key")
    for value, plain, forced in (("yes", True, True), ("prohibit-password", True, True), ("forced-commands-only", False, True), ("no", False, False)):
        for good, line in ((plain, key), (forced, f'command="true" {key}')):
            with Server(bed, f"PermitRootLogin {value}", keys=line) as s: (s.ssh if good else s.refused)("true", user="root")


@check
def cages(bed):
    cage = Path(tempfile.mkdtemp(prefix="cage-", dir="/srv"))
    try:
        os.chmod(cage, 0o755)
        (cage / "in").mkdir()
        shutil.chown(cage / "in", bed.user)
        with Server(bed, f"Subsystem sftp internal-sftp\nMatch User {bed.user}\nChrootDirectory {cage}\nForceCommand internal-sftp -d /in") as s:
            o = [*s.options(), "-P", str(s.port), "-b", "-", f"{bed.user}@127.0.0.1"]
            f = bed.write("some text")
            out = run(["sftp", *o], input=f"pwd\nput {f} new\nls /\nget /../../etc/passwd {bed.dir}/stolen\n".encode(), ok=1).stdout.decode()
            holds(out, "Remote working directory: /in\n")
            holds(out, "/in")
            same((cage / "in/new").read_text(), "some text")
            assert b"root:" not in s.ssh("cat /etc/passwd", ok=None, stdin=subprocess.DEVNULL).stdout
            same(s.ssh("true", user="root").returncode, 0)
        os.chmod(cage, 0o777)
        with Server(bed, f"ChrootDirectory {cage}\nForceCommand internal-sftp") as s:
            s.refused()
            holds(s.text(), "others than root can change the directory of ChrootDirectory")
    finally:
        shutil.rmtree(cage)


@check
def environments_and_messages(bed):
    home = Path(pwd.getpwnam(bed.user).pw_dir)
    ssh = home / ".ssh"
    ssh.mkdir(exist_ok=True)
    motd = Path("/etc/motd")
    before = motd.read_text() if motd.exists() else None
    try:
        (ssh / "rc").write_text("echo rc-ran\n")
        (ssh / "environment").write_text("# x\nFROM_FILE=1\nLD_PRELOAD=2\n")
        motd.write_text("message of the day\n")
        base = "SetEnv ONE=1 TWO=\"a b\"\nExposeAuthInfo yes\nPrintMotd yes\nBanner /etc/motd\n"
        with Server(bed, base + "PermitUserEnvironment FROM*") as s:
            out = s.ssh("echo $ONE $TWO $FROM_FILE/$LD_PRELOAD; cut -c1-22 $SSH_USER_AUTH; ls -l $SSH_USER_AUTH | cut -c1-10",
                        more=["-o", "SendEnv=ONE"])
            holds(out.stdout, "rc-ran\n1 a b 1/\npublickey ssh-ed25519")
            holds(out.stdout, "-rw-------")
            o = [x.replace("LogLevel=ERROR", "LogLevel=INFO") for x in s.options()]
            holds(run(["ssh", *o, "-p", s.port, f"{bed.user}@127.0.0.1", "true"]).stderr, "message of the day")
            p = subprocess.run(["ssh", *s.options(), "-tt", "-p", str(s.port), f"{bed.user}@127.0.0.1"], input=b"exit\n", stdout=subprocess.PIPE, timeout=20)
            holds(p.stdout, "rc-ran\r\nmessage of the day\r\n")
        time.sleep(0.3)
        same(list(Path("/tmp").glob("sshauth.*")), [])
        with Server(bed, "PermitUserRC no") as s: same(s.ssh("echo $FROM_FILE/").stdout, b"/\n")
        with Server(bed, "", keys="no-user-rc " + bed.pub("key")) as s: same(s.ssh("echo x").stdout, b"x\n")
        Path("/etc/nologin").write_text("closed today\n")
        with Server(bed, "") as s:
            holds(s.ssh("true", ok=254).stdout, "closed today")
            s.ssh("true", user="root")
    finally:
        Path("/etc/nologin").unlink(missing_ok=True)
        for f in ("rc", "environment"): (ssh / f).unlink(missing_ok=True)
        motd.write_text(before) if before is not None else motd.unlink(missing_ok=True)


@check
def silent_clients(bed):
    with Server(bed, "ClientAliveInterval 1\nClientAliveCountMax 2") as s:
        p = subprocess.Popen(["ssh", *s.options(), "-p", str(s.port), f"{bed.user}@127.0.0.1", "sleep 100"])
        time.sleep(3.5)
        assert p.poll() is None, "a client that answers was cut off"
        os.kill(p.pid, signal.SIGSTOP)
        end = time.time() + 6
        while "does not answer" not in s.text() and time.time() < end: time.sleep(0.1)
        os.kill(p.pid, signal.SIGCONT)
        same(p.wait(10), 255)
        holds(s.text(), "the client does not answer")


@check
def rekeying(bed):
    with Server(bed, "RekeyLimit 1M 1s\nLogLevel DEBUG") as s:
        r = s.ssh("head -c 20000000 /dev/zero; sleep 2.5; echo end", more=["-v", "-o", "LogLevel=DEBUG1"])
        same(len(r.stdout), 20000004)
        n = r.stderr.count(b"SSH2_MSG_KEXINIT received")
        assert n >= 18, f"the keys were changed {n} times"


@check
def too_many_logins(bed):
    hold = lambda port: socket.create_connection(("127.0.0.1", port), 5)
    with Server(bed, "MaxStartups 3\nLogLevel VERBOSE\nLoginGraceTime 3") as s:
        time.sleep(0.2)
        held = [hold(s.port) for _ in range(3)]
        for h in held: holds(h.recv(50), "SSH-2.0")
        s.refused()
        holds(s.text(), "too many are logging in")
        time.sleep(3.2)
        s.ssh("true")
        holds(s.text(), "timeout before authentication")
    with Server(bed, "MaxStartups 10\nPerSourceMaxStartups 1\nLogLevel VERBOSE") as s:
        time.sleep(0.2)
        h = hold(s.port)
        holds(h.recv(50), "SSH-2.0")
        s.refused()
        h.close()
        time.sleep(0.2)
        s.ssh("true")


@check
def penalties(bed):
    with Server(bed, "PerSourcePenalties authfail:3s min:2s noauth:0\nLogLevel VERBOSE") as s:
        s.refused(key="other")
        time.sleep(0.2)
        s.refused()
        holds(s.text(), "its source is being punished")
        time.sleep(3)
        s.ssh("true")
    with Server(bed, "PerSourcePenalties authfail:3s min:0 noauth:0\nPerSourcePenaltyExemptList 127.0.0.0/8") as s:
        s.refused(key="other")
        s.ssh("true")


@check
def attempts(bed):
    with Server(bed, "MaxAuthTries 2\nMaxSessions 1") as s:
        o = [*s.options("other"), "-i", str(bed.dir / "rsa"), "-i", str(bed.dir / "key")]
        r = run(["ssh", *o, "-p", s.port, f"{bed.user}@127.0.0.1", "true"], ok=255)
        holds(r.stderr.lower(), "too many authentication failures")
        s.ssh("true")


@check
def restart_and_end(bed):
    pid = bed.path("pid")
    s = Server(bed, f"PidFile {pid}\nBanner none", options=("-e",), wait=True)  # behind, as OpenSSH's
    same(s.process.wait(5), 0)
    n = int(pid.read_text())
    try:
        s.ssh("true")
        p = subprocess.Popen(["ssh", *s.options(), "-p", str(s.port), f"{bed.user}@127.0.0.1", "sleep 1.5; echo still"], stdout=subprocess.PIPE)
        time.sleep(0.7)
        s.config.write_text(s.config.read_text() + "ForceCommand echo new\n")
        os.kill(n, signal.SIGHUP)
        time.sleep(0.5)
        same(s.ssh("x").stdout, b"new\n")
        same(int(pid.read_text()), n)
        same(p.communicate(timeout=10)[0], b"still\n")  # connections go on
    finally:
        os.kill(n, signal.SIGTERM)
    time.sleep(0.5)
    assert not pid.exists(), "the pid file is still there"
    s.refused()


@check
def system_log(bed):
    if os.path.exists("/dev/log"):
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as log:
        log.bind("/dev/log")
        os.chmod("/dev/log", 0o666)
        log.settimeout(5)
        try:
            with Server(bed, "SyslogFacility LOCAL3", options=("-D",)) as s:
                s.ssh("true")
                lines = []
                while not any("Accepted" in l for l in lines): lines.append(log.recv(4096).decode())
                assert re.match(r"<158>[A-Z][a-z]{2} [ 0-3]\d \d\d:\d\d:\d\d ceesshd\[\d+\]: Accepted publickey for ", lines[-1]), lines
                same(s.text(), "")
        finally:
            os.unlink("/dev/log")


@check
def weak_keys(bed):
    with Server(bed, "RequiredRSASize 4096", keys=bed.pub("rsa") + "\n" + bed.pub("key")) as s:
        s.refused(key="rsa")
        s.ssh("true")
    with Server(bed, "PubkeyAcceptedAlgorithms -rsa*,ssh-ed25519", keys=bed.pub("rsa") + "\n" + bed.pub("key")) as s:
        s.refused(key="rsa")
        s.refused()


@check
def inetd(bed):
    s = Server(bed, "")
    s.__exit__()
    command = f"ProxyCommand={bed.server} -i -e -f {s.config}"
    same(run(["ssh", *s.options(), "-o", command, f"{bed.user}@x", "echo by-pipes; head -c 3000000 /dev/zero | wc -c"]).stdout,
         b"by-pipes\n3000000\n")


@check
def shown_settings(bed):
    """`-T` beside OpenSSH's own."""
    theirs = shutil.which("sshd")
    config = bed.write(f"""Port 2200
ListenAddress 127.0.0.1
HostKey {bed.dir}/host
LoginGraceTime 1m30s
MaxAuthTries 3
ClientAliveInterval 2m
AcceptEnv LANG LC_*
AllowUsers a b@10.0.0.0/8
Banner /b
Subsystem sftp internal-sftp -R
Ciphers -aes*-ctr
RekeyLimit 1G 1h
PermitRootLogin without-password
Match User a
    X11DisplayOffset 3
    Banner none
    AuthorizedKeysFile /k/%u .x
    ForceCommand  a "b  c" d
Match Address 10.0.0.0/8,!10.1.0.0/16
    MaxSessions 4
    PermitTTY no
""")
    interesting = ("logingracetime maxauthtries clientaliveinterval clientalivecountmax maxsessions banner forcecommand permittty "
                   "permitrootlogin authorizedkeysfile x11displayoffset strictmodes tcpkeepalive usedns permituserrc "
                   "maxstartups persourcemaxstartups persourcenetblocksize exposeauthinfo pubkeyauthentication ignorerhosts "
                   "chrootdirectory allowusers acceptenv subsystem port").split()
    def shown(server, *o):
        out = {}
        for line in run([server, "-T", "-f", config, *o]).stdout.decode().splitlines():
            k, _, v = line.replace("without-password", "prohibit-password").partition(" ")
            if k.lower() in interesting: out.setdefault(k.lower(), []).extend(v.split() if k.lower() in ("acceptenv", "allowusers") else [v])
        return out
    for who in ([], ["-C", "user=a,host=h,addr=1.2.3.4"], ["-C", "user=root,host=h,addr=10.2.0.1"], ["-C", "user=a,host=h,addr=10.1.0.1"]):
        ours = shown(bed.server, *who)
        if theirs:
            other = shown(theirs, *who)
            for k in interesting:
                if ours.get(k) != other.get(k): raise AssertionError(f"{who} {k}: ours {ours.get(k)}, OpenSSH's {other.get(k)}")
    for bad, why in (("Nonsense 1", "is not supported"), ("Match User x\nPort 1", "not allowed within a Match block"), ("UsePAM yes", "not supported yet"),
                     ("PermitTTY perhaps", "must be yes or no")):
        r = run([bed.server, "-t", "-f", bed.write(f"HostKey {bed.dir}/host\n{bad}\n")], ok=255)
        holds(r.stderr, why)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    p.add_argument("--user", default="ceesshtest")
    p.add_argument("--only")
    a = p.parse_args()
    if os.geteuid() != 0: sys.exit("run this as root")
    bed = Bed(a.server, a.user, tempfile.mkdtemp(prefix="ceessh-settings-"))
    alone = {environments_and_messages}  # these change the system's files
    chosen = [c for c in CHECKS if not a.only or a.only in c.__name__]
    failed = 0

    def one(c):
        start = time.time()
        try:
            c(bed)
            return f"ok       {c.__name__} ({time.time() - start:.1f} s)", 0
        except Exception as e:
            return f"FAILED   {c.__name__}: {type(e).__name__}: {e}", 1

    with ThreadPoolExecutor(6) as pool:
        for text, bad in pool.map(one, [c for c in chosen if c not in alone]):
            print(text, flush=True)
            failed += bad
    for c in chosen:
        if c in alone:
            text, bad = one(c)
            print(text, flush=True)
            failed += bad
    print(f"{failed} of {len(chosen)} failed; the files are in {bed.dir}" if failed else f"{len(chosen)} checks")
    sys.exit(1 if failed else 0)


main()
