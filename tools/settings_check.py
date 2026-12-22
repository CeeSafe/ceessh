"""Checks what sshd_config, authorized_keys and certificates do, with OpenSSH's own programs as the client's side.

    python3 -I tools/settings_check.py [--only NAME]

Run as root, with a user to log in as (--user, made with `useradd -m -p '*'`): much of this is about becoming a user."""

import argparse, ctypes, os, pwd, re, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


class Skip(Exception): pass


def run(command, ok=0, timeout=30, **kw):
    r = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kw)
    if ok is not None and r.returncode != ok:
        raise AssertionError(f"{' '.join(map(str, command))}\nstatus {r.returncode}, not {ok}\n{r.stdout[-500:]}\n{r.stderr[-1500:]}")
    return r


def same(got, want):
    if got != want:
        raise AssertionError(f"got {got!r}, not {want!r}")


def holds(text, *all):
    if isinstance(text, bytes): text = text.decode(errors="replace")
    for what in all:
        if what not in text: raise AssertionError(f"{what!r} is not in {text[-1500:]!r}")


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

    def options(self, key="key", agent=False):
        key = key if isinstance(key, Path) else self.bed.dir / key
        return ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", *([] if agent else ["-o", "IdentityAgent=none"]), "-i", str(key)]

    def ssh(self, *command, key="key", more=(), user=None, **kw):
        return run(["ssh", *self.options(key, "-A" in more), "-p", self.port, *more, f"{user or self.bed.user}@127.0.0.1", *command], **kw)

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
                            (bed.dir / "nothing-here", ["key", good], []),
                            (bed.write("SSHKRL\n\0broken", "krl"), ["key"], [])):
        with Server(bed, f"TrustedUserCAKeys {ca}\nRevokedKeys {list_}", keys=bed.pub("key") + "\n" + bed.pub("rsa")) as s:
            try:
                for k in out: s.refused(key=k)
                for k in in_: s.ssh("true", key=k)
            except AssertionError as e:
                raise AssertionError(f"{list_}: {Path(list_).exists() and Path(list_).read_bytes()[:300]}\n{e}")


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
        base = "SetEnv ONE=1 TWO=\"a b\"\nExposeAuthInfo yes\nPrintLastLog no\nPrintMotd yes\nBanner /etc/motd\n"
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


class Echo:
    """Listens at a port or a path, and answers what it is sent, in capitals, once the other side has said that that is all."""

    def __init__(self, path=None):
        if path: self.door = socket.socket(socket.AF_UNIX); self.door.bind(str(path)); os.chmod(path, 0o666)
        else: self.door = socket.socket(); self.door.bind(("127.0.0.1", 0)); self.port = self.door.getsockname()[1]
        self.door.listen(100)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try: c, _ = self.door.accept()
            except OSError: return
            threading.Thread(target=self.answer, args=(c,), daemon=True).start()

    def answer(self, c):
        whole = b""
        while got := c.recv(1 << 16): whole += got
        try: c.sendall(whole.upper())
        except OSError: pass
        c.close()

    def __enter__(self): return self

    def __exit__(self, *a): self.door.close()


def ask(where, text=b"hello", wait=0.0):
    """What the echo at a port or path answers, or None."""
    end = time.time() + wait
    while True:
        try:
            c = socket.create_connection(where, 5) if isinstance(where, tuple) else socket.socket(socket.AF_UNIX)
            if not isinstance(where, tuple): c.connect(str(where))
            break
        except OSError:
            if time.time() > end: return None
            time.sleep(0.05)
    c.settimeout(20)
    with c:
        threading.Thread(target=lambda: (c.sendall(text), c.shutdown(socket.SHUT_WR)), daemon=True).start()
        whole = b""
        try:
            while got := c.recv(1 << 16): whole += got
        except OSError: return None
        return whole


class Client:
    """An ssh client that stays, with a control socket."""

    def __init__(self, server, *more, command=("-N",), key="key", user=None, env=None):
        self.control = server.bed.path("control")
        target = f"{user or server.bed.user}@127.0.0.1"
        options = server.options(key)
        self.base = ["ssh", *options, "-S", str(self.control), "-p", str(server.port)]
        self.target = target
        self.process = subprocess.Popen([*self.base, "-M", *more, *command, target], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        end = time.time() + 10
        while not self.control.exists():
            if time.time() > end or self.process.poll() is not None: raise AssertionError(self.process.communicate())
            time.sleep(0.02)

    def tell(self, *what, ok=0): return run([*self.base, *what[:-1], self.target, what[-1]] if what[0] == "true" else [*self.base, *what, self.target], ok=ok)

    def __enter__(self): return self

    def __exit__(self, *a):
        self.process.terminate()
        self.process.communicate()


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@check
def forwards_to_ports(bed):
    big = os.urandom(3 << 20).replace(b"z", b"y")
    with Server(bed, "") as s, Echo() as echo:
        port = free()
        with Client(s, "-L", f"127.0.0.1:{port}:127.0.0.1:{echo.port}", "-L", f"127.0.0.1:{port + 1}:127.0.0.1:1",
                    "-L", f"127.0.0.1:{port + 2}:localhost:{echo.port}") as c:
            here = ("127.0.0.1", port)
            same(ask(here, wait=5), b"HELLO")
            same(ask(("127.0.0.1", port + 2)), b"HELLO")
            assert ask(here, big) == big.upper()
            with ThreadPoolExecutor(40) as pool:
                for i, got in enumerate(pool.map(lambda i: ask(here, b"x%d" % i * 5000), range(150))):
                    assert got == b"X%d" % i * 5000, (i, len(got or b""))
            assert not ask(("127.0.0.1", port + 1)), "nobody listens at port 1"
            same(c.tell("true").returncode, 0)
        r = s.ssh(more=["-W", f"127.0.0.1:{echo.port}"], input=b"through")
        same(r.stdout, b"THROUGH")


@check
def forwards_back(bed):
    with Server(bed, "") as s, Echo() as echo:
        with Client(s) as c:
            given = int(c.tell("-O", "forward", "-R", f"0:127.0.0.1:{echo.port}").stdout)
            same(ask(("127.0.0.1", given)), b"HELLO")
            assert ask(("127.0.0.2", given)) is None, "it listens at other addresses"
            fixed = free()
            c.tell("-O", "forward", "-R", f"{fixed}:127.0.0.1:{echo.port}")
            same(ask(("127.0.0.1", fixed), os.urandom(0) + b"q" * 2000000), b"Q" * 2000000)
            with Client(s) as another: another.tell("-O", "forward", "-R", f"{fixed}:127.0.0.1:{echo.port}", ok=255)  # taken
            c.tell("-O", "cancel", "-R", f"{fixed}:127.0.0.1:{echo.port}")
            time.sleep(0.2)
            assert ask(("127.0.0.1", fixed)) is None, "it still listens"
            c.tell("-O", "forward", "-R", f"{fixed}:127.0.0.1:{echo.port}")
            same(ask(("127.0.0.1", fixed)), b"HELLO")
            c.tell("-O", "forward", "-R", f"22:127.0.0.1:{echo.port}", ok=255)  # the user's right, not root's
        time.sleep(0.3)
        assert ask(("127.0.0.1", given)) is None, "it still listens after the connection"
    for setting, asked, other in (("yes", "", True), ("clientspecified", "127.0.0.2:", True), ("clientspecified", "", False), ("no", "0.0.0.0:", False)):
        with Server(bed, f"GatewayPorts {setting}") as s, Echo() as echo, Client(s) as c:
            fixed = free()
            c.tell("-O", "forward", "-R", f"{asked}{fixed}:127.0.0.1:{echo.port}")
            same(ask(("127.0.0.2", fixed)), b"HELLO" if other else None)


@check
def forwards_unix_sockets(bed):
    with tempfile.TemporaryDirectory() as folder, Server(bed, "") as s, Echo(folder + "/echo") as echo, Server(
            bed, "StreamLocalBindUnlink yes\nStreamLocalBindMask 0111") as other:
        os.chmod(folder, 0o777)
        with Client(s, "-L", f"{folder}/near:{folder}/echo") as c:
            same(ask(folder + "/near", wait=5), b"HELLO")
            c.tell("-O", "forward", "-R", f"{folder}/far:{folder}/echo")
            same(ask(folder + "/far"), b"HELLO")
            same(os.stat(folder + "/far").st_mode & 0o777, 0o600)
            same(os.stat(folder + "/far").st_uid, pwd.getpwnam(bed.user).pw_uid)
            c.tell("-O", "forward", "-R", f"{folder}/far:{folder}/nothing", ok=255)
            c.tell("-O", "forward", "-R", f"{folder}/gone:{folder}/echo")
            c.tell("-O", "cancel", "-R", f"{folder}/gone:{folder}/echo")
            time.sleep(0.2)
            assert not os.path.exists(folder + "/gone")
            with Client(other, "-R", f"{folder}/far:{folder}/echo"):
                time.sleep(0.3)
                same(ask(folder + "/far"), b"HELLO")
                same(os.stat(folder + "/far").st_mode & 0o777, 0o666)


@check
def forwarding_is_limited(bed):
    with Echo() as echo, Echo() as second:
        def goes(s, port, key="key"):
            r = s.ssh(more=["-W", f"127.0.0.1:{port}"], key=key, input=b"a", ok=None)
            if r.returncode: holds(s.text(), f"refused to connect {bed.user} to 127.0.0.1 port {port}")
            return r.stdout == b"A"
        def back(s, key="key", port=0):
            with Client(s, key=key) as c: return c.tell("-O", "forward", "-R", f"{port}:127.0.0.1:{echo.port}", ok=None).returncode == 0
        for config, there, here in (("AllowTcpForwarding no", False, False), ("AllowTcpForwarding local", True, False), ("AllowTcpForwarding remote", False, True),
                                    ("DisableForwarding yes", False, False), (f"PermitOpen 127.0.0.1:{second.port}\nPermitListen none", False, False),
                                    (f"PermitOpen 127.0.0.1:{second.port} 127.0.0.1:{echo.port}\nPermitListen *:0", True, True), ("PermitOpen none", False, True),
                                    ("PermitOpen *:*", True, True), ("PermitListen 5", True, False)):
            with Server(bed, config) as s:
                same((config, goes(s, echo.port), back(s)), (config, there, here))
        port = free()
        keys = "\n".join((f'permitopen="127.0.0.1:{echo.port}",permitlisten="{port}" ' + bed.pub("key"), "no-port-forwarding " + bed.pub("other"),
                          "restrict,port-forwarding " + bed.pub("rsa")))
        with Server(bed, "", keys=keys) as s:
            same([goes(s, echo.port), goes(s, second.port), back(s, port=port), back(s)], [True, False, True, False])
            same([goes(s, echo.port, "other"), back(s, "other"), goes(s, second.port, "rsa"), back(s, "rsa")], [False, False, True, True])
        with tempfile.TemporaryDirectory() as folder, Echo(folder + "/echo"), Server(bed, "AllowStreamLocalForwarding remote") as s:
            os.chmod(folder, 0o777)
            assert s.ssh(more=["-W", folder + "/echo"], ok=None, input=b"a").stdout == b""
            with Client(s) as c: c.tell("-O", "forward", "-R", f"{folder}/far:{folder}/echo")


@check
def forwards_the_agent(bed):
    agent = bed.path("agent")
    p = subprocess.Popen(["ssh-agent", "-D", "-a", str(agent)], stdout=subprocess.DEVNULL)
    try:
        while not agent.exists(): time.sleep(0.02)
        env = {**os.environ, "SSH_AUTH_SOCK": str(agent)}
        run(["ssh-add", "-q", bed.dir / "other"], env=env)
        want = bed.pub("other").split()[1]
        with Server(bed, "", keys=bed.pub("key") + "\nno-agent-forwarding " + bed.pub("rsa")) as s, Server(bed, "AllowAgentForwarding no") as no:
            r = s.ssh("ssh-add -L; stat -c '%a %U' $SSH_AUTH_SOCK $(dirname $SSH_AUTH_SOCK); echo $SSH_AUTH_SOCK", more=["-A"], env=env)
            lines = r.stdout.decode().splitlines()
            holds(lines[0], want)
            same(lines[1:3], [f"600 {bed.user}", f"700 {bed.user}"])
            time.sleep(0.3)
            assert not os.path.exists(os.path.dirname(lines[3])), "the socket's folder is still there"
            for r in (s.ssh("echo [$SSH_AUTH_SOCK]", env=env), s.ssh("echo [$SSH_AUTH_SOCK]", more=["-A"], key="rsa", env=env),
                      no.ssh("echo [$SSH_AUTH_SOCK]", more=["-A"], env=env)):
                same(r.stdout, b"[]\n")
    finally: p.terminate()


X_CLIENT = """
import os, socket, struct, subprocess
d = os.environ["DISPLAY"]; host, n = d.split(":"); n = int(n.split(".")[0])
cookie = bytes.fromhex(subprocess.run(["xauth", "list", d], capture_output=True, text=True).stdout.split()[2])
for c in (cookie, bytes(16)):
    s = socket.create_connection((host, 6000 + n)); name = b"MIT-MAGIC-COOKIE-1"
    s.sendall(struct.pack("<BxHHHHxx", 0x6c, 11, 0, len(name), 16) + name + b"\\0" * 2 + c)
    try: got = s.recv(1)
    except OSError: got = b""
    print(d.split(":")[0], got)
"""


@check
def forwards_x11(bed):
    n = 77
    x = subprocess.Popen(["Xvfb", f":{n}", "-screen", "0", "64x64x8", "-nolisten", "tcp"], stderr=subprocess.DEVNULL)
    try:
        while not os.path.exists(f"/tmp/.X11-unix/X{n}"): time.sleep(0.05)
        env = {**os.environ, "DISPLAY": f":{n}", "XAUTHORITY": str(bed.path("xauthority"))}
        script = bed.write(X_CLIENT, "x.py")
        with Server(bed, "X11Forwarding yes") as s, Server(bed, "") as no, Server(bed, "X11Forwarding yes\nX11UseLocalhost no\nX11DisplayOffset 30") as wide:
            want = lambda host: f"{host} b'\\x01'\n{host} b''\n".encode()
            same(s.ssh(f"python3 {script}", more=["-Y"], env=env).stdout, want("localhost"))
            holds(wide.ssh(f"python3 {script}; echo $DISPLAY", more=["-Y"], env=env).stdout, ":30.0")
            same(no.ssh("echo [$DISPLAY]", more=["-Y"], env=env).stdout, b"[]\n")
            same(s.ssh("xauth list $DISPLAY | wc -l", more=["-Y"], env=env).stdout, b"1\n")
            with ThreadPoolExecutor(3) as pool:
                got = {r.stdout for r in pool.map(lambda i: s.ssh("echo $DISPLAY; sleep 1", more=["-Y"], env=env), range(3))}
            same(len(got), 3)
    finally:
        x.terminate()
        x.wait()


@check
def idle_channels(bed):
    def lasts(s, command, **kw):
        start = time.time()
        s.ssh(command, ok=None, **kw)
        return round(time.time() - start)
    with Server(bed, "ChannelTimeout session:command=1 direct-tcpip=1s") as s, Echo() as echo:
        same(lasts(s, "sleep 4"), 1)
        same(lasts(s, "for i in 1 2 3 4 5; do sleep 0.6; echo; done"), 3)
        port = free()
        with Client(s, "-L", f"127.0.0.1:{port}:127.0.0.1:{echo.port}"):
            with socket.create_connection(("127.0.0.1", port)) as c:
                start = time.time()
                same(c.recv(1), b"")
                same(round(time.time() - start), 1)
            same(ask(("127.0.0.1", port)), b"HELLO")
    with Server(bed, "ChannelTimeout global=1") as s: same(lasts(s, "sleep 4"), 1)
    with Server(bed, "ChannelTimeout session:shell=1 x11*=1") as s: same(lasts(s, "sleep 2"), 2)
    with Server(bed, "UnusedConnectionTimeout 1") as s:
        same(lasts(s, "sleep 2"), 2)
        with Client(s) as c:
            start = time.time()
            c.process.wait(10)
            same(round(time.time() - start), 1)


@check
def short_commands(bed):
    """Many at once: that a program has ended may arrive together with the answer that it has started."""
    with Server(bed, "MaxStartups 100") as s, ThreadPoolExecutor(12) as pool:
        for r in pool.map(lambda i: s.ssh("echo hi", timeout=60), range(600)): same(r.stdout, b"hi\n")


@check
def traffic_classes(bed):
    """Reads the class off the network process's own socket."""
    libc = ctypes.CDLL(None, use_errno=True)
    def class_of(s, *more):
        p = subprocess.Popen(["ssh", *s.options(), *more, "-p", str(s.port), f"{bed.user}@127.0.0.1", "echo in; sleep 2"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE)
        p.stdout.readline()
        found = []
        for d in Path("/proc").iterdir():
            try:
                words = (d / "cmdline").read_bytes().split(b"\0")
                if words[1:2] != [b"-N"] or str(s.config).encode() not in words: continue
            except OSError: continue
            pid = libc.syscall(434, int(d.name), 0)    # pidfd_open
            with socket.socket(fileno=libc.syscall(438, pid, 0, 0)) as c:  # pidfd_getfd
                found.append(c.getsockopt(socket.IPPROTO_IP, socket.IP_TOS))
            os.close(pid)
        p.terminate()
        p.wait()
        return found
    with Server(bed, "IPQoS af21 cs1") as s:
        same(class_of(s, "-tt"), [0x48])
        same(class_of(s, "-T"), [0x20])
    with Server(bed, "") as s: same(class_of(s, "-tt"), [0xB8])
    with Server(bed, "IPQoS none") as s: same(class_of(s, "-tt"), [0])


def with_password(s, password, *command, methods="password", key=None, prompts=1, user=None, **kw):
    """Logs in with a password, which a helper gives to ssh: `password` may be a list, one for each question."""
    bed = s.bed
    words = [password] if isinstance(password, str) else password
    count = bed.write("", "count")
    give = bed.write("#!/bin/sh\nn=$(wc -l < %s); echo >> %s\ncase $n in\n%s*) exit 1;; esac\n" % (count, count, "".join(
        f"{i}) cat <<'END'\n{w}\nEND\n;;\n" for i, w in enumerate(words))), "askpass", 0o755)
    o = s.options(key or "key")
    o[o.index("BatchMode=yes")] = "BatchMode=no"
    if key is None: o = o[:-2]
    return run(["ssh", *o, "-o", f"PreferredAuthentications={methods}", "-o", f"NumberOfPasswordPrompts={prompts}", "-p", s.port,
                f"{user or bed.user}@127.0.0.1", *command], env={**os.environ, "SSH_ASKPASS": str(give), "SSH_ASKPASS_REQUIRE": "force"},
               stdin=subprocess.DEVNULL, **kw)


@check
def passwords(bed):
    libcrypt = ctypes.CDLL("libcrypt.so.1")
    libcrypt.crypt.restype = ctypes.c_char_p
    crypt = lambda word, how: libcrypt.crypt(word.encode(), how.encode()).decode()
    change = lambda *o: run(["usermod", *o, bed.user])
    old = [l.split(":") for l in Path("/etc/shadow").read_text().splitlines() if l.startswith(bed.user + ":")][0]
    word = "it's a \u00fcber s3cret $x"
    try:
        with Server(bed, "") as s:
            for how in ("$6$abcdefgh$", "$5$rounds=2000$abcdefgh$", "$y$j9T$abcdefghijklmnopqrstu/$", "$2b$05$abcdefghijklmnopqrstuu"):
                change("-p", crypt(word, how))
                for m in ("password", "keyboard-interactive"):
                    same(with_password(s, word, "echo in", methods=m).stdout, b"in\n")
                    with_password(s, word + "x", "true", methods=m, ok=255)
                    same(with_password(s, ["no", "", word], "echo in", methods=m, prompts=3).stdout, b"in\n")
            holds(s.text(), f"Accepted password for {bed.user} from 127.0.0.1")
            holds(s.text(), f"Failed keyboard-interactive for {bed.user} from 127.0.0.1")
            with_password(s, word, "true", user="nobodyhere", ok=255)
            with_password(s, "", "true", user="root", ok=255)
            holds(s.text(), "does not take a password for root")
            # A key goes on as before, and an account that is locked or over does not, by either.
            s.ssh("true")
            change("-L")
            s.refused()
            with_password(s, word, "true", ok=255)
            change("-U")
            change("-e", "2020-01-01")
            s.refused()
            holds(s.text(), "the account has expired")
            change("-e", "")
            run(["chage", "-d", "0", bed.user])
            r = with_password(s, word, "echo in", ok=None)
            holds(r.stderr, "Your password has expired")
            assert b"in\n" not in r.stdout and r.returncode != 0, r
            run(["chage", "-d", "2020-01-01", "-M", "30", bed.user])
            holds(with_password(s, word, "echo in", ok=None).stderr, "Your password has expired")
            run(["chage", "-M", "-1", bed.user])
        with Server(bed, "PasswordAuthentication no") as s:
            for m in ("password", "keyboard-interactive"):
                with_password(s, word, "true", methods=m, ok=255)
            r = run(["ssh", *s.options("other"), "-p", s.port, f"{bed.user}@127.0.0.1"], ok=255)
            holds(r.stderr, "Permission denied (publickey).")
        with Server(bed, "PasswordAuthentication no\nMatch User nobody," + bed.user + "\nPasswordAuthentication yes\nMaxAuthTries 2") as s:
            with_password(s, word, "true")
            with_password(s, ["a", "b", word], "true", prompts=3, ok=255)
        # More than one method.
        with Server(bed, "AuthenticationMethods publickey,password publickey,publickey\nExposeAuthInfo yes",
                    keys='environment="A=1" ' + bed.pub("key") + "\nno-pty " + bed.pub("rsa")) as s:
            s.refused()
            with_password(s, word, "true", ok=255)
            r = with_password(s, word, "cat $SSH_USER_AUTH", methods="publickey,password", key="key")
            same([l.split()[0] for l in r.stdout.decode().splitlines()], ["publickey", "password"])
            holds(s.text(), f"Partial publickey for {bed.user}")
            same(s.ssh("cat $SSH_USER_AUTH", more=["-i", str(bed.dir / "rsa")]).stdout.count(b"publickey"), 2)
            # What one of the keys forbids stays forbidden.
            holds(s.ssh("tty", more=["-tt", "-i", str(bed.dir / "rsa")], ok=255, stdin=subprocess.DEVNULL).stderr, "PTY allocation request failed")
        with Server(bed, "AuthenticationMethods password,publickey") as s:
            r = with_password(s, word, "echo in", methods="publickey,password", key="key")
            same(r.stdout, b"in\n")
        change("-p", "")
        with Server(bed, "") as s, Server(bed, "PermitEmptyPasswords yes") as open_:
            with_password(s, "", "true", ok=255)
            same(run(["ssh", *open_.options("other"), "-p", open_.port, f"{bed.user}@127.0.0.1", "echo in"]).stdout, b"in\n")
    finally:
        change("-p", old[1], "-e", old[7] and time.strftime("%Y-%m-%d", time.gmtime(int(old[7]) * 86400)))
        run(["chage", "-d", old[2] or "-1", "-M", old[4] or "-1", bed.user])


@check
def security_keys(bed):
    """With OpenSSH's own stand-in for a security key, `make regress/misc/sk-dummy/sk-dummy.so` in its source."""
    provider = os.environ.get("CEESSH_SK_PROVIDER")
    if not provider: raise Skip("CEESSH_SK_PROVIDER does not name one")
    env = {**os.environ, "SSH_SK_PROVIDER": provider}
    keys = []
    for kind in ("ed25519-sk", "ecdsa-sk"):
        for option in ((), ("-O", "no-touch-required")):
            keys.append(bed.path(kind))
            run(["ssh-keygen", "-q", "-t", kind, *option, "-N", "", "-f", keys[-1]], env=env)
    pub = lambda k: Path(str(k) + ".pub").read_text().strip()
    ca = bed.write(bed.pub("ca"), "cas")
    for config, option, want in (("", "", "yes no yes no"), ("", "no-touch-required ", "yes yes yes yes"),
                                 ("PubkeyAuthOptions touch-required", "no-touch-required ", "yes no yes no"),
                                 ("PubkeyAuthOptions verify-required", "", "no no no no"), ("", "verify-required ", "no no no no")):
        with Server(bed, config, keys="\n".join(option + pub(k) for k in keys)) as s:
            got = " ".join("no" if s.ssh("true", key=k, ok=None, env=env).returncode else "yes" for k in keys)
            same((config, option, got), (config, option, want))
    with Server(bed, f"TrustedUserCAKeys {ca}") as s:
        for k in keys:
            for option in ((), ("-O", "no-touch-required")):
                c = bed.path("sk-cert")
                for ending in ("", ".pub"): shutil.copy(str(k) + ending, str(c) + ending)
                run(["ssh-keygen", "-q", "-s", bed.dir / "ca", "-I", "x", "-n", bed.user, *option, str(c) + ".pub"])
                s.ssh("true", key=c, env=env, ok=0 if option or k in keys[::2] else 255)


@check
def sftp_limits_and_log(bed):
    def sftp(s, script, ok=0):
        return run(["sftp", *s.options(), "-P", s.port, "-b", bed.write(script), f"{bed.user}@127.0.0.1"], ok=ok)
    with tempfile.TemporaryDirectory() as folder:
        os.chmod(folder, 0o777)
        with Server(bed, "Subsystem sftp internal-sftp -l INFO") as s:
            sftp(s, f"cd {folder}\nput /etc/hostname a\nrename a b\nchmod 640 b\nget b {bed.path('got')}\nmkdir d\nrmdir d\nls\nrm b\n")
            text = s.text()
            for line in (f"session opened for local user {bed.user} from [", f'open "{folder}/a" flags WRITE,CREATE,TRUNCATE mode 0644',
                         f'close "{folder}/a" bytes read 0 written {os.path.getsize("/etc/hostname")}', f'posix-rename old "{folder}/a" new "{folder}/b"',
                         f'set "{folder}/b" mode 640', f'mkdir name "{folder}/d" mode 0777', f'rmdir name "{folder}/d"', f'opendir "{folder}', 'closedir "',
                         f'remove name "{folder}/b"', f"session closed for local user {bed.user}"): holds(text, line)
        with Server(bed, "Subsystem sftp internal-sftp -P remove,mkdir -l VERBOSE") as s:
            r = sftp(s, f"put /etc/hostname {folder}/c\nrm {folder}/c\n", ok=1)
            holds(r.stderr, "Permission denied")
            holds(s.text(), "refusing remove request")
        with Server(bed, "Subsystem sftp internal-sftp -p open,close,read,realpath,stat,lstat,fstat,limits") as s:
            sftp(s, f"get {folder}/c {bed.path('got')}\n")
            sftp(s, f"put /etc/hostname {folder}/c\n", ok=1)
            sftp(s, f"ls {folder}\n", ok=1)


def interface_up(name):
    import fcntl
    with socket.socket() as s:
        flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH22x", name.encode(), 0))[:18])[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH22x", name.encode(), flags | 1))


@check
def tunnels(bed):
    """Packets put on one side's interface come out of the other's. Needs root on both sides, for the interfaces."""
    if not os.path.exists("/dev/net/tun"): raise Skip("this system has no tunnel interfaces")
    def through(a, b, packet):
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as x, socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as y:
            x.bind((a, 0x800)); y.bind((b, 3)); y.settimeout(5)
            x.send(packet)
            while (got := y.recv(65536)) != packet: pass
    with Server(bed, "PermitTunnel yes\nPermitRootLogin yes") as s:
        for mode, kind in (("point-to-point", "tun"), ("ethernet", "tap")):
            with Client(s, "-o", f"Tunnel={mode}", "-w", "41:42", user="root") as c:
                end = time.time() + 5
                while not os.path.exists(f"/sys/class/net/{kind}42") and time.time() < end: time.sleep(0.05)
                for n in (41, 42): interface_up(f"{kind}{n}")
                for size in (40, 1400):
                    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, size, 1, 0, 64, 17, 0, bytes((10, 9, 9, 1)), bytes((10, 9, 9, 2))) + os.urandom(size - 20)
                    packet = ip if kind == "tun" else b"\xff" * 6 + b"\x02\0\0\0\0\x01\x08\0" + ip
                    through(f"{kind}41", f"{kind}42", packet)
                    through(f"{kind}42", f"{kind}41", packet)
                same(c.process.poll(), None)
    def opens(s, asked="43:44", key="key", kind="tun"):
        with Client(s, "-w", asked, key=key, user="root") as c:
            time.sleep(0.5)
            return sorted(n for n in os.listdir("/sys/class/net") if n.startswith(kind) and n != kind + asked.split(":")[0])
    keys = "\n".join((bed.pub("key"), 'tunnel="47" ' + bed.pub("rsa"), "no-port-forwarding " + bed.pub("other")))
    with Server(bed, "PermitTunnel point-to-point\nPermitRootLogin yes", keys=keys) as s:
        same([opens(s), opens(s, "43:any", "rsa"), opens(s, "43:44", "rsa"), opens(s, key="other")], [["tun44"], ["tun47"], [], []])
    for config in ("PermitTunnel no", "PermitTunnel ethernet", "PermitTunnel yes\nDisableForwarding yes"):
        with Server(bed, config + "\nPermitRootLogin yes") as s: same((config, opens(s)), (config, []))


@check
def login_records(bed):
    """What `who`, `last`, `lastlog` and `lastb` say, which read the files the way the system's own programs write them."""
    if b"GLIBC_" not in Path(bed.server).read_bytes(): raise Skip("musl keeps no such records")
    here = Path("/run/utmp")
    new = not here.exists()
    if new: here.touch()
    says = lambda *c: " | ".join(l for l in run([*c], env={**os.environ, "LC_ALL": "C"}).stdout.decode().splitlines() if bed.user[:8] in l)
    try:
        with Server(bed, "") as s:
            def shell(typed, *o):
                return s.ssh(more=["-tt", *o], input=f"{typed}; exit\n".encode()).stdout.decode()
            line = re.search(r"/dev/(pts/\d+)", first := shell("tty; who; tty"))[1]
            holds(re.sub(r" +", " ", first), f"{bed.user} {line} ", "(127.0.0.1)")
            same(says("who"), "")
            holds(says("last", "-w", "-n", "3"), f"{bed.user} {line}", "127.0.0.1", "(00:00)")
            time.sleep(1.1)  # `last` takes a logout in this very second for none
            assert "still" not in (l := says("last", "-w", "-n", "1")), l
            holds(says("lastlog", "-u", bed.user), line, "127.0.0.1", time.strftime("%b %e"))
            holds(shell("echo still $((1+1))"), "still 2", time.strftime("Last login: %a %b %e "), " from 127.0.0.1")
            # Not for a command, nor for who asked for silence.
            assert "Last login" not in s.ssh("true", more=["-tt"], stdin=subprocess.DEVNULL).stdout.decode()
            # Two at once, and one whose client is cut off.
            both = [subprocess.Popen(["ssh", *s.options(), "-tt", "-p", str(s.port), f"{bed.user}@127.0.0.1", "sleep 60"],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) for _ in range(2)]
            def become(n):
                end = time.time() + 10
                while (got := says("who").count(bed.user)) != n and time.time() < end: time.sleep(0.05)
                same(got, n)
            become(2)
            both[0].kill(); become(1)
            both[1].kill(); become(0)
            for p in both: p.wait()
            if shutil.which("lastb"):
                with_password(s, "no", "true", ok=255)
                holds(says("lastb", "-w"), bed.user, "ssh:notty", "127.0.0.1")
        with Server(bed, "PrintLastLog no") as s:
            assert "Last login" not in s.ssh(more=["-tt"], input=b"exit\n").stdout.decode()
    finally:
        if new: here.unlink()


@check
def host_keys_in_an_agent(bed):
    agent = bed.path("agent")
    p = subprocess.Popen(["ssh-agent", "-D", "-a", str(agent)], stdout=subprocess.DEVNULL)
    try:
        while not agent.exists(): time.sleep(0.02)
        names = ("host", "host_rsa", "ca_other")
        run(["ssh-add", "-q", *(bed.dir / n for n in names)], env={**os.environ, "SSH_AUTH_SOCK": str(agent)})
        only = bed.path("public")
        only.mkdir()
        for n in names: shutil.copy(bed.dir / (n + ".pub"), only)
        lines = "".join(f"HostKey {only}/{n}{e}\n" for n, e in zip(names, ("", ".pub", "")))
        with Server(bed, f"HostKeyAgent {agent}\n{lines}") as s:
            for a in ("ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"): s.ssh("true", more=["-o", f"HostKeyAlgorithms={a}"])
            known = bed.write(f"[127.0.0.1]:{s.port} {bed.pub('host')}\n", "known")
            o = s.options()
            o[o.index("UserKnownHostsFile=/dev/null")] = f"UserKnownHostsFile={known}"
            run(["ssh", *o, "-o", "UpdateHostKeys=yes", "-o", "HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512", "-p", s.port, f"{bed.user}@127.0.0.1", "sleep 0.5"])
            holds(known.read_text(), bed.pub("host_rsa").split()[1])
    finally: p.terminate()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    p.add_argument("--user", default="ceesshtest")
    p.add_argument("--only")
    p.add_argument("--jobs", type=int, default=6)
    a = p.parse_args()
    if os.geteuid() != 0: sys.exit("run this as root")
    bed = Bed(a.server, a.user, tempfile.mkdtemp(prefix="ceessh-settings-"))
    alone = {tunnels, environments_and_messages, passwords, short_commands, login_records}  # the first two change the system's files
    chosen = [c for c in CHECKS if not a.only or a.only in c.__name__]
    failed = 0

    def one(c):
        start = time.time()
        try:
            c(bed)
            return f"ok       {c.__name__} ({time.time() - start:.1f} s)", 0
        except Skip as e:
            return f"skipped  {c.__name__}: {e}", 0
        except Exception as e:
            return f"FAILED   {c.__name__}: {type(e).__name__}: {e}", 1

    with ThreadPoolExecutor(a.jobs) as pool:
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
