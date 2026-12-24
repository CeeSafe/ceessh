#!/usr/bin/env python3
"""Runs ceesshd.exe, and logs in to it with OpenSSH's ssh, scp and sftp.

    tools/windows_check.py --server ceesshd.exe [--run 'wine64'] [--drive Z:]

On Windows the server runs as this user, whom it serves. Elsewhere `--run` is the command that runs Windows programs (wine),
and `--drive` the drive on which it shows this system's files. Wine is not Windows: what depends on the system itself (its
accounts, the service, how a console draws) has to be seen on Windows.
"""
import argparse, os, re, shlex, shutil, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path

CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


def run(command, ok=0, timeout=40, **kw):
    p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kw)
    if ok is not None and p.returncode != ok:
        raise Exception(f"{command[0]} gave {p.returncode}, not {ok}: {p.stderr.decode(errors='replace')[-600:]}")
    return p


def same(got, want):
    if got != want:
        raise Exception(f"{str(got)[:300]!r}, not {str(want)[:300]!r}")


class Bed:
    def __init__(self, o):
        self.runner = shlex.split(o.run)
        self.dir = Path(tempfile.mkdtemp(prefix="ceessh-windows-", dir=o.folder))
        os.chmod(self.dir, 0o777)  # with --run the server may be another user
        self.drive = o.drive
        self.server = o.server
        out = run([*self.runner, self.server, "-K", self.win(self.dir / "host")]).stdout.decode()
        same(out.split()[0], run(["ssh-keygen", "-lf", str(self.dir / "host.pub")]).stdout.decode().split()[1])
        for name in ("key", "other", "forced", "files"):
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(self.dir / name)])
        line = lambda n: (self.dir / f"{n}.pub").read_text()
        (self.dir / "keys").write_text(line("key") + 'command="echo forced: %SSH_ORIGINAL_COMMAND%",no-pty ' + line("forced")
                                       + 'command="internal-sftp -R",restrict ' + line("files"))
        self.start(self, "")
        # On Wine a program on a pseudo-console has it, but not as its standard streams.
        self.con = ">con" if self.runner else ""
        self.user = run([*self.runner, "cmd.exe", "/c", "echo %USERNAME%"]).stdout.decode().strip()

    def start(self, at, more):
        """A server whose configuration ends with `more`; `at` gets its port, process and log."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            at.port = s.getsockname()[1]
        config = self.dir / f"config{at.port}"
        config.write_text(f"""
Port {at.port}
ListenAddress 127.0.0.1
HostKey "{self.win(self.dir / 'host')}"
AuthorizedKeysFile "{self.win(self.dir / 'keys')}"
StrictModes no
{'' if 'PerSourcePenalties' in more else 'PerSourcePenalties no'}
Subsystem sftp internal-sftp
AcceptEnv LANG TEST_*
{more}
""")
        at.logfile = self.dir / f"log{at.port}"
        with open(at.logfile, "wb") as log:
            at.process = subprocess.Popen([*self.runner, self.server, "-f", self.win(config)], stderr=log, stdout=log,
                                          stdin=subprocess.DEVNULL)
        end = time.time() + 20
        while b"listening" not in at.logfile.read_bytes():
            if time.time() > end or at.process.poll() is not None:
                raise Exception("the server does not listen: " + at.logfile.read_text())
            time.sleep(0.1)

    def with_settings(self, more): return Other(self, more)

    def win(self, path):
        """A path here as the server's system has it."""
        return (self.drive + str(path)).replace("/", "\\")

    def sftp(self, path):
        """The same, as the server's SFTP has it."""
        return ("/" + self.drive + str(path)) if self.drive else "/" + str(path).replace("\\", "/")

    def options(self, key="key", batch="yes"):
        return ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.devnull, "-o", f"BatchMode={batch}",
                "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", str(self.dir / key)]

    def ssh(self, *command, key="key", more=(), user=None, port=None, batch="yes", **kw):
        return run(["ssh", *self.options(key, batch), "-p", str(port or self.port), *more, f"{user or self.user}@127.0.0.1", *command], **kw)


class Other:
    """Another server beside the first, with settings of its own."""
    def __init__(self, bed, more):
        self.bed = bed
        bed.start(self, more)

    def __enter__(self): return self

    def __exit__(self, *a):
        self.process.terminate()
        self.process.wait()

    def ssh(self, *command, **kw): return self.bed.ssh(*command, port=self.port, **kw)

    def log(self): return self.logfile.read_text(errors="replace")


@check
def command_and_status(bed):
    r = bed.ssh("echo hello& echo oops 1>&2& exit 7", ok=7)
    same((r.stdout.split(), r.stderr.split()), ([b"hello"], [b"oops", b"1"][:1]))


@check
def quotes(bed):
    same(bed.ssh('echo "a  b" c').stdout.strip(), b'"a  b" c')


@check
def environment(bed):
    r = bed.ssh("echo %TEST_A%/%USERNAME%/%SSH_CONNECTION%/%CD%", more=["-o", "SetEnv=TEST_A=xyz"]).stdout.decode().strip().split("/")
    same((r[0], r[1].lower(), len(r[2].split())), ("xyz", bed.user.lower(), 4))
    home = bed.ssh("echo %USERPROFILE%").stdout.decode().strip()
    same(r[3].lower(), home.lower())


@check
def refusals(bed):
    bed.ssh("echo x", key="other", ok=255)
    bed.ssh("echo x", user="somebody", ok=255)


@check
def big_output_and_input(bed):
    data = os.urandom(200_000).hex().encode() + b"\r\n"
    (bed.dir / "big").write_bytes(data * 10)
    same(bed.ssh(f'type "{bed.win(bed.dir / "big")}"').stdout, data * 10)
    # `findstr` reads lines and writes those that match.
    lines = b"".join(b"line %d\r\n" % i for i in range(20000))
    same(bed.ssh('findstr line', input=lines).stdout.split(), lines.split())


@check
def shell_on_pipes(bed):
    # Wine's cmd.exe forgets the status when its commands come from a pipe.
    out = bed.ssh(input=b"echo from-%USERNAME%\r\nexit 5\r\n", ok=0 if bed.runner else 5).stdout.decode()
    assert f"from-{bed.user}".lower() in out.lower(), out


@check
def terminal(bed):
    out = bed.ssh(f"echo on-a-terminal {bed.con}& exit 4", more=["-tt"], ok=4, stdin=subprocess.DEVNULL).stdout
    assert b"on-a-terminal" in out, out


@check
def terminal_shell(bed):
    p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), "-tt", f"{bed.user}@127.0.0.1",
                          *(["cmd.exe <con >con 2>con"] if bed.runner else [])], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE)
    p.stdin.write(b"echo type-%USERNAME%-d\r")
    p.stdin.flush()
    time.sleep(2)
    p.stdin.write(b"exit 6\r")
    p.stdin.flush()
    out = p.stdout.read()
    same(p.wait(20), 6)
    assert f"type-{bed.user}-d".lower().encode() in out.lower(), out


@check
def forced_command(bed):
    same(bed.ssh("something else", key="forced").stdout.strip(), b"forced: something else")


@check
def several_at_once(bed):
    ps = [subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), f"{bed.user}@127.0.0.1", f"echo {i}"],
                           stdout=subprocess.PIPE) for i in range(6)]
    same([p.communicate(timeout=40)[0].strip() for p in ps], [str(i).encode() for i in range(6)])


@check
def hang_up_ends_it(bed):
    p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), f"{bed.user}@127.0.0.1", "ping -n 300 127.0.0.1"],
                         stdout=subprocess.PIPE)
    time.sleep(2)
    p.terminate()
    p.wait()
    time.sleep(2)
    left = run([*bed.runner, "tasklist.exe"], ok=None).stdout.lower()
    assert b"ping" not in left, "the program runs on after its connection has gone"


@check
def client_stops_reading(bed):
    """The program ends when the client's reader goes away."""
    big = bed.dir / "big"
    big.write_bytes(bytes(100_000_000))
    p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), f"{bed.user}@127.0.0.1", f"type {bed.win(big)}"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    try:
        assert p.stdout.read(1000)
        p.stdout.close()
        assert p.wait(20) != 0  # `type` could not write all of it
    finally:
        p.kill()
        p.wait()


@check
def files(bed):
    d = bed.dir / "files.d"
    d.mkdir()
    os.chmod(d, 0o777)
    data = os.urandom(3_000_000)
    (d / "a").write_bytes(data)
    o = [*bed.options(), "-P", str(bed.port)]
    there = f"{bed.user}@127.0.0.1"
    run(["scp", *o, str(d / "a"), f"{there}:{bed.sftp(d)}/b"])
    run(["scp", *o, f"{there}:{bed.sftp(d)}/b", str(d / "c")])
    assert (d / "c").read_bytes() == data
    tree = d / "tree" / "deep"
    tree.mkdir(parents=True)
    for i in range(150): (tree / f"n {i} \u00e9").write_bytes(b"x" * i)
    os.utime(tree / "n 2 \u00e9", (1_000_000_000, 1_000_000_001))
    run(["scp", "-pr", *o, str(d / "tree"), f"{there}:{bed.sftp(d)}/copy"])
    same({p.name: p.read_bytes() for p in (d / "copy/deep").iterdir()}, {p.name: p.read_bytes() for p in tree.iterdir()})
    same(int((d / "copy/deep/n 2 \u00e9").stat().st_mtime), 1_000_000_001)
    p = bed.sftp(d)
    out = run(["sftp", *o, "-b", "-", there], input=f"""pwd
mkdir {p}/m
rename {p}/b {p}/m/moved
ls -l {p}/m
chmod 444 {p}/m/moved
chmod 644 {p}/m/moved
-rename {p}/m/moved {p}/a/none
rm {p}/m/moved
rmdir {p}/m
ls /
df {p}
cd {p}/tree/deep/..
pwd
""".encode()).stdout.decode()
    assert "Remote working directory: /C:/" in out, out
    assert re.search(r"-rw-r--r--.* 3000000 .*moved", out), out
    assert "/C:" in out.split("ls /")[1], out
    assert f"Remote working directory: {p}/tree\n" in out.replace("\r", ""), out
    assert not (d / "m").exists()
    out = run(["sftp", *o, "-b", "-", there], input=f"put {d}/a {p}/a:stream\n".encode(), ok=1)
    run(["sftp", *o, "-b", "-", there], input=b"ls //127.0.0.1/c$\n", ok=1)


@check
def only_files(bed):
    d = bed.dir / "ro"
    d.mkdir()
    os.chmod(d, 0o777)
    (d / "a").write_bytes(b"text")
    o = [*bed.options("files"), "-P", str(bed.port)]
    there = f"{bed.user}@127.0.0.1"
    run(["scp", *o, f"{there}:{bed.sftp(d)}/a", str(d / "b")])
    same((d / "b").read_bytes(), b"text")
    run(["scp", *o, str(d / "a"), f"{there}:{bed.sftp(d)}/c"], ok=None)
    assert not (d / "c").exists()
    assert b"hello" not in bed.ssh("echo hello", key="files", ok=None, input=b"").stdout


@check
def algorithms(bed):
    for o in ("KexAlgorithms=mlkem768x25519-sha256", "KexAlgorithms=sntrup761x25519-sha512", "KexAlgorithms=ecdh-sha2-nistp521",
              "Ciphers=aes256-gcm@openssh.com",
              "Ciphers=aes128-ctr", "Compression=yes"):
        same(bed.ssh("echo in", more=["-o", o]).stdout.strip(), b"in")
    with bed.with_settings("KexAlgorithms diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256") as s:
        s.ssh("echo x")
        s.ssh("echo x", more=["-o", "KexAlgorithms=diffie-hellman-group14-sha256"])


@check
def match_and_settings(bed):
    piece = bed.dir / "piece.conf"
    piece.write_text(f"Match User {bed.user.lower()}\nForceCommand echo piece %SSH_ORIGINAL_COMMAND% %ONE%\nSetEnv ONE=1\n")
    with bed.with_settings(f'Include "{bed.win(bed.dir)}\\pie*.conf"\nMatch User somebody\nForceCommand echo wrong') as s:
        same(s.ssh("asked").stdout.strip(), b"piece asked 1")
    piece.unlink()
    for refusing in (f"DenyUsers {bed.user.lower()}", "AllowUsers somebody", "PubkeyAuthentication no", "ChrootDirectory C:\\"):
        with bed.with_settings(refusing) as s: s.ssh("echo x", ok=255)
    with bed.with_settings("AllowGroups *") as s: s.ssh("echo x")


@check
def certificates(bed):
    d = bed.dir
    for ca in ("ca", "ca_host"): run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / ca)])
    def certified(name, *o):
        for e in ("", ".pub"): shutil.copy(d / ("other" + e), d / (name + e))
        run(["ssh-keygen", "-q", "-s", str(d / "ca"), "-I", "an id", *o, str(d / (name + ".pub"))])
        return name
    run(["ssh-keygen", "-q", "-s", str(d / "ca_host"), "-I", "host", "-h", "-n", "127.0.0.1", str(d / "host.pub")])
    good = certified("good", "-n", bed.user.lower())
    revoked = certified("revoked", "-n", bed.user.lower(), "-z", "9")
    (d / "spec").write_text("serial: 9\n")
    run(["ssh-keygen", "-q", "-k", "-f", str(d / "krl"), "-s", str(d / "ca.pub"), str(d / "spec")])
    settings = "\n".join(f'{k} "{bed.win(d / f)}"' for k, f in
                         (("TrustedUserCAKeys", "ca.pub"), ("RevokedKeys", "krl"), ("HostCertificate", "host-cert.pub")))
    with bed.with_settings(settings) as s:
        same(s.ssh("echo in", key=good).stdout.strip(), b"in")
        s.ssh("echo x", key=revoked, ok=255)
        s.ssh("echo x", key=certified("else", "-n", "somebody"), ok=255)
        s.ssh("echo x", key="other", ok=255)
        (d / "known").write_text("@cert-authority * " + (d / "ca_host.pub").read_text())
        s.ssh("echo x", more=["-o", f"UserKnownHostsFile={d / 'known'}", "-o", "StrictHostKeyChecking=yes"])


@check
def two_methods(bed):
    with bed.with_settings("AuthenticationMethods publickey,publickey") as s:
        s.ssh("echo x", ok=255)
        (bed.dir / "keys2").write_text((bed.dir / "key.pub").read_text() + (bed.dir / "other.pub").read_text())
        s.ssh("echo x", more=["-i", str(bed.dir / "other")], ok=255)
    with bed.with_settings("AuthenticationMethods publickey,password\nMaxAuthTries 3") as s:
        s.ssh("echo x", ok=255)
        assert "Partial publickey" in s.log(), s.log()


def echo_server():
    """Sends back what it gets, once the client has said that it is done."""
    s = socket.create_server(("127.0.0.1", 0))
    def one(c):
        with c:
            got = b""
            while (b := c.recv(65536)): got += b
            c.sendall(got[::-1])
    def serve():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return s


def through(port, data):
    end = time.time() + 15
    while True:
        try:
            c = socket.create_connection(("127.0.0.1", port), 15)
            break
        except OSError:
            if time.time() > end: raise
            time.sleep(0.05)
    with c:
        threading.Thread(target=lambda: (c.sendall(data), c.shutdown(socket.SHUT_WR)), daemon=True).start()
        got = b""
        while (b := c.recv(65536)): got += b
        return got


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@check
def forwarding(bed):
    e = echo_server()
    there = e.getsockname()[1]
    data = os.urandom(3_000_000)
    for way in ("-L", "-R"):
        here = free_port()
        p = subprocess.Popen(["ssh", *bed.options(), "-o", "ExitOnForwardFailure=yes", "-N", way, f"127.0.0.1:{here}:localhost:{there}",
                              "-p", str(bed.port), f"{bed.user}@127.0.0.1"], stderr=subprocess.PIPE)
        try:
            same(through(here, b"hello"), b"olleh")
            got = [None] * 6
            ts = [threading.Thread(target=lambda i=i: got.__setitem__(i, through(here, data[i:]))) for i in range(6)]
            for t in ts: t.start()
            for t in ts: t.join(60)
            same([g and len(g) for g in got], [len(data) - i for i in range(6)])
            assert all(g == data[i:][::-1] for i, g in enumerate(got))
        finally:
            p.kill()
            p.wait()
    # A place where nobody listens, and settings that forbid it.
    same(bed.ssh(more=["-W", f"127.0.0.1:{free_port()}"], ok=255, input=b"").stdout, b"")
    with bed.with_settings(f"PermitOpen 127.0.0.1:{there}") as s:
        same(s.ssh(more=["-W", f"127.0.0.1:{there}"], input=b"abc").stdout, b"cba")
        s.ssh(more=["-W", f"localhost:{there}"], ok=255, input=b"")
        assert f"refused to connect {bed.user} to localhost port {there}" in s.log(), s.log()
    with bed.with_settings("AllowTcpForwarding no") as s:
        s.ssh(more=["-W", f"127.0.0.1:{there}"], ok=255, input=b"")
        s.ssh(more=["-N", "-o", "ExitOnForwardFailure=yes", "-R", "0:localhost:1"], ok=255)
    e.close()


@check
def limits(bed):
    with bed.with_settings("LoginGraceTime 1") as s:
        with socket.create_connection(("127.0.0.1", s.port)) as c:
            t = time.time()
            while c.recv(1000): pass
            assert 0.5 < time.time() - t < 5
        assert "timeout before authentication" in s.log()
    with bed.with_settings("MaxStartups 2") as s:
        waiting = [socket.create_connection(("127.0.0.1", s.port)) for _ in range(2)]
        for c in waiting: c.recv(100)
        with socket.create_connection(("127.0.0.1", s.port)) as c: same(c.recv(100), b"Not allowed at this time\r\n")
        for c in waiting: c.close()
        time.sleep(1)
        s.ssh("echo x")
    with bed.with_settings("PerSourcePenalties authfail:60 min:30") as s:
        s.ssh("echo x", key="other", ok=255)
        time.sleep(1)
        s.ssh("echo x", ok=255)
    with bed.with_settings("ChannelTimeout session=1") as s:
        t = time.time()
        s.ssh("ping -n 30 127.0.0.1", ok=None)
        assert time.time() - t < 10
    with bed.with_settings("ClientAliveInterval 1\nClientAliveCountMax 2") as s: s.ssh("ping -n 4 127.0.0.1", ok=None)


@check
def passwords(bed):
    """Only that the password reaches the system: Wine takes any."""
    if not bed.runner: return
    ask = bed.dir / "ask"
    ask.write_text("#!/bin/sh\necho secret\n")
    ask.chmod(0o755)
    env = {**os.environ, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "x"}
    for m in ("password", "keyboard-interactive"):
        r = bed.ssh("echo in", batch="no", more=["-o", f"PreferredAuthentications={m}"], env=env)
        same(r.stdout.strip(), b"in")
    with bed.with_settings("PasswordAuthentication no") as s:
        s.ssh("echo in", batch="no", more=["-o", "PreferredAuthentications=password"], env=env, ok=255)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--server", required=True)
    a.add_argument("--run", default="")
    a.add_argument("--drive", default="")
    a.add_argument("--folder", default=None)
    a.add_argument("--only", default="")
    o = a.parse_args()
    bed = Bed(o)
    failed = 0
    for c in CHECKS:
        if o.only not in c.__name__: continue
        t = time.time()
        try:
            c(bed)
            print(f"ok       {c.__name__} ({time.time() - t:.1f} s)", flush=True)
        except Exception as e:
            failed += 1
            print(f"FAILED   {c.__name__}: {type(e).__name__}: {e}", flush=True)
    bed.process.terminate()
    if failed: sys.exit(f"{failed} failed; the server's log is {bed.logfile}")
    shutil.rmtree(bed.dir, ignore_errors=True)


main()
