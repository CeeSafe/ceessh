#!/usr/bin/env python3
"""Runs ceesshd.exe, and logs in to it with OpenSSH's ssh, scp and sftp.

    tools/windows_check.py --server ceesshd.exe [--run 'wine64'] [--drive Z:]

On Windows the server runs as this user, whom it serves. Elsewhere `--run` is the command that runs Windows programs (wine),
and `--drive` the drive on which it shows this system's files. Wine is not Windows: what depends on the system itself (its
accounts, the service, how a console draws) has to be seen on Windows.
"""
import argparse, os, re, shlex, shutil, socket, subprocess, sys, tempfile, time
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
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        (self.dir / "config").write_text(f"""
Port {self.port}
ListenAddress 127.0.0.1
HostKey "{self.win(self.dir / 'host')}"
AuthorizedKeysFile "{self.win(self.dir / 'keys')}"
StrictModes no
Subsystem sftp internal-sftp
AcceptEnv LANG TEST_*
""")
        self.log = open(self.dir / "log", "wb")
        self.process = subprocess.Popen([*self.runner, self.server, "-f", self.win(self.dir / "config")], stderr=self.log,
                                        stdout=self.log, stdin=subprocess.DEVNULL)
        end = time.time() + 20
        while b"listening" not in (self.dir / "log").read_bytes():
            if time.time() > end or self.process.poll() is not None:
                sys.exit("the server does not listen:\n" + (self.dir / "log").read_text())
            time.sleep(0.1)
        # On Wine a program on a pseudo-console has it, but not as its standard streams.
        self.con = ">con" if self.runner else ""
        self.user = run([*self.runner, "cmd.exe", "/c", "echo %USERNAME%"]).stdout.decode().strip()

    def win(self, path):
        """A path here as the server's system has it."""
        return (self.drive + str(path)).replace("/", "\\")

    def sftp(self, path):
        """The same, as the server's SFTP has it."""
        return ("/" + self.drive + str(path)) if self.drive else "/" + str(path).replace("\\", "/")

    def options(self, key="key"):
        return ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.devnull, "-o", "BatchMode=yes",
                "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", str(self.dir / key)]

    def ssh(self, *command, key="key", more=(), user=None, **kw):
        return run(["ssh", *self.options(key), "-p", str(self.port), *more, f"{user or self.user}@127.0.0.1", *command], **kw)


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
    if failed: sys.exit(f"{failed} failed; the server's log is {bed.dir}/log")
    shutil.rmtree(bed.dir, ignore_errors=True)


main()
