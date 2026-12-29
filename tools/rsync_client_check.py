#!/usr/bin/env python3
"""
rsync_client_check.py - ceessh's rsync.exe on a Windows computer, against rsyncs here.

    python3 -I tools/rsync_client_check.py --host me@computer [--program out/ceesshd.exe] [--server unix/out/ceesshd]
                                           [--rsync /usr/bin/rsync]... [--rounds 20] [--seed 1] [--only TEXT]

The computer needs an SSH server that logs this user in without a question and forwards a port, and Windows' ssh. The program
goes to a new folder in the user's own there. It copies to and from a server here that is started for this, with a key of its
own, listens on 127.0.0.1 only, and is reached from there through that SSH server. At the end all of it is gone. The other
side is ceessh's own rsync, and each --rsync (by default all that are here). Exit status 1 if a check fails.
"""

import argparse
import hashlib
import os
import random
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


def same(a, b, what):
    if a != b:
        raise AssertionError(f"{what}:\n      {a!r}\n      {b!r}")


def has(text, part):
    if part not in text:
        raise AssertionError(f"no {part!r} in {text!r}")


def tree(top, times=True):
    """What is in a folder, with what Windows can keep of it."""
    out = {}
    for folder, folders, files in os.walk(top):
        for name in folders + files:
            path = os.path.join(folder, name)
            s = os.lstat(path)
            when = int(s.st_mtime) if times else None
            if stat.S_ISDIR(s.st_mode):
                out[os.path.relpath(path, top)] = ("folder", when)
            else:
                out[os.path.relpath(path, top)] = (hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12], s.st_size, when)
    return out


NAMES = ["a", "b", "ä b", "日本.txt", "c.txt", "d.o", "x[1]", "it's", "$x", "e", "keep", "z.tmp", "a & b", "100%", "-n"]


def fill(r, top, depth=0):
    os.makedirs(top, exist_ok=True)
    for name in r.sample(NAMES, r.randint(1, 8)):
        path = f"{top}/{name}"
        if r.random() < 0.25 and depth < 3:
            fill(r, path, depth + 1)
            continue
        Path(path).write_bytes(r.randbytes(r.choice([0, 1, 700, 5000, 70000, 300000])))
        when = r.randint(10**9, 17 * 10**8)
        os.utime(path, (when, when))
    when = r.randint(10**9, 17 * 10**8)
    os.utime(top, (when, when))


def change(r, top):
    for folder, _, files in os.walk(top):
        for name in files:
            path = f"{folder}/{name}"
            k = r.random()
            if k < 0.2:
                os.unlink(path)
            elif k < 0.6:
                data = bytearray(Path(path).read_bytes())
                at = r.randrange(len(data) + 1)
                data[at:at + r.randint(0, 9)] = r.randbytes(r.randint(0, 9))
                Path(path).write_bytes(data)


class Bed:
    def __init__(self, args):
        self.args, self.work = args, Path(tempfile.mkdtemp(prefix="rsync-client-"))
        self.n = 0
        self.ssh = ["ssh", "-o", "BatchMode=yes", args.host]
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        for key in ("host", "user"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", self.work / key], check=True)
        shutil.copy(self.work / "user.pub", self.work / "keys")
        (self.work / "config").write_text(
            f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.work}/host\nAuthorizedKeysFile {self.work}/keys\n"
            "StrictModes no\nPerSourcePenalties no\nSubsystem rsync internal-rsync\n")
        self.server = subprocess.Popen([args.server, "-D", "-e", "-f", self.work / "config"], stderr=open(self.work / "log", "wb"))
        self.there = f"ceessh-rsync-{os.getpid()}"
        self.run(f"mkdir {self.there}")
        self.home = self.run("echo %USERPROFILE%").strip()
        subprocess.run(["scp", "-q", "-o", "BatchMode=yes", args.program, f"{args.host}:{self.there}/rsync.exe"], check=True)
        subprocess.run(["scp", "-q", "-o", "BatchMode=yes", self.work / "user", f"{args.host}:{self.there}/key"], check=True)
        self.tunnel = subprocess.Popen(
            [*self.ssh[:-1], "-N", "-o", "ExitOnForwardFailure=yes", "-R", f"127.0.0.1:{self.port}:127.0.0.1:{self.port}", args.host],
            stdin=subprocess.DEVNULL)
        self.shell = (f"ssh -p {self.port} -i {self.home}\\{self.there}\\key -o StrictHostKeyChecking=no "
                      "-o UserKnownHostsFile=NUL -o LogLevel=ERROR -o BatchMode=yes")
        self.me = f"{os.environ['USER']}@127.0.0.1"
        for _ in range(40):
            if self.rsync("", "--version")[0] == 0 and self.rsync("", f"-n {self.me}:{self.work}/keys .")[0] == 0:
                return
            time.sleep(0.5)
        raise SystemExit("the server here is not reached from there: " + (self.work / "log").read_text())

    def run(self, line):
        """A line of cmd.exe there, in the folder of this test once that is there."""
        return subprocess.run([*self.ssh, line], stdin=subprocess.DEVNULL, capture_output=True, timeout=120).stdout.decode("utf-8", "replace")

    def rsync(self, server, words, timeout=300):
        """rsync.exe there, with `server` for the rsync here; its status, output and errors."""
        path = f"--rsync-path={server}" if server else ""
        line = f'cd {self.there} && rsync.exe -e "{self.shell}" {path} {words}'
        r = subprocess.run([*self.ssh, line], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        return r.returncode, r.stdout.decode("utf-8", "replace").replace("\r\n", "\n"), r.stderr.decode("utf-8", "replace").replace("\r\n", "\n")

    def good(self, server, words):
        status, out, errors = self.rsync(server, words)
        if status or errors:
            raise AssertionError(f"rsync {words}: status {status}, {errors!r}")
        return out

    def new(self):
        """A new folder here, and the name of one there."""
        self.n += 1
        path = self.work / f"t{self.n}"
        path.mkdir()
        return path, f"t{self.n}"

    def close(self):
        self.tunnel.terminate()
        self.server.terminate()
        self.run(f"rmdir /s /q {self.there}")
        shutil.rmtree(self.work, ignore_errors=True)


@check
def there_and_back(bed, server):
    """Random folders come from here, change, come again, and go back: each time the same."""
    for k in range(bed.args.rounds):
        r = random.Random(bed.args.seed * 1000 + k)
        t, far = bed.new()
        more = r.choice(["", "-z", "-c", "--inplace", "--partial", "-zc"])
        fill(r, t / "src")
        bed.good(server, f"-rt {more} {bed.me}:{t}/src/ {far}")
        bed.good(server, f"-rt {more} {far}/ {bed.me}:{t}/back")
        same(tree(t / "src"), tree(t / "back"), f"round {k}, first")
        change(r, t / "src")
        bed.good(server, f"-rt {more} --delete {bed.me}:{t}/src/ {far}/")
        # There is nothing left to do then: what is there is what is here.
        same("", bed.good(server, f"-rti -c --delete {bed.me}:{t}/src/ {far}/"), f"round {k}, nothing left")
        bed.good(server, f"-rt {more} --delete {far}/ {bed.me}:{t}/back/")
        same(tree(t / "src"), tree(t / "back"), f"round {k}, second")
        bed.run(f"rmdir /s /q {bed.there}\\{far}")


@check
def what_it_shows(bed, server):
    t, far = bed.new()
    (t / "src/in").mkdir(parents=True)
    (t / "src/a.txt").write_text("one")
    (t / "src/in/ä.txt").write_text("two")
    bed.good(server, f"-a {bed.me}:{t}/src {far}")
    out = bed.good(server, f"-av {far}\\src {bed.me}:{t}/up/")
    for part in ("src/\n", "src/a.txt\n", "src/in/ä.txt\n", "\nsent ", "total size is 6 "):
        has(out, part)
    (t / "up/src/gone").write_text("x")
    out = bed.good(server, f"-ain --delete {far}\\src {bed.me}:{t}/up/")
    has(out, "gone")
    has(out, "deleting")
    same(True, (t / "up/src/gone").exists(), "-n changes nothing")
    same("", bed.good(server, f"-aq {far}\\src {bed.me}:{t}/up/"), "-q")


@check
def ways_to_name_files(bed, server):
    t, far = bed.new()
    (t / "src/a b").mkdir(parents=True)
    for name in ("one.txt", "two.txt", "x[1].md", "a b/in"):
        (t / "src" / name).write_text(name)
    bed.good(server, f"-a {bed.me}:{t}/src {far}")
    ways = [
        (f".\\{far}\\src\\", None), (f"{far}/src/", None), (f"{bed.home}\\{bed.there}\\{far}\\src\\", None),
        (f"~\\{bed.there}\\{far}\\src\\", None), (f"{far}\\src\\*.txt", {"one.txt", "two.txt"}),
        (f"{far}\\src\\x[1].md", {"x[1].md"}), (f"{far}\\src\\x[?].md", {"x[1].md"}),
        (f'"{far}\\src\\a b"', {"a b", "a b/in"}), (f"{far}\\src\\one.txt {far}/src/two.txt", {"one.txt", "two.txt"}),
    ]
    for k, (way, names) in enumerate(ways):
        bed.good(server, f"-a {way} {bed.me}:{t}/way{k}/")
        same(names or set(tree(t / "src")), set(tree(t / f"way{k}")), way)
    # A name on the server with a blank, and with wildcards.
    bed.good(server, f'-a "{bed.me}:{t}/src/a b" {bed.me}:{t}/src/*.txt {far}\\got')
    bed.good(server, f"-a {far}\\got\\ {bed.me}:{t}/got")
    same({"a b", "a b/in", "one.txt", "two.txt"}, set(tree(t / "got")), "from the server")


@check
def permissions_there_stay(bed, server):
    """Windows has none, so -a must not take them from a file that has some."""
    t, far = bed.new()
    (t / "run.sh").write_text("old")
    os.chmod(t / "run.sh", 0o750)
    bed.good(server, f"-a {bed.me}:{t}/run.sh {far}\\")
    (t / "run.sh").write_text("this is newer")
    bed.good(server, f"-aI {far}\\run.sh {bed.me}:{t}/")
    same(("old", 0o750), ((t / "run.sh").read_text(), stat.S_IMODE((t / "run.sh").stat().st_mode)), "run.sh")


@check
def only_a_change_goes(bed, server):
    t, far = bed.new()
    data = bytearray(random.Random(1).randbytes(4 * 1024 * 1024))
    (t / "big").write_bytes(data)
    bed.good(server, f"-t {bed.me}:{t}/big {far}\\")
    data[1000000:1000100] = b"x" * 100
    (t / "big").write_bytes(data)
    out = bed.good(server, f"-tv {bed.me}:{t}/big {far}\\")
    got = int(out.split("received ")[1].split(" ")[0].replace(",", ""))
    if got > 60000:
        raise AssertionError(f"{got} bytes came for a change of 100")
    bed.good(server, f"-t {far}\\big {bed.me}:{t}/back")
    same(hashlib.sha256(data).hexdigest(), hashlib.sha256((t / "back").read_bytes()).hexdigest(), "big")


@check
def what_goes_wrong(bed, server):
    t, far = bed.new()
    (t / "a").write_text("a")
    status, _, errors = bed.rsync(server, f"-a {bed.me}:{t}/none {far}")
    same(23, status, "no such file there")
    status, _, errors = bed.rsync(server, f"-a none.txt {bed.me}:{t}/x")
    same(23, status, "no such file here")
    has(errors, "none.txt")
    status, _, errors = bed.rsync("/nothing/rsync", f"-a {bed.me}:{t}/a {far}")
    same(127, status, "no rsync there")
    has(errors, "internal-rsync")
    for words, why in ((f"-aA {bed.me}:{t}/a x", "-A"), (f"-a a b", "another computer"), (f"-a \\\\pc\\share\\x {bed.me}:x", "not supported"),
                       (f"--delete -t {bed.me}:{t}/a x", "--delete needs -r"), ("rsync://host/x .", "rsync://")):
        status, _, errors = bed.rsync(server, words)
        same(1, status, words)
        has(errors, why)


@check
def a_connection_that_breaks(bed, server):
    """The old file stays, and nothing is left beside it."""
    t, far = bed.new()
    (t / "f").write_bytes(b"old" * 1000)
    bed.good(server, f"-t {bed.me}:{t}/f {far}\\")
    (t / "f").write_bytes(random.Random(2).randbytes(8 * 1024 * 1024))
    p = subprocess.Popen([*bed.ssh, f'cd {bed.there} && rsync.exe -e "{bed.shell}" {"--rsync-path=" + server if server else ""} --bwlimit=500 -t {bed.me}:{t}/f {far}\\'],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(6)
    # The connection's own processes here: those that this test's server has started.
    for line in subprocess.run(["ps", "-axo", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines():
        pid, parent = map(int, line.split())
        if parent == bed.server.pid:
            os.kill(pid, 15)
    p.communicate(timeout=60)
    if p.returncode == 0:
        raise AssertionError("it ended well")
    same(["f"], bed.run(f"dir /b /a {bed.there}\\{far}").split(), "the folder")
    bed.good(server, f"-t {far}\\f {bed.me}:{t}/back")
    same(b"old" * 1000, (t / "back").read_bytes(), "the old file")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--program", default=str(ROOT / "out/ceesshd.exe"))
    p.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    p.add_argument("--rsync", action="append")
    p.add_argument("--rounds", type=int, default=20)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", default="")
    args = p.parse_args()
    others = args.rsync or [r for r in ("/usr/bin/rsync", "/opt/homebrew/bin/rsync", "/usr/local/bin/rsync") if os.access(r, os.X_OK)]
    bed, failed = Bed(args), 0
    try:
        for f in CHECKS:
            if args.only not in f.__name__:
                continue
            for server in ["", *others]:
                began = time.time()
                try:
                    f(bed, server)
                    print(f"ok    {f.__name__} with {server or 'ceessh'} ({time.time() - began:.0f} s)", flush=True)
                except (AssertionError, subprocess.TimeoutExpired, OSError) as e:
                    failed += 1
                    print(f"FAIL  {f.__name__} with {server or 'ceessh'}: {str(e)[:1500]}", flush=True)
    finally:
        bed.close()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
