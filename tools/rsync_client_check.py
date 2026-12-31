#!/usr/bin/env python3
"""
rsync_client_check.py - ceessh's rsync.exe on a Windows computer, against rsyncs here.

    python3 -I tools/rsync_client_check.py --host me@computer [--program out/ceesshd.exe] [--server unix/out/ceesshd]
                                           [--rsync /usr/bin/rsync]... [--rounds 20] [--seed 1] [--only TEXT] [--detached]

The computer needs an SSH server that logs this user in without a question and forwards a port, and Windows' ssh. The program
goes to a new folder in the user's own there. It copies to and from a server here that is started for this, with a key of its
own, listens on 127.0.0.1 only, and is reached from there through that SSH server. At the end all of it is gone. The other
side is ceessh's own rsync, and each --rsync (by default all that are here). Exit status 1 if a check fails. When a copy hangs, what runs on both
sides is printed before it is stopped.

--detached is needed where the computer's own server is Microsoft's: in its sessions Windows' ssh does not read from a pipe
(`echo x| ssh ...` hangs too), so there the copies are started outside of the session.
"""

import argparse
import base64
import hashlib
import os
import random
import re
import shutil
import signal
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
        self.n = self.k = 0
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
        try:
            for _ in range(20):
                if self.rsync("", "--version")[0] == 0 and self.rsync("", f"-n {self.me}:{self.work}/keys .", 60)[0] == 0:
                    return
                time.sleep(0.5)
            why = (self.work / "log").read_text()
        except subprocess.TimeoutExpired:
            why = "a copy hangs; does it need --detached?"
        self.close()
        raise SystemExit("the server here is not reached from there: " + why)

    def run(self, line):
        """A line of cmd.exe there, in the folder of this test once that is there."""
        return subprocess.run([*self.ssh, line], stdin=subprocess.DEVNULL, capture_output=True, timeout=120).stdout.decode("utf-8", "replace")

    def start(self, server, words):
        """Starts rsync.exe there, with `server` for the rsync here."""
        path = f"--rsync-path={server}" if server else ""
        line = f'rsync.exe -e "{self.shell}" {path} {words}'
        if self.args.detached:
            # The system starts a file with the line, and this waits for the status that it writes.
            self.k += 1
            at = f"{self.home}\\{self.there}"
            batch = f'@cd /d "{at}"\r\n@{line} > c{self.k}.out 2> c{self.k}.err < NUL\r\n@echo %errorlevel% > c{self.k}.tmp\r\n@ren c{self.k}.tmp c{self.k}.end\r\n'
            script = (f"$ProgressPreference='SilentlyContinue'; $f='{at}\\c{self.k}'; [IO.File]::WriteAllText(\"$f.cmd\", "
                      f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base64.b64encode(batch.encode()).decode()}'))); "
                      "$null = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{CommandLine=\"cmd /c `\"$f.cmd`\"\"}; "
                      "while (-not (Test-Path \"$f.end\")) { Start-Sleep -Milliseconds 200 }; "
                      "foreach ($e in 'out','err') { 'x' + [Convert]::ToBase64String([IO.File]::ReadAllBytes(\"$f.$e\")) }; "
                      "exit [int](Get-Content \"$f.end\")")
            line = "powershell -NoProfile -EncodedCommand " + base64.b64encode(script.encode("utf-16le")).decode()
        else:
            line = f"cd {self.there} && {line}"
        return subprocess.Popen([*self.ssh, line], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def finish(self, p, timeout=300):
        """Its status, output and errors."""
        try:
            out, errors = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.look(p)
            p.kill()
            p.communicate()
            raise
        if self.args.detached:
            out, errors = (base64.b64decode(x[1:]) for x in out.split())
        return p.returncode, *(x.decode("utf-8", "replace").replace("\r\n", "\n") for x in (out, errors))

    def look(self, p):
        """Prints what runs and is connected on both sides while a copy hangs: afterwards nobody can tell which side it was."""
        def here(*words):
            # A program that is not here, or hangs too, must not cost the rest of the report.
            try:
                return subprocess.run(words, capture_output=True, timeout=60).stdout.decode("utf-8", "replace").splitlines()
            except (subprocess.TimeoutExpired, OSError) as e:
                print(f"  {words[0]} says nothing: {e}", flush=True)
                return []

        script = ("$ProgressPreference='SilentlyContinue'; Get-Date -Format 'yyyy-MM-dd HH:mm:ss'; "
                  "Get-CimInstance Win32_Process -Filter \"Name='rsync.exe' or Name='ssh.exe' or Name='ceesshd.exe'\" | ForEach-Object { "
                  "\"$($_.ProcessId) of $($_.ParentProcessId) since $($_.CreationDate.ToString('HH:mm:ss')) "
                  "cpu $(($_.KernelModeTime + $_.UserModeTime) / 10000) ms: $($_.CommandLine)\" }; "
                  f"netstat -ano | Select-String ':{self.port} '; "
                  f"Get-ChildItem -Recurse -File '{self.home}\\{self.there}' | ForEach-Object {{ "
                  "\"$($_.LastWriteTime.ToString('HH:mm:ss')) $($_.Length) $($_.FullName)\" }")
        print(f"A copy hangs: {time.strftime('%Y-%m-%d %H:%M:%S')} here, its ssh is {p.pid}", flush=True)
        processes = here("ps", "-axo", "pid,ppid,stat,etime,command")
        mine = [x for x in processes[1:] if str(self.work) in x or "rsync --server" in x or x.split()[0] in (str(p.pid), str(self.tunnel.pid))]
        print("\n".join(["  here:", *("    " + x[:200] for x in mine)]))
        sockets = here("netstat", "-an") if shutil.which("netstat") else here("ss", "-tan")
        print("\n".join("    " + x for x in sockets if re.search(rf"[.:]{self.port}\s", x)))
        if sys.platform == "darwin":
            for x in mine:
                at = [y.strip()[:100] for y in here("sample", x.split()[0], "1") if "libsystem_kernel" in y or "_dyld_start" in y]
                print(f"    {x.split()[0]} is at", at[:2])
        try:
            print("  the server's log:\n    " + "\n    ".join((self.work / "log").read_text(errors="replace").splitlines()[-8:]))
        except OSError as e:
            print("  the server's log cannot be read:", e)
        print("  there:", flush=True)
        try:
            out = self.run("powershell -NoProfile -EncodedCommand " + base64.b64encode(script.encode("utf-16le")).decode())
            print("\n".join("    " + x[:300] for x in out.splitlines() if x.strip()), flush=True)
        except (subprocess.TimeoutExpired, OSError) as e:
            print("    it does not answer:", e, flush=True)

    def rsync(self, server, words, timeout=300):
        return self.finish(self.start(server, words), timeout)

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
    # What a download deletes is told by this side, also if it only would.
    (t / "src/a.txt").unlink()
    (t / "src/in/ä.txt").unlink()
    (t / "src/in").rmdir()
    for options, line in (("-avn", "deleting src/in/ä.txt\n"), ("-ain", "*deleting   src/in/ä.txt\n"), ("-av", "deleting src/in/\n")):
        has(bed.good(server, f"{options} --delete {bed.me}:{t}/src {far}"), line)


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
    bed.good(server, f'-a "{bed.me}:{t}/src/[!ax]*.txt" {far}\\other')
    bed.good(server, f"-a {far}\\other\\ {bed.me}:{t}/other")
    same({"one.txt", "two.txt"}, set(tree(t / "other")), "all but some")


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
    p = bed.start(server, f"--bwlimit=500 -t {bed.me}:{t}/f {far}\\")
    time.sleep(12 if bed.args.detached else 6)
    # The connection's own processes here: those that this test's server has started.
    for line in subprocess.run(["ps", "-axo", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines():
        pid, parent = map(int, line.split())
        if parent == bed.server.pid:
            os.kill(pid, 15)
    status, _, _ = bed.finish(p, 60)
    if status == 0:
        raise AssertionError("it ended well")
    same(["f"], bed.run(f"dir /b /a {bed.there}\\{far}").split(), "the folder")
    bed.good(server, f"-t {far}\\f {bed.me}:{t}/back")
    same(b"old" * 1000, (t / "back").read_bytes(), "the old file")


@check
def a_server_that_falls_silent(bed, server):
    """The copy ends by itself: soon if the connection's own process stands still, and after 5 minutes if only its rsync does."""
    t, far = bed.new()
    (t / "f").write_bytes(random.Random(3).randbytes(8 * 1024 * 1024))

    def below(top):
        """The processes that came from `top`, and what each runs."""
        lines = subprocess.run(["ps", "-axo", "pid=,ppid=,command="], capture_output=True, text=True).stdout.splitlines()
        rows = [(int(x[0]), int(x[1]), x[2]) for x in (y.split(None, 2) for y in lines) if len(x) == 3]
        found, new = {}, {top}
        while new:
            more = {pid: command for pid, parent, command in rows if parent in new and pid not in found}
            found.update(more)
            new = set(more)
        return found

    for who, expected, limit in (("connection", 255, 150), ("rsync", 30, 400)):
        # One server is enough for the long wait; ceessh's own rsync is no process of its own.
        if who == "rsync" and server != "/usr/bin/rsync":
            continue
        p = bed.start(server, f"--bwlimit=500 -t {bed.me}:{t}/f {far}\\")
        time.sleep(12 if bed.args.detached else 6)
        stopped = [pid for pid, command in below(bed.server.pid).items() if who == "connection" or "rsync --server" in command]
        if not stopped:
            raise AssertionError(f"no {who} to stop")
        began = time.time()
        for pid in stopped:
            os.kill(pid, signal.SIGSTOP)
        try:
            status, _, errors = bed.finish(p, limit)
        finally:
            for pid in stopped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        print(f"      {who} stopped: status {status} after {time.time() - began:.0f} s, {errors.strip()!r}", flush=True)
        same(expected, status, who)
        same([], bed.run(f"dir /b /a {bed.there}\\{far}").split(), "the folder")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--program", default=str(ROOT / "out/ceesshd.exe"))
    p.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    p.add_argument("--rsync", action="append")
    p.add_argument("--rounds", type=int, default=20)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", default="")
    p.add_argument("--detached", action="store_true")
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
