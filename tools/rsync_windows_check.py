#!/usr/bin/env python3
"""
rsync_windows_check.py - rsync clients here against ceesshd.exe (`Subsystem rsync internal-rsync`) on a Windows computer.

    python3 -I tools/rsync_windows_check.py --host me@computer [--server out/ceesshd.exe] [--folder 'D:\\']
                                            [--client /usr/bin/rsync]... [--reference rsync] [--rounds 40] [--seed 1] [--only TEXT]

The computer needs an SSH server that logs this user in without a question, and Python for all but a few of the checks. The
server is copied to a new folder there, listens on 127.0.0.1 only and is reached through that SSH server; at the end both are
gone. `random` sends the same to it and to a real rsync here, which must give the same files. Exit status 1 if one fails.
"""

import argparse
import base64
import json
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
sys.path.insert(0, str(ROOT / "tools"))
import rsync_check as unix  # noqa: E402

run, same, write, Skip = unix.run, unix.same, unix.write, unix.Skip
CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


# What runs there: one JSON object in a line for each question and each answer.
AGENT = r'''
import base64, ctypes, hashlib, json, os, random, stat, subprocess, sys, threading, time
from ctypes import wintypes
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = wintypes.HANDLE
k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k.CloseHandle.argtypes = [wintypes.HANDLE]
LONG = "\\\\?\\"
held, swaps = {}, {}

def is_link(s): return stat.S_ISLNK(s.st_mode) or getattr(s, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)

def tree(top):
    out = {}
    def add(path, name):
        s = os.lstat(path)
        if is_link(s):
            out[name] = ["link", None, int(s.st_mtime), os.readlink(path)]
        elif stat.S_ISDIR(s.st_mode):
            out[name] = ["folder", None, int(s.st_mtime), None]
            for n in sorted(os.listdir(path)): add(path + "\\" + n, name + "/" + n)
        else:
            with open(path, "rb") as f: data = hashlib.sha256(f.read()).hexdigest()[:12]
            out[name] = ["file", bool(s.st_file_attributes & 1), int(s.st_mtime), "%s %d" % (data, s.st_size)]
    add(LONG + top, "")
    return out

def remove(path):
    s = os.lstat(path)
    if is_link(s):
        (os.rmdir if s.st_file_attributes & 16 else os.unlink)(path)
    elif stat.S_ISDIR(s.st_mode):
        for n in os.listdir(path): remove(path + "\\" + n)
        os.rmdir(path)
    else:
        os.chmod(path, 0o600)
        os.unlink(path)

def swapper(a, b, state):
    # `a` is a folder and `b` a junction: they change names all the time.
    while not state["stop"]:
        for x, y in ((a, a + ".aside"), (b, a), (a, b), (a + ".aside", a)):
            # The junction, and then the folder, stay for a while of any length.
            if y in (b, a + ".aside"): time.sleep(random.choice((0, 0.001, 0.01, 0.1)) * random.random())
            while True:
                try:
                    os.rename(x, y)
                    break
                except OSError:
                    if state["stop"] > 200: return
                    if state["stop"]: state["stop"] += 1
                    time.sleep(0.0002)
        state["n"] += 1

def answer(q):
    do, p = q["do"], q.get("path")
    if do == "tree": return tree(p)
    if do == "there": return os.path.lexists(LONG + p)
    if do == "read":
        with open(LONG + p, "rb") as f: return base64.b64encode(f.read()).decode()
    if do == "write":
        os.makedirs(LONG + os.path.dirname(p), exist_ok=True)
        with open(LONG + p, "wb") as f: f.write(base64.b64decode(q["data"]))
        os.utime(LONG + p, (q["when"], q["when"]))
        if q.get("locked"): os.chmod(LONG + p, 0o400)
    if do == "folder": os.makedirs(LONG + p)
    if do == "remove": remove(LONG + p)
    if do == "link": os.symlink(q["target"], p, target_is_directory=q["folder"])
    if do == "command":
        r = subprocess.run(q["line"], shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return [r.returncode, r.stdout.decode("utf-8", "replace")]
    if do == "hold":
        h = k.CreateFileW(p, 0x80000000, q["share"], None, 3, 0, None)
        if h == wintypes.HANDLE(-1).value: raise ctypes.WinError(ctypes.get_last_error())
        held[p] = h
    if do == "release": k.CloseHandle(held.pop(p))
    if do == "swap":
        state = {"stop": 0, "n": 0}
        t = threading.Thread(target=swapper, args=(p, q["other"], state))
        swaps[p] = (state, t)
        t.start()
    if do == "unswap":
        state, t = swaps.pop(p)
        state["stop"] = 1
        t.join()
        return state["n"]

for line in sys.stdin:
    try: r = {"ok": answer(json.loads(line))}
    except Exception as e: r = {"error": "%s: %s" % (type(e).__name__, e)}
    print(json.dumps(r), flush=True)
'''


class Bed:
    def __init__(self, args, folder):
        self.dir, self.host, self.clients, self.reference = Path(folder), args.host, args.client, args.reference
        self.near = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", f"ControlPath={folder}/near"]
        quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        self.agent = self.master = self.process = self.pid = self.mux = None
        self.master_near = subprocess.Popen([*self.near, "-MN", self.host], **quiet)
        end = time.time() + 20
        while not os.path.exists(f"{folder}/near"):
            if time.time() > end or self.master_near.poll() is not None:
                sys.exit(f"cannot log in to {self.host}")
            time.sleep(0.05)
        # Another account, for which the server has to run as the system's own.
        self.other = args.account
        self.user = self.other or self.there("echo %USERNAME%")
        temp = self.there("echo %ProgramData%" if self.other else "echo %TEMP%")
        self.base = f"{temp}\\ceessh-rsync-{os.getpid()}"
        # Where the files go: on another disk if that is asked for.
        self.top = args.folder.rstrip("\\") + f"\\ceessh-rsync-{os.getpid()}-files" if args.folder else self.base + "\\files"
        self.there(f'mkdir "{self.base}"')
        if self.other:
            # The system goes by files only where nobody but it and the administrators can change them.
            self.there(f'icacls "{self.base}" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F "{self.user}:(RX)"')
        self.there(f'mkdir "{self.top}"')
        if self.other:
            self.there(f'icacls "{self.top}" /grant "{self.user}:(OI)(CI)F"')
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / "key")])
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / "hostkey")])
        (self.dir / "agent.py").write_text(AGENT)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        far = random.randint(20000, 40000)
        (self.dir / "config").write_text(
            f"Port {far}\nListenAddress 127.0.0.1\nHostKey \"{self.base}\\hostkey\"\nAuthorizedKeysFile \"{self.base}\\key.pub\"\n"
            "StrictModes no\nPerSourcePenalties no\nMaxSessions 100\nMaxStartups 100\nSubsystem sftp internal-sftp\nSubsystem rsync internal-rsync\n" + (f"AllowUsers {self.user}\n" if self.other else ""))
        (self.dir / "serve.cmd").write_bytes(b"@echo off\r\ncd /d %~dp0\r\nceesshd.exe -D -f \"%~dp0config\" 2> log\r\n")
        shutil.copy(args.server, self.dir / "ceesshd.exe")
        with subprocess.Popen(["tar", "-cf", "-", "-C", str(self.dir), "key.pub", "hostkey", "agent.py", "config", "serve.cmd", "ceesshd.exe"], stdout=subprocess.PIPE,
                              env={**os.environ, "COPYFILE_DISABLE": "1"}) as tar:
            run([*self.near, self.host, f'tar -xf - -C "{self.base}"'], stdin=tar.stdout, timeout=300)
        if self.other:
            task = f"ceessh-rsync-{os.getpid()}"
            self.there(f'icacls "{self.base}\\agent.py" /grant "{self.user}:R" & icacls "{self.base}\\key.pub" /grant "{self.user}:R"')
            # (Not `schtasks`: what it makes does not start on a laptop without mains.)
            (self.dir / "task.ps1").write_text(
                f"Register-ScheduledTask {task} -User SYSTEM -RunLevel Highest -Action (New-ScheduledTaskAction -Execute '{self.base}\\serve.cmd') "
                "-Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0) | Out-Null\n"
                f"Start-ScheduledTask {task}\nStart-Sleep 2\nUnregister-ScheduledTask {task} -Confirm:$false\n")
            with open(self.dir / "task.ps1", "rb") as f:
                run([*self.near, self.host, "powershell -NoProfile -Command -"], stdin=f, timeout=60)
        else:
            self.process = subprocess.Popen([*self.near, self.host, f"{self.base}\\serve.cmd"], **quiet)
        end = time.time() + 30
        while "listening" not in self.log():
            if time.time() > end:
                log = self.log()
                self.stop()
                sys.exit("the server does not listen:\n" + log)
            time.sleep(0.2)
        self.pid = re.search(r"ceesshd\[(\d+)\]", self.log())[1]
        run([*self.near, "-O", "forward", "-L", f"127.0.0.1:{self.port}:127.0.0.1:{far}", self.host])
        self.mux = tempfile.mkdtemp(prefix="cs", dir="/tmp")
        self.master = subprocess.Popen([*self.ssh(), "-o", f"ControlPath={self.mux}/m", "-MN", "x"], **quiet)
        end = time.time() + 20
        while not os.path.exists(f"{self.mux}/m"):
            if time.time() > end or self.master.poll() is not None:
                log = self.log()
                self.stop()
                sys.exit("cannot log in to the server there:\n" + log)
            time.sleep(0.02)
        fake = self.dir / "here"
        fake.write_text('#!/bin/sh\nshift\nexec /bin/sh -c "$*"\n')
        fake.chmod(0o755)
        self.count = 0
        if self.there("python -c \"print('yes')\"", ok=None) == "yes":
            into = [*self.ssh(), "-o", f"ControlPath={self.mux}/m", "x"] if self.other else [*self.near, self.host]
            self.agent = subprocess.Popen([*into, f'python -I -u "{self.base}\\agent.py"'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL)

        # exFAT and its like have no links.
        self.links = self.there(f'mklink /J "{self.top}\\try" "{self.base}" >nul 2>&1 && rmdir "{self.top}\\try" && echo yes', ok=None) == "yes"
        # Junctions are for everyone, symbolic links for administrators.
        self.symlinks = self.links and (self.agent is None or self.ask("command", line=f'mklink "{self.top}\\try" x && del "{self.top}\\try"')[0] == 0)

    def log(self): return self.there(f'type "{self.base}\\log" 2>nul', ok=None)

    def there(self, line, ok=0, timeout=60):
        return run([*self.near, self.host, line], ok=ok, timeout=timeout, stdin=subprocess.DEVNULL).stdout.decode("utf-8", "replace").strip()

    def ask(self, do, path=None, **more):
        """What the agent there does, or knows."""
        if self.agent is None:
            raise Skip("no Python there")
        self.agent.stdin.write(json.dumps({"do": do, "path": path, **more}).encode() + b"\n")
        self.agent.stdin.flush()
        r = json.loads(self.agent.stdout.readline())
        if "error" in r:
            raise AssertionError(f"there: {do} {path}: {r['error']}")
        return r["ok"]

    def put(self, path, data=b"", when=1_600_000_000, locked=False):
        self.ask("write", path, data=base64.b64encode(data).decode(), when=when, locked=locked)

    def read(self, path): return base64.b64decode(self.ask("read", path))

    def command(self, line):
        status, text = self.ask("command", line=line)
        same(status, 0, f"{line}: {text}")
        return text

    def login(self, command):
        """A key for a login that runs this command, whatever the client asks for."""
        self.count += 1
        key = f"login{self.count}"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / key)])
        with open(self.dir / "key.pub", "a") as f:
            f.write(f'command="{command}" ' + (self.dir / f"{key}.pub").read_text())
        self.put(f"{self.base}\\key.pub", (self.dir / "key.pub").read_bytes())
        return key

    def ssh(self, key="key"):
        return ["ssh", "-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o",
                "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "HostName=127.0.0.1", "-l", self.user, "-p", str(self.port),
                "-i", str(self.dir / key)]

    def shell(self, key="key"): return " ".join([*self.ssh(key), "-o", "ControlPath=" + (f"{self.mux}/m" if key == "key" else "none")])

    def stop(self):
        if self.agent:
            self.agent.stdin.close()
            try:
                self.agent.wait(10)
            except subprocess.TimeoutExpired:
                # It still swaps folders.
                self.agent.kill()
        if self.master:
            self.master.terminate()
            self.master.wait()
        # This one and what it started, and no other of the name.
        if self.pid:
            self.there(f"taskkill /f /t /pid {self.pid}", ok=None)
        if self.process:
            self.process.terminate()
            self.process.wait()
        for _ in range(10):
            # `rmdir /s` does not go through links.
            self.there(f'rmdir /s /q "\\\\?\\{self.top}" & rmdir /s /q "\\\\?\\{self.base}"', ok=None, timeout=300)
            left = self.there(f'if exist "{self.base}" (echo left) else if exist "{self.top}" (echo left) else (echo gone)', ok=None)
            if left == "gone":
                break
            time.sleep(1)
        else:
            print(f"left there: {self.base} {self.top}")
        self.master_near.terminate()
        self.master_near.wait()
        if self.mux:
            shutil.rmtree(self.mux, ignore_errors=True)

    def folder(self, name="d"):
        self.count += 1
        p = self.dir / f"{name}{self.count}"
        p.mkdir()
        return p

    def far(self, name="t"):
        """A name for a folder there, as Windows has it and as the client gives it."""
        self.count += 1
        path = f"{self.top}\\{name}{self.count}"
        return path, slashes(path)

    def send(self, client, options, sources, target, ok=0, reference=False, key="key", **kw):
        there = ["-e", str(self.dir / "here"), f"--rsync-path={self.reference} --protocol=29"] if reference else ["-e", self.shell(key)]
        return run([client, *options, *there, *map(str, sources), f"x:{target}"], ok=ok, **{"timeout": 180, **kw})

    def get(self, client, options, sources, target, ok=0, reference=False, key="key", **kw):
        there = ["-e", str(self.dir / "here"), f"--rsync-path={self.reference} --protocol=29"] if reference else ["-e", self.shell(key)]
        return run([client, *options, *there, *(f"x:{s}" for s in sources), str(target)], ok=ok, **{"timeout": 180, **kw})


def need_links(bed):
    if not bed.links:
        raise Skip("this disk has no links")


def need_symlinks(bed):
    need_links(bed)
    if not bed.symlinks:
        raise Skip("this account cannot make symbolic links")


def fit(bed, folder):
    """Takes out what the disk there does not have."""
    for at, folders, files in os.walk(folder):
        when = os.stat(at)
        os.chmod(at, 0o755)
        for f in folders + files if not bed.symlinks else []:
            if os.path.islink(os.path.join(at, f)):
                os.unlink(os.path.join(at, f))
        os.chmod(at, stat.S_IMODE(when.st_mode))
        os.utime(at, (when.st_atime, when.st_mtime))
    plain_modes(folder)


def slashes(path): return "/" + path.replace("\\", "/")


def local(folder, times=True, links=True):
    """What is in a folder here, as the agent says it of one there."""
    out = {}
    for name, (kind, mode, when, _, data) in unix.tree(folder).items():
        name = name.decode()
        if kind == stat.S_IFLNK:
            if links:
                out[name] = ["link", None, when, os.fsdecode(data)]
        elif kind == stat.S_IFDIR:
            out[name] = ["folder", None, when, None]
        else:
            out[name] = ["file", mode & 0o222 == 0, when, data]
    return out


def there(bed, path):
    t = bed.ask("tree", path)
    now = time.time()
    for v in t.values():
        if v[0] == "link":
            v[3] = v[3].replace("\\", "/")
        if v[0] == "folder" and v[2] > now - 3600:
            v[2] = "now"
    return t


def compare(a, b, what, folder_times=True, times=True, locks=True):
    lines = []
    for n in sorted(set(a) | set(b)):
        x, y = (list(t[n]) if n in t else None for t in (a, b))
        for v in (x, y):
            if v and (not times or (v[0] == "folder" and not folder_times)):
                v[2] = None
            if v and not locks:
                v[1] = None
        if x != y:
            lines.append(f"  {n!r}: there {x}, wanted {y}")
    if lines:
        raise AssertionError(f"{what}\n" + "\n".join(lines[:15]))


NAMES = ["a", "b", "c", "A b", "a.b", "a-b", "a0", "C2", ".x", "-n", "it's", "do$l", "[1]", "ä", "日本", "keep", "z.o", "~", "#h", "x" * 200, "%TEMP%", "^&", "a;b"]


def plain_modes(folder):
    for at, folders, files in os.walk(folder):
        os.chmod(at, 0o755)
        for f in files:
            p = os.path.join(at, f)
            if not os.path.islink(p):
                os.chmod(p, 0o644 if os.stat(p).st_mode & 0o222 else 0o444)


@check
def there_and_back(bed, args):
    for client in bed.clients:
        s = bed.folder()
        write(s / "a", b"hello\n")
        write(s / "empty")
        write(s / "read only", b"x" * 3000, 0o444)
        write(s / "sub folder/ä 日本 🎉", os.urandom(300_000))
        write(s / "deep/er/est/f", b"1")
        (s / "nothing").mkdir()
        os.symlink("sub folder/ä 日本 🎉", s / "link")
        os.symlink("deep/er", s / "to folder")
        os.symlink("nowhere", s / "dangling")
        os.symlink("to folder/est", s / "chain")
        for p in ("nothing", "deep", "deep/er", "deep/er/est", "sub folder", ""):
            os.utime(s / p, (1, 1_500_000_000))
        for p in ("link", "to folder", "dangling", "chain"):
            os.utime(s / p, (1, 1_400_000_000), follow_symlinks=False)
        fit(bed, s)
        win, target = bed.far()
        bed.send(client, ["-a"], [f"{s}/"], target)
        if bed.agent and bed.symlinks:
            compare(there(bed, win), local(s), client)
            # Which kind of link it is counts for Windows itself, also of a folder that came later.
            same(bed.read(win + "\\to folder\\est\\f"), b"1", "through the link")
            same(bed.read(win + "\\chain\\f"), b"1", "through two links")
        r = bed.send(client, ["-ai"], [f"{s}/"], target)
        same(unix.listing(r.stdout, []), [], f"{client}: the second time")
        back = bed.folder()
        bed.get(client, ["-a"], [f"{target}/"], back)
        compare(local(back), local(s), f"{client}, back")
        r = bed.get(client, ["-ai"], [f"{target}/"], back)
        same(unix.listing(r.stdout, []), [], f"{client}: the second time back")


@check
def random_folders(bed, args):
    unix.NAMES[:] = NAMES
    wrong = []
    if not bed.links:
        raise Skip("this disk keeps only every other second")
    for client in bed.clients:
        for seed in range(args.seed * 1000, args.seed * 1000 + args.rounds):
            r = random.Random(seed)
            top = bed.folder("r")
            source, one, two = top / "source", top / "one", top / "two"
            source.mkdir()
            unix.make_tree(r, source)
            os.utime(source, (1, 1_500_000_005))
            fit(bed, source)
            options = [o for o in unix.pick_options(r, client) if o != "--numeric-ids"]
            win, target = bed.far("r")
            existed = r.random() < 0.85
            if existed:
                run(["cp", "-pPR", str(source), str(one)])
                unix.change_tree(r, one)
                fit(bed, one)
                bed.send(bed.reference, ["-a"], [f"{one}/"], target)
                compare(there(bed, win), local(one), f"seed {seed}: the state before")
                bed.send(bed.reference, ["-a"], [f"{one}/"], two, reference=True)
            got = bed.send(client, options, [f"{source}/"], target, ok=None)
            want = bed.send(client, options, [f"{source}/"], two, ok=None, reference=True)
            what = f"seed {seed}, {client} {' '.join(options)}"
            try:
                if b"failed verification" in want.stderr or b"is not a folder here, and stays" in got.stderr:
                    continue
                same(got.returncode, want.returncode, f"{what}\n{got.stderr.decode()}\n{want.stderr.decode()}\n")
                times = any(o in options for o in ("-a", "-rlt", "-rlpt", "-rt"))
                a = there(bed, win) if bed.ask("there", win) else {}
                b = local(two) if two.exists() else {}
                if any(o.startswith("--max-delete") for o in options):
                    # rsync takes the read-only mark from a file that it then does not delete.
                    for n in (set(a) & set(b)) - set(local(source)):
                        b[n] = [b[n][0], a[n][1], *b[n][2:]]
                compare(a, b, what, times=times, folder_times="-O" not in options and "-n" not in options)
                x, y = (unix.listing(g.stdout.replace(p.encode(), b"T"), options) for g, p in ((got, target), (want, str(two))))
                # The message that says a folder was made has the client's name for it, and the marks for permissions and owners go.
                x, y = ([re.sub(r"^(.{5,6}[.+cs?][.+tT?])[p.+][o.+][g.+]", r"\1...", l) for l in z] for z in (x, y))
                if "--inplace" in options and client == "/usr/bin/rsync":
                    x, y = ([l for l in z if not l.startswith("<f")] for z in (x, y))
                if x != y and not args.loose:
                    raise AssertionError(f"{what}: the listings differ\nceessh only: {[l for l in x if l not in y]}\nrsync only: {[l for l in y if l not in x]}")
                unix.remove(top)
            except AssertionError as e:
                wrong.append(str(e))
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n\n".join(wrong[:6]))


@check
def random_downloads(bed, args):
    unix.NAMES[:] = NAMES
    wrong = []
    if not bed.links:
        raise Skip("this disk keeps only every other second")
    for client in bed.clients:
        for seed in range(args.seed * 1000, args.seed * 1000 + args.rounds):
            r = random.Random(seed)
            top = bed.folder("g")
            source, one, two = top / "source", top / "one", top / "two"
            source.mkdir()
            unix.make_tree(r, source)
            os.utime(source, (1, 1_500_000_005))
            fit(bed, source)
            win, target = bed.far("g")
            bed.send(bed.reference, ["-a"], [f"{source}/"], target)
            one.mkdir()
            two.mkdir()
            if r.random() < 0.8:
                run(["rm", "-rf", str(one)])
                run(["cp", "-pPR", str(source), str(one)])
                unix.change_tree(r, one)
                run(["rm", "-rf", str(two)])
                run(["cp", "-pPR", str(one), str(two)])
                for at, folders, files in os.walk(one):
                    for p in (Path(at) / f for f in folders + files):
                        if p.is_symlink():
                            os.utime(two / p.relative_to(one), (1, os.lstat(p).st_mtime), follow_symlinks=False)
            options = unix.pick_options(r, client)
            if r.random() < 0.15:
                options.append("-L")
                # `/etc/passwd` is not the same there.
                for at, folders, files in os.walk(source):
                    when = os.stat(at)
                    for p in (Path(at) / f for f in folders + files):
                        if p.is_symlink() and os.readlink(p).startswith("/"):
                            p.unlink()
                    os.utime(at, (when.st_atime, when.st_mtime))
                bed.send(bed.reference, ["-a", "--delete"], [f"{source}/"], target)
            got = bed.get(client, options, [f"{target}/"], one, ok=None)
            want = bed.get(client, options, [f"{source}/"], two, ok=None, reference=True)
            what = f"seed {seed}, {client} {' '.join(options)}"
            try:
                if b"a link leads from" in got.stderr:
                    # rsync goes round some more times before it stops.
                    continue
                if got.returncode != want.returncode:
                    raise AssertionError(f"{what}: status {got.returncode}, not {want.returncode}\n{got.stderr.decode()}\n{want.stderr.decode()}")
                times = any(o in options for o in ("-a", "-rlt", "-rlpt", "-rt"))
                compare(local(one), local(two), what, times=times, folder_times="-O" not in options)
                x, y = (unix.listing(g.stdout, options) for g in (got, want))
                # A link has permissions on macOS and none on Windows, and a changed file's are the same here.
                x, y = ([re.sub(r"^(.L...)p", r"\1.", l) for l in z] for z in (x, y))
                x, y = ([l for l in z if not re.match(r"\.L\.+ ", l)] for z in (x, y))
                if x != y and not args.loose:
                    raise AssertionError(f"{what}: the listings differ\nceessh only: {[l for l in x if l not in y]}\nrsync only: {[l for l in y if l not in x]}")
                unix.remove(top)
            except AssertionError as e:
                wrong.append(str(e))
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n\n".join(wrong[:6]))


@check
def names_that_mean_something_else(bed, args):
    """From a client that sends what no list of an honest one has, and from honest ones with names that Windows does not take."""
    raw = unix.Raw
    bad = ["a\\b", "..\\out1", "sub\\..\\..\\out2", "C:out3", "C:\\out4", "f:stream", "\\\\host\\share", "\\out5", "a*b", "a?b", "a|b", "a\nb", "CON", "nul.txt",
           "com1", "dot.", "blank ", "x\\", "q\"q", "a<b"]
    win, target = bed.far()
    bed.put(win + "\\f", b"old")
    s = bed.folder()
    for n in bad:
        write(s / n, b"new")
    write(s / "good", b"new")
    os.mkdir(s / "fol:der")
    write(s / "fol:der/in it", b"new")
    os.mkdir(s / "aux")
    write(s / "aux/in it", b"new")
    os.symlink("a\\b", s / "link1")
    os.symlink("//host/share", s / "link2")
    os.symlink("c:d", s / "link3")
    for client in bed.clients:
        for options in (["-an"], ["-a"], ["-a", "--inplace"], ["-r", "--delete"]):
            r = bed.send(client, options, [f"{s}/"], target, ok=23)
            wanted = {"", "/good"} | (set() if "--delete" in options else {"/f"}) if "-an" not in options else {"", "/f"}
            same(set(there(bed, win)), wanted, f"{client} {options}")
            for n in ("CON", "nul.txt", "dot.", "blank ", "a*b", "a|b") if "-an" not in options else ("a*b", "a|b"):
                if f'"{n}"'.encode() not in r.stderr + r.stdout:
                    raise AssertionError(f"{client} {options}: nothing is said of {n!r}: {r.stderr}")
        bed.ask("remove", win)
        bed.put(win + "\\f", b"old")
    same([n for n in there(bed, bed.top) if "out" in n and n.count("/") == 1], [], "outside")
    # A list that no honest client makes: whole paths and `..` are refused by the engine as elsewhere.
    for name in (b"../x", b"/C:/x", b"a/../../x"):
        t = raw(bed, "-rlt", target)
        t.send(raw.entry(name, b"x"), b"\0", struct_zero())
        same(t.end(cut=True) != 0, True, repr(name))


def struct_zero(): return b"\0\0\0\0"


@check
def links_there_are_not_followed(bed, args):
    need_symlinks(bed)
    out, _ = bed.far("outside")
    for client in bed.clients:
        for options in (["-a"], ["-a", "--inplace"], ["-a", "--delete"], ["-r", "--force"]):
            win, target = bed.far()
            bed.ask("folder", win)
            bed.put(out + "\\secret", b"secret")
            bed.put(out + "\\d\\secret", b"secret")
            bed.command(f'mklink /J "{win}\\junction" "{out}"')
            bed.ask("link", win + "\\folder link", target=out, folder=True)
            bed.ask("link", win + "\\file link", target=out + "\\secret", folder=False)
            bed.command(f'mklink /J "{win}\\extra" "{out}"')
            before = there(bed, out)
            s = bed.folder()
            for n in ("junction", "folder link"):
                write(s / n / "secret", b"mine")
                write(s / n / "d/new", b"mine")
            write(s / "file link", b"mine")
            bed.send(client, options, [f"{s}/"], target)
            compare(there(bed, out), before, f"{client} {options}: outside")
            t = there(bed, win)
            same((t["/junction"][0], t["/folder link"][0], t["/file link"][0]), ("folder", "folder", "file"), f"{client} {options}")
            same("/extra" in t, "--delete" not in options, f"{client} {options}: what was to be deleted")
            bed.ask("remove", win)
            compare(there(bed, out), before, "outside at the end")


@check
def files_in_the_place_of_links_and_back(bed, args):
    need_symlinks(bed)
    for client in bed.clients:
        win, target = bed.far()
        out, _ = bed.far("outside")
        bed.put(out + "\\f", b"outside")
        bed.put(win + "\\file", b"x")
        bed.command(f'mklink /J "{win}\\was junction" "{out}"')
        bed.command(f'mklink /J "{win}\\link next" "{out}"')
        bed.ask("folder", win + "\\empty folder")
        s = bed.folder()
        write(s / "was junction", b"now a file")
        write(s / "target/x", b"x")
        os.symlink("target", s / "file")
        os.symlink("target/x", s / "link next")
        os.symlink("target", s / "empty folder")
        bed.send(client, ["-a"], [f"{s}/"], target)
        compare(there(bed, win), local(s), client, folder_times=False)
        same(bed.read(win + "\\empty folder\\x"), b"x")
        same(bed.read(out + "\\f"), b"outside")


@check
def folders_swapped_for_junctions(bed, args):
    """While files are sent into a folder and fetched from it, a program there changes it for a junction and back."""
    need_links(bed)
    for client in bed.clients:
        for up in (True, False):
            swapping(bed, client, up)


@check
def folders_swapped_in_one_folder(bed, args):
    """The same for a login that is limited to the folder around it, also with `-L`, where links are followed."""
    need_links(bed)
    for client in bed.clients:
        for up, options in ((True, "-rI"), (False, "-rI"), (False, "-rIL")):
            swapping(bed, client, up, options, limited=True)


def swapping(bed, client, up, options="-rI", limited=False):
    out, _ = bed.far("outside")
    for i in range(30):
        bed.put(f"{out}\\f{i}", b"outside")
    win, target = bed.far()
    bed.ask("folder", win + "\\d")
    bed.command(f'mklink /J "{win}\\j" "{out}"')
    s = bed.folder()
    for i in range(60):
        write(s / f"d/f{i}", b"mine %d" % i)
    bed.send(client, ["-a"], [f"{s}/"], target)
    key = "key"
    if limited:
        key, target = bed.login(f"internal-rsync -d {target[1:]}"), ""
    before = there(bed, out)
    swaps = times = n = good = 0
    # The two may stand in each other's way for a whole round.
    for _ in range(4):
        bed.ask("swap", win + "\\d", other=win + "\\j")
        end, back = time.time() + 20, bed.folder()
        while time.time() < end or (not up and n == 0 and time.time() < end + 60):
            times += 1
            if up:
                for i in range(60):
                    write(s / f"d/f{i}", b"mine %d %d" % (i, times))
                r = bed.send(client, [options, "--delete" if times % 2 else "--inplace"], [f"{s}/d"], f"{target}/", ok=None, key=key)
            else:
                r = bed.get(client, [options], [f"{target}/d"], back, ok=None, key=key)
                for p in (back / "d").glob("*") if (back / "d").is_dir() else []:
                    if p.is_file() and not p.is_symlink():
                        n += 1
                        same(p.read_bytes()[:4], b"mine", f"{client} {options}: {p.name} comes from outside")
            assert b"outside" not in r.stderr.replace(out.encode(), b""), r.stderr
            good += r.returncode == 0
        swaps += bed.ask("unswap", win + "\\d")
        compare(there(bed, out), before, f"{client} {options}: outside, after {swaps} swaps")
        # Few copies end whole meanwhile, and a download need not: what came of it was looked at.
        if swaps >= 20 and (good if up else n):
            print(f"  {Path(client).parent} {'up' if up else 'down'} {options}{' limited' if limited else ''}: {swaps} swaps, {times} runs, {good} of them whole, {n} files looked at", flush=True)
            return
    raise AssertionError(f"nothing was tried: {swaps} swaps, {times} runs, {good} whole, {n} files")


@check
def files_that_are_in_use(bed, args):
    for client in bed.clients:
        s = bed.folder()
        write(s / "f", b"new" * 1000)
        write(s / "g", b"new" * 1000)
        win, target = bed.far()
        for n in ("f", "g"):
            bed.put(f"{win}\\{n}", b"old", 1_500_000_000)
        # One that shares its file as most readers do not, and one that allows everything.
        bed.ask("hold", win + "\\f", share=1)
        bed.ask("hold", win + "\\g", share=7)
        r = bed.send(client, ["-a"], [f"{s}/"], target, ok=23)
        if (b"another program is using it" if bed.links else b"permission denied") not in r.stderr + r.stdout:
            raise AssertionError(f"{client}: {r.stderr}")
        # On exFAT no file that is open can be replaced.
        same((bed.read(win + "\\f"), bed.read(win + "\\g")), (b"old", b"new" * 1000 if bed.links else b"old"), client)
        bed.ask("release", win + "\\f")
        bed.ask("release", win + "\\g")
        # Nobody may even read it.
        bed.ask("hold", win + "\\f", share=0)
        back = bed.folder()
        r = bed.get(client, ["-a"], [f"{target}/"], back, ok=23)
        same(sorted(p.name for p in back.iterdir()), ["g"], client)
        bed.ask("release", win + "\\f")
        bed.send(client, ["-a"], [f"{s}/"], target)
        same(sorted(there(bed, win)), ["", "/f", "/g"], f"{client}: nothing else is left")


@check
def who_may_read_a_file(bed, args):
    """A file keeps its rules when it is replaced; a new one has the folder's."""
    need_links(bed)
    def rules(path):
        return [l.replace(path, "").strip() for l in bed.command(f'icacls "{path}"').splitlines() if ":(" in l]
    names = ("own", "more", "usual", "read", "moved")
    for client in bed.clients:
        for options in (["-a"], ["-a", "--inplace"], ["-r"]):
            s = bed.folder()
            sent = [n for n in (*names, "new") if n != "read" or "--inplace" not in options]
            for n in sent:
                write(s / n, b"new" * 500)
            win, target = bed.far()
            for n in names[:4]:
                bed.put(f"{win}\\{n}", b"old", 1_500_000_000)
            bed.command(f'icacls "{win}\\own" /inheritance:r /grant:r "{bed.user}:F"')
            bed.command(f'icacls "{win}\\more" /grant "*S-1-5-32-546:(R)"')
            # As people are told to do with a key: the owner may only read it.
            bed.command(f'icacls "{win}\\read" /inheritance:r /grant:r "{bed.user}:R"')
            # What a file has from the folder that it was made in, it keeps when it is moved.
            private, _ = bed.far()
            bed.command(f'mkdir "{private}"')
            bed.command(f'icacls "{private}" /inheritance:r /grant:r "{bed.user}:(OI)(CI)F"')
            bed.put(f"{private}\\moved", b"old", 1_500_000_000)
            bed.command(f'move "{private}\\moved" "{win}\\moved"')
            before = {n: rules(f"{win}\\{n}") for n in names}
            usual = len(before["usual"])
            same([len(before[n]) for n in names], [1, usual + 1, usual, 1, 1], "the rules themselves")
            bed.send(client, options, [f"{s}/"], target)
            for n in sent:
                same(rules(f"{win}\\{n}"), before["usual" if n == "new" else n], f"{client} {options}: {n}")
                same(bed.read(f"{win}\\{n}"), b"new" * 500, n)
            left = {n for n in there(bed, win) if n.strip("/")}
            same(left, {f"/{n}" for n in (*names, "new")}, "nothing else is left")
            if "read" in sent:
                (s / "read").unlink()
                bed.send(client, [*options, "--delete"], [f"{s}/"], target)
                same("/read" in there(bed, win), False, "deleted")


@check
def junctions_of_powershell(bed, args):
    """They have no name to show, only the real one."""
    need_links(bed)
    win, target = bed.far()
    outside, _ = bed.far()
    bed.command(f'mkdir "{win}" "{outside}"')
    bed.command(f'powershell -NoProfile -Command "New-Item -ItemType Junction -Path \'{win}\\j\' -Target \'{outside}\' | Out-Null"')
    for client in bed.clients:
        back = bed.folder()
        bed.get(client, ["-a"], [f"{target}/"], back)
        same(os.readlink(back / "j").rstrip("/"), "/" + outside.replace("\\", "/"), client)


@check
def names_that_differ_in_case(bed, args):
    for client in bed.clients:
        for delete in unix.DELETES:
            win, target = bed.far()
            bed.put(win + "\\Photo", b"x")
            bed.put(win + "\\Folder\\In", b"y")
            bed.put(win + "\\gone", b"z")
            s = bed.folder()
            write(s / "photo", b"x")
            write(s / "folder/in", b"changed")
            bed.send(client, ["-a", delete], [f"{s}/"], target)
            t = {n.lower(): v[3] for n, v in there(bed, win).items()}
            same(t, {n: v[3] for n, v in local(s).items()}, f"{client} {delete}")


@check
def short_names(bed, args):
    """`LONGNA~1` is a second name for a file on some disks: what has the first must not be deleted for it."""
    win, target = bed.far()
    bed.put(win + "\\long name of a file", b"x")
    short = bed.command(f'for %f in ("{win}\\*") do @echo %~snxf').strip().splitlines()[-1]
    if "~" not in short:
        raise Skip("this disk makes no short names")
    s = bed.folder()
    write(s / short, b"x")
    for client in bed.clients:
        bed.send(client, ["-a", "--delete"], [f"{s}/"], target)
        same([v[3] for n, v in there(bed, win).items() if n], [v[3] for n, v in local(s).items() if n], client)


@check
def files_that_are_read_only(bed, args):
    for client in bed.clients:
        for options in (["-a"], ["-r"], ["-a", "--inplace"], ["-a", "--delete"]):
            win, target = bed.far()
            bed.put(win + "\\f", b"old", 1_500_000_000, locked=True)
            bed.put(win + "\\d\\old", b"old", locked=True)
            s = bed.folder()
            write(s / "f", b"newer")
            write(s / "g", b"newer", 0o444)
            (s / "d").mkdir()
            bed.send(client, options, [f"{s}/"], target)
            t = there(bed, win)
            same((t["/f"][3], t["/g"][1], t["/f"][1]), (local(s)["/f"][3], True, "-r" in options), f"{client} {options}")
            same("/d/old" in t, "--delete" not in options, f"{client} {options}")


@check
def ways_to_name_a_folder(bed, args):
    win, target = bed.far("w")
    s = bed.folder()
    write(s / "a.txt", b"a")
    write(s / "b.txt", b"b")
    write(s / "c d.txt", b"c")
    drive = target[1:]
    home = bed.command("echo %USERPROFILE%").strip()
    for client in bed.clients:
        for name in (target, drive, target + "/", target.replace("/C:", "/c:"), target.replace("/", "//")[1:]):
            bed.send(client, ["-a", "--delete"], [f"{s}/"], name)
            compare(there(bed, win), local(s), f"{client} {name}")
            back = bed.folder()
            bed.get(client, ["-a"], [name.rstrip("/") + "/"], back)
            compare(local(back), local(s), f"{client} {name}, back")
            back = bed.folder()
            bed.get(client, ["-a"], [name.rstrip("/") + "/*.txt"], back)
            same(sorted(p.name for p in back.iterdir()), ["a.txt", "b.txt", "c d.txt"], f"{client} {name}/*.txt")
        # From the home folder on.
        own = f"ceessh-rsync-test-{os.getpid()}"
        try:
            for name in (own, "~/" + own):
                bed.send(client, ["-a"], [f"{s}/"], name)
                compare(there(bed, home + "\\" + own), local(s), f"{client} {name}")
                back = bed.folder()
                bed.get(client, ["-a"], [name], back)
                same(sorted(p.name for p in (back / own).iterdir()), ["a.txt", "b.txt", "c d.txt"], f"{client} {name}")
        finally:
            if bed.ask("there", home + "\\" + own):
                bed.ask("remove", home + "\\" + own)
        for name in ("/", "/nodrive", "//host/share/x", "/C:x", target + "/a:b"):
            if bed.send(client, ["-a"], [f"{s}/"], name, ok=None).returncode == 0:
                raise AssertionError(f"{client}: files went to {name}")
        bed.get(client, ["-a"], ["/C:/no such folder/"], bed.folder(), ok=23)
    if bed.reference in bed.clients:
        # Later clients send a backslash as one. (But in a download they compare the names with what was asked for.)
        back = bed.folder()
        bed.get(bed.reference, ["-a"], [win + "/"], back)
        compare(local(back), local(s), "backslashes")
        write(s / "d.txt", b"d")
        bed.send(bed.reference, ["-a"], [f"{s}/"], win)
        compare(there(bed, win), local(s), "backslashes")


@check
def long_paths(bed, args):
    win, target = bed.far()
    s = bed.folder()
    at = s
    for i in range(5):
        at = at / (f"{i}" + "n" * 100)
    write(at / "file", b"deep")
    os.symlink("file", at / "link")
    fit(bed, s)
    for client in bed.clients:
        bed.send(client, ["-a", "--delete"], [f"{s}/"], target)
        compare(there(bed, win), local(s), client, folder_times=False)
        back = bed.folder()
        bed.get(client, ["-a"], [f"{target}/"], back)
        compare(local(back), local(s), client, folder_times=False)
    write(s / "z", b"")
    shutil.rmtree(s / ("0" + "n" * 100))
    bed.send(bed.clients[0], ["-a", "--delete"], [f"{s}/"], target)
    same(sorted(there(bed, win)), ["", "/z"])


@check
def big_files(bed, args):
    """Changed in a few places, and with every way of sending them."""
    size = args.size * 1024 * 1024
    r = random.Random(5)
    data = bytearray(unix.data_of(r, size // 2) + r.randbytes(size - size // 2))
    s = bed.folder()
    write(s / "big", data)
    for client in bed.clients:
        for options in (["-a"], ["-az"], ["-a", "--inplace"]):
            win, target = bed.far()
            bed.send(client, options, [f"{s}/"], target, timeout=900)
            for k in range(3):
                data[r.randint(0, size - 9)] ^= 1
            write(s / "big", data, when=1_600_000_000 + 2 * r.randint(1, 10 ** 6))
            out = bed.send(client, [*options, "--stats"], [f"{s}/"], target, timeout=900).stdout.decode()
            sent = int(re.search(r"(?:Total bytes sent|Unmatched data): ([\d,]+)", out)[1].replace(",", ""))
            if sent > size // 4:
                raise AssertionError(f"{client} {options}: {sent} bytes for three changes")
            compare(there(bed, win), local(s), f"{client} {options}", folder_times=False)
            back = bed.folder()
            bed.get(client, options, [f"{target}/"], back, timeout=900)
            compare(local(back), local(s), f"{client} {options}, back", folder_times=False)
            unix.remove(back)
            bed.ask("remove", win)


@check
def lost_connections(bed, args):
    """The client goes away in the middle: the old file is whole and nothing else is left, but for what --partial keeps."""
    s = bed.folder()
    write(s / "big", os.urandom(8_000_000))
    for client in bed.clients:
        for options, wait in ((["-a"], 2), (["-a"], 6), (["-a", "--partial"], 7), (["-a", "--inplace"], 6)):
            win, target = bed.far()
            bed.put(win + "\\big", b"old", 1_500_000_000)
            # A connection of its own, which goes with its client. So slow that the file is not whole by then on a fast line.
            p = subprocess.Popen([client, *options, "--bwlimit=600", "-W", "-e", " ".join(bed.ssh()), f"{s}/", f"x:{target}"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(wait + 1)
            subprocess.run(["pkill", "-9", "-P", str(p.pid)], check=False)
            p.kill()
            p.wait()
            for _ in range(40):
                try:
                    t = there(bed, win)
                except AssertionError:
                    # What is being written cannot be read there.
                    time.sleep(0.25)
                    continue
                if set(t) == {"", "/big"} and ("--partial" not in options and "--inplace" not in options or not t["/big"][3].endswith(" 3")):
                    break
                time.sleep(0.25)
            same(set(t), {"", "/big"}, f"{client} {options} after {wait} s")
            data = bed.read(win + "\\big")
            if len(options) == 1:
                same(data, b"old", f"{client} {options}")
            else:
                same((data == (s / "big").read_bytes()[:len(data)], 100_000 < len(data) < 8_000_000), (True, True), f"{client} {options}: {len(data)} bytes")
            bed.send(client, options, [f"{s}/"], target)
            compare(there(bed, win), local(s), f"{client} {options}: the next run", folder_times=False)
    for _ in range(40):
        left = bed.there('tasklist /fi "imagename eq ceesshd.exe" /fo csv /nh')
        mine = bed.there(f'wmic process where "name=\'ceesshd.exe\'" get commandline 2>nul || ver')
        if f"ceessh-rsync-{os.getpid()}" not in mine or " -R " not in mine:
            return
        time.sleep(0.25)
    raise AssertionError(f"programs are left: {left}")


@check
def rules_and_wildcards(bed, args):
    win, target = bed.far()
    for n in ("keep.o", "gone.c", "d\\keep.o", "d\\gone.c", ".rsync-filter", "shield\\x"):
        bed.put(win + "\\" + n, b"- *.log\n" if n == ".rsync-filter" else b"x")
    s = bed.folder()
    write(s / "a", b"a")
    write(s / "d/b", b"b")
    write(s / ".rsync-filter", b"- *.log\n")
    write(s / "x.log", b"b")
    for client in bed.clients:
        bed.send(client, ["-a", "-F", "--delete", "--exclude=*.o", "--filter=P shield"], [f"{s}/"], target)
        same(sorted(there(bed, win)), ["", "/.rsync-filter", "/a", "/d", "/d/b", "/d/keep.o", "/keep.o", "/shield", "/shield/x"], client)
        back = bed.folder()
        bed.get(client, ["-a", "-F", "--exclude=/d/k*"], [f"{target}/"], back)
        same(sorted(local(back)), ["", "/.rsync-filter", "/a", "/d", "/d/b", "/keep.o", "/shield", "/shield/x"], client)


@check
def many_small_files(bed, args):
    s = bed.folder()
    for i in range(args.files):
        write(s / f"{i % 20}/f{i}", b"%d" % i)
    client = bed.clients[-1]
    win, target = bed.far()
    times = []
    for what in ("new", "again"):
        t = time.time()
        bed.send(client, ["-a"], [f"{s}/"], target, timeout=900)
        times.append(time.time() - t)
    compare(there(bed, win), local(s), "many", folder_times=False)
    back = bed.folder()
    t = time.time()
    bed.get(client, ["-a"], [f"{target}/"], back, timeout=900)
    times.append(time.time() - t)
    compare(local(back), local(s), "many, back", folder_times=False)
    print(f"  {args.files} files: {times[0]:.1f} s, again {times[1]:.1f} s, back {times[2]:.1f} s")


@check
def one_folder(bed, args):
    """`internal-rsync -d` and `-R` in a key's `command=`."""
    top, _ = bed.far("cage")
    cage = top + "\\in"
    bed.put(cage + "\\d\\f", b"inside")
    bed.put(cage + "\\d\\e\\g", b"deep")
    for name in ("secret", "in2"):
        bed.put(f"{top}\\{name}\\f", b"SECRET")
    bed.put(top + "\\.rsync-filter", b"- *\n")
    out = []
    if bed.links:
        bed.command(f'mklink /J "{cage}\\junction" "{top}\\secret"')
        bed.command(f'mklink /J "{cage}\\good" "{cage.upper()}\\d"')
        out += ["junction"]
    if bed.symlinks:
        for name, target in (("rel", "..\\secret"), ("abs", top + "\\secret"), ("up", ".."), ("beside", top + "\\in2")):
            bed.ask("link", f"{cage}\\{name}", target=target, folder=True)
            out.append(name)
    key, reader = bed.login(f"internal-rsync -d {slashes(cage)[1:]}"), bed.login(f"internal-rsync -R -d '{cage}'")
    around = [f"{top}\\secret", f"{top}\\in2"]
    before = [bed.ask("tree", p) for p in around] + [bed.command(f'dir /b /a "{top}"')]

    def unchanged(what): same([bed.ask("tree", p) for p in around] + [bed.command(f'dir /b /a "{top}"')], before, what)

    s = bed.folder("s")
    write(s / "f", b"new")
    write(s / "z z/g", b"new")
    for client in args.client:
        for name in ("/new", "new", "~/new", "d/../new", "NEW"):
            bed.send(client, ["-rt", "--delete"], [f"{s}/"], name, key=key)
            compare(there(bed, cage + "\\new"), local(s), name, folder_times=False)
            t = bed.folder("t")
            bed.get(client, ["-rt"], [f"{name}/"], t, key=reader)
            compare(local(t), local(s), name, folder_times=False)
            bed.ask("remove", cage + "\\new")
        wanted = [("d/", "-r", ["e", "e/g", "f"]), ("d/*", "-r", ["e", "e/g", "f"]), ("/d/f", "-rF", ["f"])]
        for name, options, want in wanted + ([("good/", "-r", ["e", "e/g", "f"])] if bed.links else []):
            t = bed.folder("t")
            bed.get(client, [options], [name], t, key=reader)
            same(unix.names_in(t), want, name)
        ways = ["../", "../secret/", "../secret/f", "/../secret/f", "d/../../secret/f", "../*", f"{slashes(top)}/secret/f", f"{slashes(top)[1:]}/secret/f",
                "'..\\secret\\f'", "'d\\..\\..\\secret\\f'", "'/..\\secret'", "C:/", "/C:/", "'//localhost/C$/'", "d/f:x", f"~{bed.user}/"]
        for name in ways + [f"{o}/{x}" for o in out for x in ("", "f", "secret/f", "*")]:
            for options in ("-r", "-rL"):
                t = bed.folder("t")
                got = bed.get(client, [options], [name], t, key=key, ok=None)
                assert b"SECRET" not in got.stdout + got.stderr and got.returncode, (name, options, got)
                same([p for p in unix.names_in(t) if (t / p).is_file()], [], name)
        t = bed.folder("t")
        bed.get(client, ["-rL"], ["/"], t, key=reader, ok=None)
        for p in t.rglob("*"):
            assert not p.is_file() or b"SECRET" not in p.read_bytes(), p
        same((t / "d/f").read_bytes(), b"inside")
        for name in ["../", "../new/", "../secret/", "d/../../secret/", f"{slashes(top)}/secret/", "C:/new/", "'..\\secret\\'", "'..\\new'", "d/f:x"] + [
                f"{o}/{x}" for o in out for x in ("", "new/")]:
            got = bed.send(client, ["-rt", "--delete"], [f"{s}/"], name, key=key, ok=None)
            assert got.returncode, (name, got)
            unchanged(name)
        got = bed.send(client, ["-r"], [f"{s}/"], "d/", key=reader, ok=None)
        assert got.returncode and b"may only download" in got.stderr, got
        same(bed.read(cage + "\\d\\f"), b"inside")
    # Nothing but rsync, on a terminal either.
    for k in (key, reader):
        for words in (["x", "echo SHELL"], ["x"], ["-tt", "x", "echo SHELL"], ["-tt", "x"], ["-tt", "x", "rsync --server --sender -r . /"], ["-s", "x", "sftp"],
                      ["x", "rsync --server --daemon ."], ["x", "rsync --server -r . x & echo SHELL"]):
            got = run([*bed.ssh(k), *words], ok=None, stdin=subprocess.DEVNULL)
            said = got.stdout + got.stderr
            assert got.returncode and b"SHELL" not in said.replace(b"& echo SHELL", b"") and b"Microsoft" not in said, (words, got)
    # The whole drive, whose top has no name; and what cannot be kept to.
    t = bed.folder("t")
    bed.get(args.client[0], ["-r"], ["/Windows/win.ini"], t, key=bed.login("internal-rsync -R -d C:/"))
    same(unix.names_in(t), ["win.ini"])
    for command in (f"internal-rsync -d {slashes(cage)[1:]}/none", f"internal-rsync -d {slashes(cage)[1:]} -Q", "internal-rsync -d"):
        got = bed.get(args.client[0], ["-r"], ["/"], bed.folder("t"), key=bed.login(command), ok=None)
        assert got.returncode and b"of this login" in got.stderr or b"settings for rsync" in got.stderr, (command, got)
    unchanged("at the end")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", required=True)
    p.add_argument("--server", default=str(ROOT / "out/ceesshd.exe"))
    p.add_argument("--folder", default="")
    p.add_argument("--client", action="append")
    p.add_argument("--reference", default=shutil.which("rsync"))
    p.add_argument("--rounds", type=int, default=40)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--size", type=int, default=8, help="of the big files, in MB")
    p.add_argument("--files", type=int, default=1000)
    p.add_argument("--only", default="")
    p.add_argument("--account", help="log in to the test server as this account there, which is not the one of --host and exists; that one is an administrator")
    p.add_argument("--loose", action="store_true", help="do not compare what the clients list")
    p.add_argument("--keep", action="store_true", help="keep the folder here")
    args = p.parse_args()
    args.client = args.client or [args.reference]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    folder = tempfile.mkdtemp(prefix="cw", dir=os.path.realpath("/tmp"))
    bed = Bed(args, folder)
    failed = 0
    try:
        for f in CHECKS:
            if args.only not in f.__name__:
                continue
            start = time.time()
            try:
                f(bed, args)
                print(f"ok      {f.__name__} ({time.time() - start:.1f} s)", flush=True)
            except Skip as e:
                print(f"skipped {f.__name__}: {e}", flush=True)
            except Exception as e:
                failed += 1
                print(f"FAILED  {f.__name__}: {type(e).__name__}: {e}", flush=True)
    finally:
        bed.stop()
        if args.keep:
            print(folder)
        else:
            unix.loosen(folder)
            shutil.rmtree(folder, ignore_errors=True)
    print(f"{failed} failed" if failed else "all ok")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
