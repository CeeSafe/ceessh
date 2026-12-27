#!/usr/bin/env python3
"""
rsync_check.py - uploads and downloads with real rsync clients to ceesshd (`Subsystem rsync internal-rsync`) and to a real rsync.

    python3 -I tools/rsync_check.py [--server unix/out/ceesshd] [--client /usr/bin/rsync]... [--reference rsync]
                                    [--rounds 60] [--seed 1] [--only TEXT]

`random` makes folders, changes them, picks options, and sends the same to both servers: what is on disk afterwards, the
names that the client lists and its exit status must be alike. The other checks are for single things, for files that
`--delete` must leave, and for clients that break the protocol. Exit status 1 if one fails.
"""

import argparse
import getpass
import hashlib
import os
import random
import re
import shutil
import signal
import socket
import stat
import struct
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


class Skip(Exception):
    pass


def run(command, ok=0, timeout=60, **kw):
    r = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kw)
    if ok is not None and r.returncode != ok:
        raise AssertionError(f"{' '.join(map(str, command))}\nstatus {r.returncode}, not {ok}\n{r.stdout[-800:]}\n{r.stderr[-1500:]}")
    return r


def same(got, want, what=""):
    if got != want:
        raise AssertionError(f"{what}: got {got!r}, not {want!r}")


class Bed:
    def __init__(self, server, clients, reference, folder):
        self.dir, self.clients, self.reference = Path(folder), clients, reference
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / "key")])
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / "forced")])
        run([server, "-K", str(self.dir / "host")])
        (self.dir / "keys").write_text((self.dir / "key.pub").read_text() + 'command="echo forced: $SSH_ORIGINAL_COMMAND" '
                                       + (self.dir / "forced.pub").read_text())
        os.chmod(self.dir, 0o755)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        config = self.dir / "config"
        config.write_text(f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.dir}/host\nAuthorizedKeysFile {self.dir}/keys\n"
                          "StrictModes no\nPerSourcePenalties no\nMaxSessions 100\nMaxStartups 100\n"
                          "Subsystem sftp internal-sftp\nSubsystem rsync internal-rsync\n")
        self.log = open(self.dir / "log", "wb")
        self.process = subprocess.Popen([server, "-De", "-f", str(config)], stderr=self.log, stdin=subprocess.DEVNULL)
        end = time.time() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            except OSError:
                if time.time() > end:
                    sys.exit("the server does not listen:\n" + (self.dir / "log").read_text())
                time.sleep(0.05)
        # One connection for all, so that a run costs milliseconds. Its path has to be short.
        self.mux = tempfile.mkdtemp(prefix="cs", dir="/tmp")
        self.master = subprocess.Popen([*self.ssh(), "-o", f"ControlPath={self.mux}/m", "-MN", "x"], stdin=subprocess.DEVNULL)
        while not os.path.exists(f"{self.mux}/m"):
            time.sleep(0.02)
        # The reference has no server: the client's command runs here.
        fake = self.dir / "here"
        fake.write_text('#!/bin/sh\nshift\nexec /bin/sh -c "$*"\n')
        fake.chmod(0o755)
        self.count = 0

    def ssh(self, key="key"):
        return ["ssh", "-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o",
                "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "HostName=127.0.0.1", "-l", getpass.getuser(), "-p", str(self.port),
                "-i", str(self.dir / key)]

    def shell(self, key="key"):
        return " ".join(self.ssh(key) + (["-o", f"ControlPath={self.mux}/m"] if key == "key" else []))

    def stop(self):
        self.master.terminate()
        self.master.wait()
        self.process.terminate()
        self.process.wait()
        shutil.rmtree(self.mux, ignore_errors=True)

    def login(self, command):
        """A key for a login that runs this command, whatever the client asks for."""
        self.count += 1
        key = f"login{self.count}"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / key)])
        with open(self.dir / "keys", "a") as f:
            f.write(f'command="{command}" ' + (self.dir / f"{key}.pub").read_text())
        return key

    def folder(self, name="d"):
        self.count += 1
        p = self.dir / f"{name}{self.count}"
        p.mkdir()
        return p

    def send(self, client, options, sources, target, ok=0, reference=False, key="key", **kw):
        there = ["-e", str(self.dir / "here"), f"--rsync-path={self.reference} --protocol=29"] if reference else ["-e", self.shell(key)]
        return run([client, *options, *there, *map(str, sources), f"x:{target}"], ok=ok, **kw)

    def get(self, client, options, sources, target, ok=0, reference=False, key="key", **kw):
        there = ["-e", str(self.dir / "here"), f"--rsync-path={self.reference} --protocol=29"] if reference else ["-e", self.shell(key)]
        return run([client, *options, *there, *(f"x:{s}" for s in sources), str(target)], ok=ok, **kw)


def write(path, data=b"", mode=0o644, when=1_600_000_000):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    os.utime(path, (when, when))
    return path


def tree(folder, times=True, folder_times=True, modes=True):
    """What is in a folder, for a comparison."""
    out = {}
    top = os.fsencode(folder)

    def add(path, name):
        s = os.lstat(path)
        kind = stat.S_IFMT(s.st_mode)
        mode = stat.S_IMODE(s.st_mode) if modes and not stat.S_ISLNK(s.st_mode) else None
        when = int(s.st_mtime) if times and (folder_times or not stat.S_ISDIR(s.st_mode)) else None
        if stat.S_ISDIR(s.st_mode) and s.st_mtime > time.time() - 3600:
            when = "now"
        if stat.S_ISREG(s.st_mode):
            with open(path, "rb") as f:
                data = hashlib.sha256(f.read()).hexdigest()[:12] + f" {s.st_size}"
        else:
            data = os.readlink(path) if stat.S_ISLNK(s.st_mode) else None
        out[name] = (kind, mode, when, (s.st_uid, s.st_gid), data)
        if stat.S_ISDIR(s.st_mode):
            for n in sorted(os.listdir(path)):
                add(path + b"/" + n, name + b"/" + n)
    add(top, b"")
    return out


def differences(a, b):
    lines = []
    for n in sorted(set(a) | set(b)):
        if a.get(n) != b.get(n):
            lines.append(f"  {n!r}: ceessh {a.get(n)}, rsync {b.get(n)}")
    return "\n".join(lines[:12])


NAMES = ["a", "b", "c", "A b", "a.b", "a-b", "a0", "C2", ".x", "-n", "it's", 'q"q', "do$l", "[1]", "st*r", "ä", "日本", "x\\y", "keep", "z.o", "tab\tx",
         "new\nline", "~", "#h", "x" * 200]
if sys.platform == "linux":
    # Names that are one on macOS, and one that is not text.
    NAMES += ["B", "X\\Y", os.fsdecode(b"\xffodd")]


def make_tree(r, folder, depth=0):
    for name in r.sample(NAMES, r.randint(1, 7)):
        make_one(r, folder / name, depth)


def make_one(r, path, depth):
    kind = r.random()
    if kind < 0.3 and depth < 3:
        path.mkdir()
        make_tree(r, path, depth + 1)
        path.chmod(r.choice([0o755, 0o755, 0o700, 0o750, 0o2755, 0o555]))
        os.utime(path, (1_500_000_000, 1_500_000_000 + r.randint(0, 3)))
    elif kind < 0.4:
        os.symlink(r.choice(["a", "../b", "/etc/passwd", "nowhere", "keep"]), path)
        os.utime(path, (1, 1_500_000_000 + r.randint(0, 2)), follow_symlinks=False)
    else:
        size = r.choice([0, 1, 5, 699, 700, 701, 1400, 5000, 40_000, 300_000, 600_000])
        write(path, data_of(r, size), r.choice([0o644, 0o644, 0o600, 0o755, 0o444, 0o4755]), 1_500_000_000 + r.randint(0, 3))
    if os.geteuid() == 0 and r.random() < 0.4:
        # 4321 is nobody's number.
        when = os.lstat(path)
        os.chown(path, r.choice([0, 1, 4321]), r.choice([0, 2, 4321]), follow_symlinks=False)
        if not path.is_symlink():
            path.chmod(stat.S_IMODE(when.st_mode))


def data_of(r, size):
    # Half of it is easy to compress, and pieces of it come again.
    piece = r.randbytes(min(size, 3000)) + b"the same words again " * 50
    return (piece * (size // len(piece) + 1))[:size]


def loosen(folder):
    for at, folders, _ in os.walk(folder):
        os.chmod(at, 0o755)
        for f in folders:
            if not os.path.islink(os.path.join(at, f)):
                os.chmod(os.path.join(at, f), 0o755)


def remove(path):
    if path.is_dir() and not path.is_symlink():
        loosen(path)
        shutil.rmtree(path)
    else:
        path.unlink()


def change_tree(r, folder):
    """Makes an older state out of a copy of the source."""
    folders = [Path(at) for at, _, _ in os.walk(folder)]
    for at in folders:
        if not at.is_dir() or os.path.realpath(at) != str(at):
            continue
        mode = stat.S_IMODE(at.stat().st_mode)
        at.chmod(0o755)
        for name in os.listdir(at):
            p, what = at / name, r.random()
            if what < 0.12:
                remove(p)
            elif what < 0.2:
                remove(p)
                make_one(r, p, 2 if r.random() < 0.5 else 3)
            elif what < 0.45 and p.is_file() and not p.is_symlink():
                data = bytearray(p.read_bytes())
                p.chmod(0o644)
                for _ in range(r.randint(1, 4)):
                    k = r.randint(0, len(data))
                    data[k:k + r.choice([0, 1, 10, 5000])] = r.randbytes(r.choice([0, 1, 9, 900]))
                write(p, bytes(data), r.choice([0o644, 0o600]), 1_500_000_000 + r.choice([-50, 0, 0, 50]))
            elif what < 0.55 and not p.is_symlink():
                p.chmod(r.choice([0o700, 0o755]))
        for name in r.sample(NAMES + ["extra", "more.o"], r.randint(0, 3)):
            if not os.path.lexists(at / name):
                make_one(r, at / name, 2)
        os.utime(at, (1_500_000_000, 1_500_000_000 + r.randint(0, 9)))
        at.chmod(mode if mode & 0o700 == 0o700 else 0o755)


DELETES = ["--delete", "--delete-before", "--delete-after", "--delete-delay", "--delete-during"]
RULES = ["--exclude=keep", "--exclude=*.o", "--exclude=/a", "--exclude=a/b", "--include=z.o", "--exclude=b/", "--filter=P extra", "--exclude=**/c",
         "--exclude=[ab]", "--exclude=.x/***", "--filter=-p more.o", "--exclude=?", "--filter=R keep"]


def pick_options(r, client):
    o = [r.choice(["-a", "-a", "-a", "-rlt", "-r", "-rlpt", "-rt"])]
    if r.random() < 0.7:
        o.append("-i")
    elif r.random() < 0.5:
        o.append("-v")
    for name, chance in (("-z", 0.4), ("-c", 0.15), ("-n", 0.1), ("-u", 0.1), ("-W", 0.1), ("-I", 0.1), ("-O", 0.1), ("--size-only", 0.07),
                         ("--existing", 0.07), ("--ignore-existing", 0.07), ("--force", 0.1), ("--inplace", 0.15), ("--modify-window=1", 0.1),
                         ("--numeric-ids", 0.1), ("--partial", 0.1)):
        if r.random() < chance:
            o.append(name)
    if r.random() < 0.6:
        o.append(r.choice(DELETES))
        if r.random() < 0.5:
            o += r.sample(RULES, r.randint(1, 3))
        if r.random() < 0.15:
            o.append("--delete-excluded")
        if r.random() < 0.1:
            # Not another number: which files go before the limit is not the same.
            o.append("--max-delete=0")
    return o


def listing(output, options):
    """The client's lines, but for those that say when and how much; a folder's order against its files' deletions is free."""
    # Control characters in the server's own messages.
    output = output.replace(b"new\nline", b"new?line").replace(rb"new\#012line", b"new?line")
    output = re.sub(rb"(skipping non-regular file)(.*)", lambda m: m[1] + re.sub(rb"\\#\d{3}|[^ -~]", b"?", m[2]), output)
    # A folder's time, which deletions in it change before or after rsync looks.
    output = re.sub(rb"(?m)^\.d\.\.t", b".d...", output)
    lines = output.decode("utf-8", "replace").split("\n")
    # A folder that differs only in its time; and a file that --inplace had to be sent twice.
    noise = re.compile(r"sent |total size|Transfer starting|sending incremental|building file|cannot delete non-empty|\.d\.+ |<f\.+ |(?!deleting).*/$")
    return sorted({l for l in lines if l and not noise.match(l)})


@check
def random_folders(bed, args):
    wrong = []
    for client in bed.clients:
        for seed in [args.at] if args.at else range(args.seed * 1000, args.seed * 1000 + args.rounds):
            r = random.Random(seed)
            top = bed.folder("r")
            source, one, two = top / "source", top / "one", top / "two"
            source.mkdir()
            make_tree(r, source)
            os.utime(source, (1, 1_500_000_005))
            options = pick_options(r, client)
            if r.random() < 0.85:
                run(["cp", "-pPR", str(source), str(one)])
                change_tree(r, one)
                run(["cp", "-pPR", str(one), str(two)])
                # `cp` does not keep a link's time everywhere.
                for at, folders, files in os.walk(one):
                    for p in (Path(at) / f for f in folders + files):
                        if p.is_symlink():
                            os.utime(two / p.relative_to(one), (1, os.lstat(p).st_mtime), follow_symlinks=False)
            sources = [f"{source}/"] if r.random() < 0.8 else [source]
            got = bed.send(client, options, sources, one, ok=None)
            want = bed.send(client, options, sources, two, ok=None, reference=True)
            times = any(o in options for o in ("-a", "-rlt", "-rlpt", "-rt"))
            a, b = (tree(p, times=times, folder_times="-O" not in options) if p.exists() else {} for p in (one, two))
            what = f"seed {seed}, {client} {' '.join(options)}"
            partly = ("-n", "-u", "--existing", "--ignore-existing", "--size-only")
            if got.returncode == 0 and ("-I" in options or "-c" in options) and not any(o in partly or "=" in o for o in options):
                # Without a look at rsync: what is said to be done is done.
                base = one if sources[0] != source else one / "source"
                for at, _, files in os.walk(source):
                    for p in (Path(at) / f for f in files):
                        there = base / p.relative_to(source)
                        if not p.is_symlink() and not (there.is_file() and there.read_bytes() == p.read_bytes()):
                            wrong.append(f"{what}: {there} is not what was sent, in {top}")
            if b"failed verification" in want.stderr and got.returncode == 0:
                # macOS's client names blocks that --inplace has overwritten.
                remove(top)
                continue
            if got.returncode == want.returncode and got.returncode in (23, 25):
                # What could not go: rsync has made it writable by then.
                for n in a:
                    if n in b and a[n][0] == b[n][0] and a[n][4] == b[n][4]:
                        b[n] = a[n]
            if want.returncode == 23 and b"delete_file: unlink" in want.stderr and got.returncode == 0:
                # rsync does not clear a read-only folder that is to make way for a file.
                remove(top)
                continue
            if b"is not a folder here, and stays" in got.stderr:
                # --ignore-existing, and a file where the client has a folder: rsync fails at each file in it.
                remove(top)
                continue
            for n in a:
                if n in b and a[n][0] == b[n][0] == stat.S_IFDIR and (a[n][2] == b[n][2] == "now" or (a[n][1] or 0) | 0o200 == b[n][1]):
                    # A read-only folder that something had to stay in: it is read-only again here.
                    b[n] = a[n]
            for t in (a, b):
                if b"" in t and sources[0] == source:
                    # The target itself was not sent.
                    t[b""] = t[b""][:2]
            if "-a" not in options and "-p" not in options:
                # A folder made in a set-group-ID one is one too on Linux; rsync loses that for those that are read-only.
                for n in set(a) & set(b):
                    if a[n][0] == b[n][0] == stat.S_IFDIR and a[n][1] == b[n][1] | 0o2000:
                        b[n] = b[n][:1] + (a[n][1],) + b[n][2:]
            if a != b or got.returncode != want.returncode:
                wrong.append(f"{what}\n{differences(a, b)}\nceessh {got.returncode} {got.stderr.decode()}\nrsync {want.returncode} {want.stderr.decode()}\nin {top}")
                continue
            x, y = (listing(g.stdout.replace(os.fsencode(p), b"T"), options) for g, p in ((got, one), (want, two)))
            if "--inplace" in options and client == "/usr/bin/rsync":
                # Which files it has to send twice differs.
                x, y = ([l for l in z if not l.startswith("<f")] for z in (x, y))
            if x != y and not args.loose:
                wrong.append(f"{what}: the listings differ\nceessh only: {[l for l in x if l not in y]}\nrsync only: {[l for l in y if l not in x]}\nin {top}")
                continue
            remove(top)
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n\n".join(wrong[:8]))


def random_pattern(r):
    parts = []
    for _ in range(r.choice([1, 1, 1, 2, 2, 3])):
        parts.append("".join(r.choice(["a", "b", "c", "*", "**", "?", "[ab]", "[!a]", "[a-c]", "[[:alpha:]]", "\\a", "\\*", "x", "a*", "*c", "."])
                             for _ in range(r.choice([1, 1, 1, 2, 2, 3]))))
    return r.choice(["", "", "", "/", "**/"]) + "/".join(parts) + r.choice(["", "", "", "/", "/***", "/**", "/*"])


@check
def random_rules(bed, args):
    """What `--delete` leaves of one folder, under rules of every form."""
    client = bed.reference
    wrong = []
    for seed in [args.at] if args.at else range(args.seed * 1000, args.seed * 1000 + args.rounds * 2):
        r = random.Random(seed)
        top = bed.folder("p")
        source, one, two = top / "source", top / "one", top / "two"
        source.mkdir()
        rules = []
        for _ in range(r.randint(1, 4)):
            kind = r.choice(["-", "-", "-", "+", "P", "R", "H", "S", "-!", "-r", "-s", "-p", "+p", "-/", "Pp"])
            pattern = random_pattern(r)
            rules.append(f"--filter={kind} {str(one) + '/' if '/' in kind else ''}{pattern}")
        if r.random() < 0.3:
            rules.append("--filter=" + r.choice([": .rules", ":- .rules", ":n .rules", ":e .rules", ":+ .rules", ":w- .rules"]))
        if r.random() < 0.2:
            rules.append("--delete-excluded")
        lines = [r.choice(["", "- ", "P ", "+ "]) + random_pattern(r) for _ in range(3)]
        plain = [w for w in rules if "+ ." in w or "- ." in w]
        for at in (one, two):
            r2 = random.Random(seed)
            for a in ("a", "b", "ab", "c", "x.c", "*"):
                for b in ("a", "bc", "c", "abc"):
                    for c in ("a", "b", "cx"):
                        if r2.random() < 0.7:
                            write(at / a / b / c)
                if r2.random() < 0.7:
                    write(at / a / "x")
                if r2.random() < 0.6:
                    write(at / a / ".rules", "\n".join(l if plain else ("- " + l if l[1:2] != " " else l) for l in lines).encode())
            for f in ("aa", "ba", "cc", "xa", "a.c"):
                write(at / f)
        source_rules = [w.replace(str(one), str(two)) for w in rules]
        got = bed.send(client, ["-r", "--delete", *rules], [f"{source}/"], one, ok=None)
        want = bed.send(client, ["-r", "--delete", *source_rules], [f"{source}/"], two, ok=None, reference=True)
        a, b = (tree(p, times=False, modes=False) for p in (one, two))
        ruled = {os.fsencode(p.name) for p in two.iterdir() if (p / ".rules").exists()}
        unknown = b"Unknown filter rule" in want.stderr or b"invalid modifier in filter rule" in want.stderr
        if unknown and got.returncode and not any(p.split(b"/")[1] in ruled for p in set(b) - set(a)):
            # rsync ends at such a rule in a file; here the deleting does, with that folder and all others that have one whole.
            remove(top)
            continue
        if a != b or got.returncode != want.returncode:
            wrong.append(f"seed {seed} {rules} {lines if any('.rules' in w for w in rules) else ''}\n  kept here only {sorted(set(a) - set(b))[:6]}\n"
                         f"  kept by rsync only {sorted(set(b) - set(a))[:6]}\n  {got.returncode} {got.stderr.decode()[:300]} / {want.returncode} {want.stderr.decode()[:300]}")
        remove(top)
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n".join(wrong[:14]))


def pick_download_options(r, client):
    o = pick_options(r, None)
    for name, chance in (("-H", 0.2), ("-L", 0.12), ("-k", 0.08), ("-x", 0.05), ("-S", 0.05), ("-b", 0.05), ("-B", 0.15), ("--fuzzy", 0.05),
                         ("--safe-links", 0.05), ("--no-r", 0.05), ("--stats", 0.05), ("--checksum-seed=7", 0.05), ("-q", 0.03)):
        if r.random() < chance:
            o.append(f"-B{r.choice([700, 1000, 2048, 5001, 70_000])}" if name == "-B" else name)
    if "--no-r" in o:
        o = [w for w in o if not w.startswith("--delete")]
        o.append(r.choice(["-d", "-l"]))
    if any(w.startswith("--delete") for w in o):
        o = [w for w in o if w != "-x"]
        if client == "/usr/bin/rsync":
            # It sends the sender rules that are the receiver's alone (`P *~`), and rsync's sender obeys them.
            o = [w for w in o if w != "-b" and not w.startswith(("--filter=P", "--filter=R"))]
    return o


def link_groups(folder):
    """Which names are one file."""
    groups = {}
    for at, _, files in os.walk(os.fsencode(folder)):
        for f in files:
            s = os.lstat(at + b"/" + f)
            if s.st_nlink > 1:
                groups.setdefault(s.st_ino, []).append((at + b"/" + f)[len(os.fsencode(folder)):])
    return sorted(sorted(g) for g in groups.values())


@check
def random_downloads(bed, args):
    """The client is the same both times: what it has afterwards and what it says must be too."""
    wrong = []
    for client in bed.clients:
        for seed in [args.at] if args.at else range(args.seed * 1000, args.seed * 1000 + args.rounds):
            r = random.Random(seed)
            top = bed.folder("r")
            source, one, two = top / "source", top / "one", top / "two"
            source.mkdir()
            make_tree(r, source)
            files = [Path(at) / f for at, _, names in os.walk(source) for f in names if os.access(at, os.W_OK)]
            for i, f in enumerate(r.sample(files, min(len(files), r.choice([0, 0, 1, 3])))):
                if len(os.fsencode(f.name)) < 200:
                    os.link(f, source / f"link{i}", follow_symlinks=False)
            os.utime(source, (1, 1_500_000_005))
            options = pick_download_options(r, client)
            if r.random() < 0.85:
                run(["cp", "-pPR", str(source), str(one)])
                change_tree(r, one)
            else:
                one.mkdir()
            # The same with its times; `cp` does not keep a link's everywhere.
            run(["cp", "-pPR", str(one), str(two)])
            for at, folders, names in os.walk(one):
                for p in (Path(at) / f for f in folders + names):
                    if p.is_symlink():
                        os.utime(two / p.relative_to(one), (1, os.lstat(p).st_mtime), follow_symlinks=False)
            some = [source / n for n in ("a", "b", "c", "a.b", "keep", "nothing") if r.random() < 0.6]
            sources = [f"{source}/"] if r.random() < 0.7 or not some else some if r.random() < 0.5 else [source]
            got = bed.get(client, options, sources, one, ok=None)
            if b"back to a folder around it" in got.stderr:
                # -L where a link leads around: rsync goes on until the names are too long.
                remove(top)
                continue
            want = bed.get(client, options, sources, two, ok=None, reference=True)
            what = f"seed {seed}, {client} {' '.join(options)} {[str(s)[len(str(source)) - 6:] for s in sources]}"
            a, b = ((tree(p, times=not {"-r"} & set(options), folder_times="-O" not in options), link_groups(p)) for p in (one, two))
            x, y = (listing(g.stdout.replace(os.fsencode(p), b"T"), options) for g, p in ((got, one), (want, two)))
            volatile = re.compile(r"Total (bytes )?(sent|received)|File list|speedup|Literal data|(Unm|M)atched data")
            x, y = ([l for l in z if not volatile.match(l)] for z in (x, y))
            if client == "/usr/bin/rsync":
                failed = got.returncode and want.returncode
                if {"--inplace", "-u"} <= set(options):
                    # It takes a block that moves by less than its length for a wrong one, whoever sends it, and then does not
                    # ask again, since the file is newer now: only its time is wrong.
                    mine, other = a[0], b[0]
                    for n in set(mine) & set(other):
                        if mine[n] != other[n] and (*mine[n][:2], *mine[n][3:]) == (*other[n][:2], *other[n][3:]):
                            mine[n] = other[n]
                if failed and (b"rsync_downloader: openat" in got.stderr or got.returncode in (12, 255)):
                    remove(top)
                    continue
                if failed and b"no such file or folder" in got.stderr and any(o.startswith("--delete") for o in options):
                    # It deletes nothing after an error that it hears of; rsync does not tell it of this one.
                    remove(top)
                    continue
                if "--inplace" in options:
                    # Which files have to be sent twice differs.
                    x, y = ([l for l in z if not l.startswith(">f")] for z in (x, y))
            if a != b or got.returncode != want.returncode or (x != y and not args.loose):
                wrong.append(f"{what}\n{differences(a[0], b[0])}\n{a[1] if a[1] != b[1] else ''} {b[1] if a[1] != b[1] else ''}\n"
                             f"ceessh only: {[l for l in x if l not in y]}\nrsync only: {[l for l in y if l not in x]}\n"
                             f"ceessh {got.returncode} {got.stderr.decode()}\nrsync {want.returncode} {want.stderr.decode()}\nin {top}")
                continue
            remove(top)
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n\n".join(wrong[:8]))


@check
def random_download_rules(bed, args):
    """What is sent of one folder, and deleted, under rules of every form."""
    wrong = []
    for seed in [args.at] if args.at else range(args.seed * 1000, args.seed * 1000 + args.rounds * 2):
        r = random.Random(seed)
        client = r.choice(bed.clients)
        top = bed.folder("p")
        source, one, two = top / "source", top / "one", top / "two"
        rules = []
        for _ in range(r.randint(1, 4)):
            kind = r.choice(["-", "-", "-", "+", "P", "R", "H", "S", "-!", "-r", "-s", "-p", "+p", "-/"])
            rules.append(f"--filter={kind} {str(source) + '/' if '/' in kind else ''}{random_pattern(r)}")
        if r.random() < 0.4:
            rules.append("--filter=" + r.choice([": .rules", ":- .rules", ":n .rules", ":e .rules", ":+ .rules", ":w- .rules", ":s- .rules", ":r- .rules"]))
        if r.random() < 0.4:
            rules.append(r.choice(["--delete-excluded", "--delete", "--delete-after"]))
        lines = [r.choice(["", "- ", "P ", "+ ", "H "]) + random_pattern(r) for _ in range(3)]
        if client == "/usr/bin/rsync" and any(w.startswith(("--filter=P", "--filter=R", "--filter=-r", "--filter=:")) for w in rules):
            # See above.
            client = bed.reference
        plain = [w for w in rules if "+ ." in w or "- ." in w]
        for at, seeded in ((source, seed), (one, seed + 1), (two, seed + 1)):
            at.mkdir()
            r2 = random.Random(seeded)
            for a in ("a", "b", "ab", "c", "x.c", "*"):
                for b in ("a", "bc", "c", "abc"):
                    for c in ("a", "b", "cx"):
                        if r2.random() < 0.7:
                            write(at / a / b / c)
                if r2.random() < 0.7:
                    write(at / a / "x")
                if r2.random() < 0.6:
                    write(at / a / ".rules", "\n".join(l if plain else ("- " + l if l[1:2] != " " else l) for l in lines).encode())
            for f in ("aa", "ba", "cc", "xa", "a.c"):
                write(at / f)
        sources = r.choice([[f"{source}/"], [source], [source / "a", f"{source}/b/"], [source / "ab", source / "aa"]][:3 if client == bed.reference else 2])
        got = bed.get(client, ["-r", *rules], sources, one, ok=None)
        want = bed.get(client, ["-r", *rules], sources, two, ok=None, reference=True)
        a, b = (tree(p, times=False, modes=False) for p in (one, two))
        if a != b or got.returncode != want.returncode:
            wrong.append(f"seed {seed} {client} {rules} {[str(s)[len(str(source)):] for s in sources]} {lines if any('.rules' in w for w in rules) else ''}\n"
                         f"  here only {sorted(set(a) - set(b))[:6]}\n  with rsync only {sorted(set(b) - set(a))[:6]}\n"
                         f"  {got.returncode} {got.stderr.decode()[:300]} / {want.returncode} {want.stderr.decode()[:300]}")
        remove(top)
    if wrong:
        raise AssertionError(f"{len(wrong)} differ\n" + "\n".join(wrong[:14]))


class Raw:
    """A client whose every byte is chosen here."""

    def __init__(self, bed, options, target, version=29, own=False, command="rsync --server", key="key"):
        # `own`: a connection for this one alone, which then ends with it.
        self.p = subprocess.Popen([*bed.ssh(key), "-o", "ControlPath=" + ("none" if own or key != "key" else f"{bed.mux}/m"), "x", f"{command} {options} . {target}"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.data, self.messages = b"", []
        self.send(struct.pack("<i", version))
        head = self.p.stdout.read(8 if version >= 29 else 4)
        self.version = struct.unpack("<i", head[:4])[0]
        self.seed = head[4:8]

    def send(self, *parts):
        for b in parts:
            self.p.stdin.write(struct.pack("<i", b) if isinstance(b, int) else b)
        self.p.stdin.flush()

    @staticmethod
    def entry(name, data=b"", mode=0o100644, when=1_600_000_000, link=None, flags=0):
        name = os.fsencode(name)
        out = struct.pack("<H", 0x44 | flags) + struct.pack("<i", len(name)) + name + struct.pack("<iIi", len(data), when, mode)
        return out + (struct.pack("<i", len(link)) + link if link is not None else b"")

    def frame(self):
        head = self.p.stdout.read(4)
        if len(head) < 4:
            return False
        n = struct.unpack("<I", head)[0]
        body = self.p.stdout.read(n & 0xFFFFFF)
        if n >> 24 == 7:
            self.data += body
        else:
            self.messages.append(((n >> 24) - 7, body))
        return True

    def take(self, n):
        while len(self.data) < n:
            if not self.frame():
                raise AssertionError(f"the server ended: {self.messages} {self.p.stderr.read()}")
        got, self.data = self.data[:n], self.data[n:]
        return got

    def asked(self):
        """The next file that is asked for: its number, and its blocks' head. Changed folders and links go by."""
        while True:
            i = struct.unpack("<i", self.take(4))[0]
            if i == -1:
                return -1, None
            flags = struct.unpack("<H", self.take(2))[0]
            if flags & 0x8000:
                head = struct.unpack("<4i", self.take(16))
                self.take(head[0] * (4 + head[2]))
                return i, head

    def answer(self, i, head, tokens, whole):
        self.send(struct.pack("<iH4i", i, 0x8000, *head), tokens, hashlib.new("md4", self.seed + whole).digest() if whole is not None else b"\0" * 16)

    def end(self, cut=False):
        """What it ends with, and all it said."""
        try:
            if cut:
                self.p.stdin.close()
            while self.frame():
                pass
            if not cut:
                self.p.stdin.close()
        except OSError:
            pass
        self.p.wait(20)
        return self.p.returncode, b"".join(m for _, m in self.messages) + self.p.stderr.read()


def md4_works():
    try:
        hashlib.new("md4", b"")
    except ValueError:
        # OpenSSL 3 has put it away: do without it.
        table = [(0, 0, [3, 7, 11, 19]), (0x5A827999, 1, [3, 5, 9, 13]), (0x6ED9EBA1, 2, [3, 9, 11, 15])]

        class Md4:
            def __init__(self, data):
                self.data = data

            def digest(self):
                m, s = self.data + b"\x80", [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
                m += b"\0" * ((56 - len(m)) % 64) + struct.pack("<Q", len(self.data) * 8)
                for at in range(0, len(m), 64):
                    x, (a, b, c, d) = struct.unpack("<16I", m[at:at + 64]), s
                    for add, kind, turns in table:
                        order = [range(16), [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]][kind]
                        for n, k in enumerate(order):
                            f = [(b & c) | (~b & d), (b & c) | (b & d) | (c & d), b ^ c ^ d][kind]
                            t, r = (a + (f & 0xFFFFFFFF) + x[k] + add) & 0xFFFFFFFF, turns[n % 4]
                            a, d, c, b = d, c, b, ((t << r) | (t >> (32 - r))) & 0xFFFFFFFF
                    s = [(p + q) & 0xFFFFFFFF for p, q in zip(s, (a, b, c, d))]
                return struct.pack("<4I", *s)

        old = hashlib.new
        hashlib.new = lambda name, data=b"": Md4(data) if name == "md4" else old(name, data)


def names_in(folder):
    return sorted(str(p.relative_to(folder)) for p in Path(folder).rglob("*"))


FOLDER = Raw.entry(".", mode=0o040755, flags=1)
END = struct.pack("<Bi", 0, 0)


@check
def plain_raw_client(bed, args):
    """The hostile clients are only worth something if a good one like them gets through."""
    t = bed.folder("t")
    c = Raw(bed, "-rtp", t)
    same(c.version, 29)
    data = b"hello" * 1000
    c.send(FOLDER, Raw.entry("b", data), Raw.entry("a/c", b"xyz"), Raw.entry("a", mode=0o040700), END)
    i, head = c.asked()
    same((i, head), (1, (0, 0, 0, 0)))
    c.answer(i, head, struct.pack("<i", 5000) + data + b"\0\0\0\0", data)
    i, head = c.asked()
    same(i, 3)
    c.answer(i, head, struct.pack("<i", 1) + b"x" + struct.pack("<i", 2) + b"yz\0\0\0\0", b"xyz")
    for _ in range(3):
        same(c.asked()[0], -1)
        c.send(-1)
    same(c.asked()[0], -1)
    same(c.end(), (0, b""))
    same(names_in(t), ["a", "a/c", "b"])
    same(((t / "b").read_bytes(), int((t / "b").stat().st_mtime), stat.S_IMODE((t / "a").stat().st_mode)), (data, 1_600_000_000, 0o700))


@check
def names_that_lead_out(bed, args):
    for name in ("../out", "/tmp/out", "a/../../out", "..", "a/..", "a\0b", "", "x" * 5000, "a/" * 2047 + "../x"):
        t = bed.folder("t") / "in"
        t.mkdir()
        c = Raw(bed, "-rtl", t)
        try:
            c.send(FOLDER, Raw.entry(name, b"x"), END)
        except OSError:
            pass
        status, said = c.end()
        same((status, names_in(t.parent)), (12, ["in"]), repr(name[:20]) + repr(said))
    # The name begins as the one before it.
    t = bed.folder("t")
    c = Raw(bed, "-r", t)
    c.send(Raw.entry(".x", b""), struct.pack("<BBB", 0x20, 1, 2) + b"./" + struct.pack("<iIi", 1, 1, 0o100644), END)
    same((c.end()[0], names_in(t)), (12, []))


@check
def links_that_lead_out(bed, args):
    # One the client sends, one that is there, and one that comes while the file does.
    for way in ("sent", "there", "swapped"):
        top = bed.folder("t")
        t, out = top / "in", top / "out"
        t.mkdir()
        out.mkdir()
        write(out / "f", b"old")
        c = Raw(bed, "-rtl", t)
        link = os.fsencode(out)
        if way == "sent":
            c.send(FOLDER, Raw.entry("d", link, 0o120777, link=link), Raw.entry("d/f", b"new"), Raw.entry("d/g", b"new"), END)
        else:
            if way == "there":
                (t / "d").symlink_to(out)
            else:
                (t / "d").mkdir()
            c.send(FOLDER, Raw.entry("d/f", b"new"), Raw.entry("d/g", b"new"), END)
        rounds = 0
        while rounds < 4:
            i, head = c.asked()
            if i == -1:
                rounds += 1
                if rounds < 4:
                    c.send(-1)
                continue
            if way == "swapped" and not (t / "d").is_symlink():
                (t / "d").rmdir()
                (t / "d").symlink_to(out)
            c.answer(i, head, struct.pack("<i", 3) + b"new\0\0\0\0", b"new")
        status, said = c.end()
        same((status, names_in(out), (out / "f").read_bytes()), (23, ["f"], b"old"), way + repr(said))
        assert not [n for n in names_in(t) if "." in n], names_in(t)


@check
def wrong_answers(bed, args):
    """Numbers that are not in the list, blocks that are not there, files that were not asked for."""
    old = b"0123456789" * 200
    for name, make in {
        "a number past the end": lambda c, i, h: c.send(struct.pack("<iH", 9, 0x8000) + bytes(16)),
        "a negative number": lambda c, i, h: c.send(struct.pack("<iH", -5, 0x8000) + bytes(16)),
        "another file": lambda c, i, h: c.send(struct.pack("<iH", 0, 0x8000) + bytes(16)),
        "other blocks": lambda c, i, h: c.send(struct.pack("<iH4i", i, 0x8000, h[0] + 5, *h[1:])),
        "a block too far": lambda c, i, h: c.send(struct.pack("<iH4i", i, 0x8000, *h), -4),
        "the last block of all": lambda c, i, h: c.send(struct.pack("<iH4i", i, 0x8000, *h), -0x80000000),
        "a basis": lambda c, i, h: c.send(struct.pack("<iHB", i, 0x8800, 1) + bytes(16)),
        "a round too many": lambda c, i, h: c.send(-1, -1, -1, -1, -1),
        "the file twice": lambda c, i, h: [c.answer(i, h, b"\0\0\0\0", b"") for _ in range(2)],
    }.items():
        t = bed.folder("t")
        write(t / "f", old, when=5)
        c = Raw(bed, "-rt", t)
        c.send(FOLDER, Raw.entry("f", b"x" * 1500), END)
        i, head = c.asked()
        same((i, head[0]), (1, 3))
        try:
            make(c, i, head)
        except OSError:
            pass
        status, said = c.end()
        same((status, names_in(t)), (12, ["f"]), name + repr(said))
        if name != "the file twice":
            same((t / "f").read_bytes(), old, name)


@check
def wrong_digests(bed, args):
    for option in ("-rt", "-rtW", "-rt --inplace"):
        for times in (1, 2):
            t = bed.folder("t")
            write(t / "f", b"old" * 700, when=5)
            c = Raw(bed, option, t)
            c.send(FOLDER, Raw.entry("e", b"g"), Raw.entry("f", b"new"), END)
            # The wrong one is the last: what comes after must wait for all of it.
            answers = []
            rounds = 0
            while rounds < 4:
                i, head = c.asked()
                if i == -1:
                    rounds += 1
                    if rounds < 4:
                        c.send(-1)
                    continue
                answers.append(i)
                good = i == 1 or answers.count(2) > times
                if i == 2 and answers.count(2) == 2:
                    same(head[2], 16 if option == "-rt" else 0, "the second time with whole checksums")
                # Slowly, so that the server has long decided what comes next.
                data = b"new" if i == 2 else b"g"
                c.send(struct.pack("<iH4i", i, 0x8000, *head))
                time.sleep(0.05)
                c.send(len(data), data, 0, hashlib.new("md4", c.seed + data).digest() if good else bytes(16))
            status, said = c.end()
            same(answers.count(2), 2, option)
            same((status, (t / "e").read_bytes(), names_in(t)), (0 if times == 1 else 23, b"g", ["e", "f"]), option + repr(said))
            if times == 1:
                same((t / "f").read_bytes(), b"new")
            elif "inplace" not in option:
                same((t / "f").read_bytes(), b"old" * 700)
                assert b"wrong" in said, said


@check
def a_file_that_does_not_come(bed, args):
    """The client could not open it: it ends the round without it, and nothing here changes."""
    t = bed.folder("t")
    write(t / "f", b"old", when=5)
    c = Raw(bed, "-rt", t)
    c.send(FOLDER, Raw.entry("f", b"new!"), END)
    c.asked()
    for _ in range(3):
        same(c.asked()[0], -1)
        c.send(-1)
    same((c.end()[0], (t / "f").read_bytes()), (0, b"old"))


@check
def broken_connections(bed, args):
    piece = b"n" * 40_000
    for option, old, left in (("", None, None), ("", b"old", b"old"), ("--partial", None, piece), ("--partial", b"old", piece),
                              ("--partial", b"o" * 50_000, b"o" * 50_000)):
        t = bed.folder("t")
        (t / "d").mkdir()
        if old is not None:
            write(t / "d/f", old, when=5)
        c = Raw(bed, f"-rtpW {option}", t)
        c.send(FOLDER, Raw.entry("d", mode=0o040555), Raw.entry("d/f", bytes(60_000)), END)
        i, head = c.asked()
        c.send(struct.pack("<iH4i", i, 0x8000, *head), 60_000, piece)
        time.sleep(0.1)
        same(c.end(cut=True)[0], 12)
        f = t / "d/f"
        same((names_in(t), f.read_bytes() if f.exists() else None), (["d", "d/f"] if left else ["d"], left), option)
        same(stat.S_IMODE((t / "d").stat().st_mode), 0o555, "the folder's permissions")
        if left == piece:
            same(int(f.stat().st_mtime), 0, "a time that no next run takes for the whole file")
        (t / "d").chmod(0o755)


@check
def lists_without_end(bed, args):
    """Rules, users and files that would fill the memory."""
    same_name = struct.pack("<BBBiIi", 0x20, 1, 0, 0, 1, 0o100644)
    for what, options, data in (
        ("too many filter rules", "-r --delete", (struct.pack("<i", 8002) + b"- " + b"x" * 8000) * 200),
        ("too many users", "-ro", Raw.entry(".", mode=0o040755, flags=1) + bytes(5) + struct.pack("<iB", 5, 4) * 1 + b"none" + (struct.pack("<iB", 7, 4) + b"root") * 200_001),
        ("too many files", "-r", Raw.entry("x") + same_name * 10_000_001),
    ):
        t = bed.folder("t")
        c = Raw(bed, options, t)
        try:
            c.send(data)
        except OSError:
            pass
        status, said = c.end()
        assert status and what.encode() in said and not names_in(t), (what, status, said)


def settled(t, wanted, seconds=8):
    """The server has a moment to put things in order once nobody listens."""
    end = time.time() + seconds
    while names_in(t) != wanted and time.time() < end:
        time.sleep(0.05)
    time.sleep(0.2)
    return names_in(t)


@check
def lost_connections(bed, args):
    """The whole connection goes, and not only the client's input."""
    piece = b"n" * 40_000
    for how in (signal.SIGKILL, signal.SIGTERM):
        for option, old, left in (("", None, None), ("", b"old", b"old"), ("--partial", None, piece), ("--partial", b"old", piece)):
            t = bed.folder("t")
            (t / "d").mkdir()
            if old:
                write(t / "d/f", old, when=5)
            c = Raw(bed, f"-rtpW {option}", t, own=True)
            c.send(FOLDER, Raw.entry("d", mode=0o040555), Raw.entry("d/f", bytes(60_000)), END)
            i, head = c.asked()
            c.send(struct.pack("<iH4i", i, 0x8000, *head), 60_000, piece)
            time.sleep(0.2)
            c.p.send_signal(how)
            c.p.wait()
            same(settled(t, ["d", "d/f"] if left else ["d"]), ["d", "d/f"] if left else ["d"], f"{how.name} {option}")
            if left:
                same((t / "d/f").read_bytes() == left, True, f"{how.name} {option}: what is left")
            same(stat.S_IMODE((t / "d").stat().st_mode), 0o555, "the folder's permissions")
            (t / "d").chmod(0o755)


@check
def the_run_after_a_broken_one(bed, args):
    """What a broken upload leaves, the next one puts right: the bytes and the permissions."""
    data = data_of(random.Random(9), 300_000)
    for when in (1_600_000_000, 0):
        s = bed.folder("s")
        write(s / "f", data, mode=0o755, when=when)
        for option in ("--partial", "--inplace", "--partial -u", "--inplace -u"):
            for client in bed.clients:
                t = bed.folder("t")
                write(t / "f", b"o" * 300_000 if "inplace" in option else b"old", mode=0o755, when=-10 if when == 0 else 5)
                c = Raw(bed, f"-rtW {option}", t)
                c.send(FOLDER, Raw.entry("f", data, mode=0o100755, when=when), END)
                i, head = c.asked()
                c.send(struct.pack("<iH4i", i, 0x8000, *head), 300_000, data[:100_000])
                time.sleep(0.1)
                c.end(cut=True)
                what = f"{client} {option} {when}"
                assert (t / "f").read_bytes() != data
                bed.send(client, ["-rt", *option.split()], [f"{s}/"], t)
                same((t / "f").read_bytes() == data, True, what)
                same((oct(stat.S_IMODE((t / "f").stat().st_mode)), int((t / "f").stat().st_mtime)), ("0o755", when), what)


@check
def files_put_in_the_way(bed, args):
    """Someone else who may write in the target changes files there while they are sent."""
    for option in ("-rt", "-rtp"):
        t, secret = bed.folder("t"), write(bed.folder("v") / "secret", b"secret", mode=0o600)
        c = Raw(bed, option, t)
        c.send(FOLDER, Raw.entry("f", b"hello", mode=0o100666), END)
        i, head = c.asked()
        c.send(struct.pack("<iH4i", i, 0x8000, *head))
        end = time.time() + 5
        while not names_in(t) and time.time() < end:
            time.sleep(0.02)
        (coming,) = t.iterdir()
        coming.unlink()
        os.link(secret, coming)
        c.send(5, b"hello", 0, hashlib.new("md4", c.seed + b"hello").digest())
        for _ in range(3):
            same(c.asked()[0], -1)
            c.send(-1)
        status, said = c.end()
        same((oct(stat.S_IMODE(secret.stat().st_mode)), int(secret.stat().st_mtime), secret.read_bytes()), ("0o600", 1_600_000_000, b"secret"))
        same(status, 23, repr(said))
    # A pipe, which nobody writes to.
    for option in ("-rt", "-rtc", "-rt --inplace"):
        t = bed.folder("t")
        write(t / "f", b"o" * 5000, when=5)
        c = Raw(bed, option, t)
        extra = hashlib.new("md4", b"hello").digest() if "c" in option.split()[0] else b""
        c.send(FOLDER, Raw.entry("f", b"hello") + extra, END)
        i, head = c.asked()
        (t / "f").unlink()
        os.mkfifo(t / "f")
        c.send(struct.pack("<iH4i", i, 0x8000, *head), 5, b"he")
        time.sleep(0.2)
        try:
            same(c.end(cut=True)[0], 12, option)
        except subprocess.TimeoutExpired:
            c.p.kill()
            raise AssertionError(f"{option}: it waits for a pipe") from None


@check
def folders_with_one_name(bed, args):
    t = bed.folder("t")
    c = Raw(bed, "-r", t)
    begun = time.time()
    c.send(FOLDER, Raw.entry("d", mode=0o040755), struct.pack("<BBi", 0x80 | 0x02 | 0x01, 1, 0).replace(b"\x01\0\0\0\0", b"\x01d\0\0\0\0") * 400_000, END)
    while c.asked()[0] != -1:
        pass
    c.end(cut=True)
    same(names_in(t), ["d"])
    assert time.time() - begun < 20, f"{time.time() - begun:.0f} s"


@check
def versions(bed, args):
    t = bed.folder("t")
    c = Raw(bed, "-r", t, version=28)
    same(c.version, 29)
    status, said = c.end()
    assert status == 2 and b"too old" in said, (status, said)
    c = Raw(bed, "-r", t, version=0x20485353)
    status, said = c.end()
    assert status == 2 and b"does not speak" in said, (status, said)
    c = Raw(bed, "-r", t, version=32)
    c.send(FOLDER, Raw.entry("f", b""), END)
    same(c.asked()[0], 1)
    c.end(cut=True)


@check
def damaged_streams(bed, args):
    """A good client's bytes with changes: the server ends in some way it has chosen, and only touches its target."""
    r = random.Random(args.seed)
    big = data_of(r, 30_000)
    for n in range(args.rounds * 5):
        top = bed.folder("t")
        t = top / "in"
        t.mkdir()
        write(t / "old", big[:20_000], when=5)
        write(t / "keep/x", b"x")
        options = r.choice(["-rtpl --delete", "-rtl", "-rtlz --delete-after", "-rtlc", "-logDtpr --inplace", "-rn --delete"])
        c = Raw(bed, options, t)
        rules = b"".join(struct.pack("<i", len(x)) + x for x in (b"- keep", b"P *.o", b": .rules")) + bytes(4) if "delete" in options else b""
        extra = b"\1\0\0\0\2\0\0\0" if "o" in options.split()[0] else b""
        digest = (lambda d: hashlib.new("md4", d).digest()) if "c" in options.split()[0] else (lambda d: b"")
        ids = bytes(8) if extra else b""
        body = (FOLDER + extra + Raw.entry("old", big) + extra + digest(big) + Raw.entry("l", b"abc", 0o120777) + extra + b"\3\0\0\0abc"
                + Raw.entry("d", mode=0o040755) + extra + Raw.entry("d/new", b"new") + extra + digest(b"new"))
        stream = bytearray(rules + body + b"\0" + ids + bytes(4))
        for i, head, tokens in ((2, (29, 700, 2, 400), struct.pack("<i", -1) * 3 + struct.pack("<i", 4000) + big[:4000]), (4, (0, 0, 0, 0), b"\3\0\0\0new")):
            stream += struct.pack("<iH4i", i, 0x8000, *head) + tokens + bytes(4) + bytes(16)
        stream += b"\xff" * 12
        for _ in range(r.randint(0, 4)):
            k = r.randrange(len(stream) if r.random() < 0.3 else min(400, len(stream)))
            what = r.random()
            if what < 0.5:
                stream[k] = r.choice([0, 1, 0xFF, 0x7F, 0x80, r.randrange(256)])
            elif what < 0.7:
                stream[k:k + 4] = r.choice([b"\xff\xff\xff\x7f", b"\xff\xff\xff\xff", b"\0\0\0\x80", bytes(4)])
            elif what < 0.85:
                del stream[k:k + r.randint(1, 30)]
            else:
                stream[k:k] = r.randbytes(r.randint(1, 30))
        try:
            c.send(bytes(stream))
        except OSError:
            pass
        status, said = c.end(cut=True)
        if status not in (0, 1, 3, 11, 12, 23) or b"panic" in said or names_in(top)[0] != "in" or [p for p in os.listdir(top) if p != "in"]:
            raise AssertionError(f"round {n}: {options}, status {status}, {said!r}, in {top}")
        remove(top)


@check
def targets(bed, args):
    """Every way to say where the files go, beside a real rsync."""
    for client in bed.clients:
        for options, sources, target in (
            ("-a", ["s/"], "new"), ("-a", ["s"], "new"), ("-a", ["s/"], "new/"), ("-a", ["f"], "new"), ("-a", ["f"], "new/"), ("-a", ["f", "g"], "new"),
            ("-a", ["f"], "there"), ("-a", ["f"], "file"), ("-a", ["f", "g"], "file"), ("-a", ["s/"], "file"), ("-a", ["f"], "file/"), ("-a", ["s/"], "link"),
            ("-a", ["f"], "filelink"), ("-a", ["f"], "a/b/new"), ("-a", ["s/"], "a/b/new"), ("-a", ["empty"], "new"), ("-a", ["empty/"], "new"), ("-a", ["empty"], "new/"), ("-a", ["empty"], "file"),
            ("-a --delete-after", ["empty"], "new"), ("-a", ["empty"], "there"),
            ("-ai", ["s/"], "new"), ("-an", ["s/"], "new"), ("-an", ["f"], "new"), ("-a", ["f"], "dangling"), ("-a", ["s/"], "there/../there/x"),
            ("-a", ["gone", "f"], "there"), ("-ai --delete", ["s/", "gone"], "there"), ("-ai --delete --ignore-errors", ["s/", "gone"], "there"),
            ("-a --mkpath", ["f"], "a/b/new"), ("-a --mkpath", ["s/"], "a/b/new"), ("-a --mkpath", ["f"], "a/b/new/"),
        ):
            if "--mkpath" in options and client == "/usr/bin/rsync":
                continue
            top = bed.folder("t")
            for n in ("f", "g", "s/x", "s/y/z"):
                write(top / n, n.encode())
            (top / "empty").mkdir()
            ends = []
            for side in ("one", "two"):
                at = top / side
                for n in ("there/old", "file"):
                    write(at / n, b"old")
                (at / "link").symlink_to("there")
                (at / "filelink").symlink_to("file")
                (at / "dangling").symlink_to("nothing")
                for n in ("link", "filelink", "dangling"):
                    os.utime(at / n, (1, 1), follow_symlinks=False)
                r = bed.send(client, options.split(), [str(top / s) for s in sources], f"{at}/{target}", ok=None, reference=side == "two")
                ends.append((r, tree(at, folder_times=False)))
            (a, x), (b, y) = ends
            what = f"{client} {options} {sources} {target}"
            if x != y or (a.returncode == 0) != (b.returncode == 0):
                raise AssertionError(f"{what}\n{differences(x, y)}\n{a.returncode} {a.stderr.decode()}\n{b.returncode} {b.stderr.decode()}")
            assert a.returncode in (0, 3, 11, 12, 23), (what, a.returncode, a.stderr, b.returncode, b.stderr)
    home = Path.home()
    name = f"rsync_check_{os.getpid()}"
    try:
        for target in (name, f"./{name}", f"~/{name}", f"~{getpass.getuser()}/{name}"):
            write(bed.dir / "one file", target.encode())
            bed.send(bed.clients[0], ["-a"], [bed.dir / "one file"], target)
            same((home / name).read_bytes(), target.encode())
            (home / name).unlink()
    finally:
        (home / name).unlink(missing_ok=True)


@check
def errors_while_files_come(bed, args):
    """What goes wrong is told, and the rest arrives, also with a client that stops to listen."""
    if sys.platform != "darwin":
        raise Skip("needs macOS's chflags")
    s, t = bed.folder("s"), bed.folder("t")
    r = random.Random(3)
    for n in range(40):
        write(s / f"f{n:02}", r.randbytes(300_000))
    locked = [t / f"f{n:02}" for n in (0, 20, 39)]
    for client in bed.clients:
        for p in t.iterdir():
            remove(p) if p not in locked else run(["chflags", "nouchg", str(p)])
        for p in locked:
            write(p, b"old")
            run(["chflags", "uchg", str(p)])
        try:
            got = bed.send(client, ["-a"], [f"{s}/"], t, ok=None)
        finally:
            for p in locked:
                run(["chflags", "nouchg", str(p)])
        same(got.returncode, 23, client)
        same(got.stderr.count(b"ceessh: cannot replace"), 3, got.stderr)
        same(sorted(p.name for p in t.iterdir() if p.read_bytes() == (s / p.name).read_bytes()),
             sorted(p.name for p in s.iterdir() if t / p.name not in locked))


@check
def names_with_blanks(bed, args):
    write(bed.dir / "src/x", b"x")
    for client in bed.clients:
        for name in ("a b", "it's", 'q"q', "do$l", "b\\c", "st*r", "a;b", "[x]", "~t", "(p)", "ä"):
            t = bed.folder("t")
            r = bed.send(client, ["-a"], [f"{bed.dir}/src/"], f"{t}/{name}", ok=None)
            if client != "/usr/bin/rsync" and name != "st*r":
                same((r.returncode, names_in(t)), (0, sorted([name, f"{name}/x"])), client + repr(r.stderr))
            else:
                # macOS's client does not quote; whatever comes of it, no other name is made up from what a shell would have done.
                if r.returncode == 0:
                    same(len(os.listdir(t)), 1, name)
                else:
                    assert b"ceessh: " in r.stderr and not os.listdir(t), (name, r.stderr, os.listdir(t))


@check
def refused_options(bed, args):
    client = bed.reference
    write(bed.dir / "src/x", b"x")
    for option in ("-H", "-A", "-X", "-S", "-R", "-b", "-m", "-K", "--append", "--partial-dir=.p", "--temp-dir=/tmp", "--delay-updates", "--safe-links",
                   "--max-size=3", "--link-dest=/tmp", "--compare-dest=/tmp", "--chown=1:1", "-x --delete", "--fake-super", "-d"):
        t = bed.folder("t")
        write(t / "old", b"old")
        r = bed.send(client, ["-d" if option == "-d" else "-r", *option.split()], [f"{bed.dir}/src/"], t, ok=None)
        # Some are the client's to do alone; the rest the server names, and changes nothing.
        if r.returncode:
            assert names_in(t) == ["old"], (option, names_in(t))
            assert b"not supported" in r.stderr or b"protocol" in r.stderr, (option, r.stderr)
        elif option in ("-H", "-S", "-R", "-b", "-x --delete", "--append", "--delay-updates", "--link-dest=/tmp"):
            raise AssertionError(f"{option} was taken")


@check
def what_is_not_caught(bed, args):
    """A forced command stays what it is, for a download too, and a terminal or another rsync are the shell's."""
    r = bed.send(bed.clients[0], ["-a"], [bed.dir / "key.pub"], bed.dir / "never", ok=None, key="forced")
    assert not (bed.dir / "never").exists() and r.returncode, r
    r = run([*bed.ssh(), "x", "rsync --server --daemon --nothing"], ok=None)
    assert b"ceessh" not in r.stderr, r.stderr
    r = run([*bed.ssh("forced"), "x", "rsync --server -r . /nowhere"])
    same(r.stdout, b"forced: rsync --server -r . /nowhere\n")
    r = bed.get(bed.clients[0], ["-a"], [bed.dir / "key.pub"], bed.dir / "never", ok=None, key="forced")
    assert not (bed.dir / "never").exists() and r.returncode, r
    t = bed.folder("t")
    write(bed.dir / "src/x", b"x")
    run([bed.clients[0], "-a", "-e", bed.shell(), f"--rsync-path={bed.reference}", f"x:{bed.dir}/src/", str(t)])
    same(names_in(t), ["x"])
    run([bed.clients[0], "-a", "-e", bed.shell(), f"--rsync-path={bed.reference}", f"{bed.dir}/src/", f"x:{t}/y"])
    same(names_in(t), ["x", "y", "y/x"])


@check
def names_that_differ_in_case(bed, args):
    t = bed.folder("t")
    write(t / "probe", b"")
    if not (t / "PROBE").exists():
        raise Skip("this disk tells them apart")
    (t / "probe").unlink()
    s = bed.folder("s")
    write(s / "readme", b"new")
    write(s / "Folder/x", b"x")
    for option in ("--delete-before", "--delete-after", "--delete-delay"):
        for client in bed.clients:
            t = bed.folder("t")
            write(t / "README", b"old", when=5)
            write(t / "folder/x", b"x", when=5)
            write(t / "gone", b"")
            bed.send(client, ["-a", option], [f"{s}/"], t)
            same((sorted(n.lower() for n in names_in(t)), (t / "readme").read_bytes()), (["folder", "folder/x", "readme"], b"new"), option)


@check
def a_small_change_in_a_big_file(bed, args):
    r = random.Random(5)
    s, t = bed.folder("s"), bed.folder("t")
    data = bytearray(r.randbytes(200_000_000))
    write(t / "f", bytes(data), when=5)
    data[100_000_000:100_000_010] = b"different."
    del data[150_000_000:150_000_100]
    write(s / "f", bytes(data))
    for client in bed.clients:
        for z in ([], ["-z"]):
            u = bed.folder("t")
            os.link(t / "f", u / "f")
            begun = time.time()
            o = bed.send(client, ["-a", "--stats", *z], [f"{s}/"], u).stdout.decode()
            sent = int(re.search(r"(?:Total bytes sent|Unmatched data): ([\d,]+)", o)[1].replace(",", ""))
            assert sent < 400_000, o
            same((u / "f").read_bytes() == data, True)
            same((t / "f").stat().st_size, 200_000_000, "the other name of the old file")
            print(f"         {client} {' '.join(z)} 200 MB: {sent} bytes sent, {time.time() - begun:.1f} s")


class RawGet(Raw):
    """A client that downloads."""

    def __init__(self, bed, options, sources, rules=(), **kw):
        super().__init__(bed, options, sources, command="rsync --server --sender", **kw)
        for rule in rules:
            self.send(len(rule), rule)
        self.send(0)

    def entries(self):
        """The list, for `-r` with nothing else: the names, with whether each is a folder."""
        out, last, mode = [], b"", 0
        while True:
            flags = self.take(1)[0]
            if flags == 0:
                return out, struct.unpack("<i", self.take(4))[0]
            if flags & 4:
                flags |= self.take(1)[0] << 8
            keep = self.take(1)[0] if flags & 0x20 else 0
            n = struct.unpack("<i", self.take(4))[0] if flags & 0x40 else self.take(1)[0]
            last = last[:keep] + self.take(n)
            if struct.unpack("<i", self.take(4))[0] == -1:
                self.take(8)
            if not flags & 0x80:
                self.take(4)
            if not flags & 0x02:
                mode = struct.unpack("<I", self.take(4))[0]
            out.append((last.decode(), stat.S_ISDIR(mode)))

    def ask(self, i, flags=0x8000, head=(0, 0, 0, 0), blocks=b""):
        self.send(struct.pack("<iH4i", i, flags, *head), blocks)

    def answered(self, i, head=(0, 0, 0, 0)):
        """A file's tokens, and whether its digest is right for them, with `old` for the blocks."""
        same(struct.unpack("<iH4i", self.take(22)), (i, 0x8000, *head))
        tokens = []
        while True:
            n = struct.unpack("<i", self.take(4))[0]
            if n == 0:
                return tokens, self.take(16)
            tokens.append(self.take(n) if n > 0 else n)


@check
def plain_raw_download(bed, args):
    s = bed.folder("s")
    write(s / "b", b"hello" * 1000)
    write(s / "a/c", b"0123456789" * 200)
    c = RawGet(bed, "-r", f"{s}/")
    same(c.entries(), ([(".", True), ("b", False), ("a", True), ("a/c", False)], 0))
    # Only told; then as a whole; then with blocks.
    c.send(struct.pack("<iH", 2, 0x2000))
    same(c.take(6), struct.pack("<iH", 2, 0x2000))
    c.ask(1)
    same(c.answered(1), ([b"hello" * 1000], hashlib.new("md4", c.seed + b"hello" * 1000).digest()))
    old = b"0123456789" * 200
    blocks = [old[:700], old[700:1400], old[1400:]]

    def weak(b):
        low = high = 0
        for x in b:
            low += x
            high += low
        return struct.pack("<HH", low & 0xFFFF, high & 0xFFFF)
    c.ask(3, head=(3, 700, 2, 600), blocks=b"".join(weak(b) + hashlib.new("md4", b + c.seed).digest()[:2] for b in blocks))
    same(c.answered(3, (3, 700, 2, 600)), ([-1, -2, -3], hashlib.new("md4", c.seed + old).digest()))
    for _ in range(3):
        c.send(-1)
        same(c.take(4), b"\xff" * 4)
    same(struct.unpack("<5i", c.take(20))[2:], (7000, 0, 0))
    c.send(-1)
    same(c.end(), (0, b""))


@check
def wrong_requests(bed, args):
    s = bed.folder("s")
    write(s / "a", b"hello" * 1000)
    (s / "d").mkdir()
    for name, make in {
        "a number past the end": lambda c: c.ask(3),
        "a negative number": lambda c: c.ask(-2),
        "a folder": lambda c: c.ask(2),
        "a negative count": lambda c: c.ask(1, head=(-1, 700, 2, 0)),
        "too many blocks": lambda c: c.ask(1, head=(1 << 27, 700, 2, 0)),
        "blocks of no length": lambda c: c.ask(1, head=(5, 0, 2, 0)),
        "blocks of a negative length": lambda c: c.ask(1, head=(5, -700, 2, 0)),
        "a long digest": lambda c: c.ask(1, head=(5, 700, 17, 0)),
        "a short digest": lambda c: c.ask(1, head=(5, 700, 0, 0)),
        "a long last block": lambda c: c.ask(1, head=(5, 700, 2, 700)),
        "a round too many": lambda c: c.send(-1, -1, -1, struct.pack("<iH", 1, 0x8000)),
        "noise": lambda c: c.send(random.Random(4).randbytes(100_000)),
    }.items():
        c = RawGet(bed, "-r", f"{s}/")
        same(c.entries()[0], [(".", True), ("a", False), ("d", True)])
        try:
            make(c)
        except OSError:
            pass
        status, said = c.end()
        assert status == 12 and b"broke the protocol" in said, (name, status, said)
    # A list that is longer than a rule, and rules that never end.
    for rules in ([b"- " + b"x" * 70_000], [b"- " + b"x" * 4000] * 400, [b"nonsense"]):
        try:
            c = RawGet(bed, "-r", f"{s}/", rules)
        except OSError:
            continue
        status, said = c.end()
        assert status in (1, 12) and b"rule" in said, (status, said)


@check
def costly_blocks(bed, args):
    """Blocks that all look like the file's and are not: the search ends, and the file comes."""
    s = bed.folder("s")
    data = bytes(3_000_000)
    write(s / "a", data)
    c = RawGet(bed, "-r", f"{s}/")
    c.entries()
    begun = time.time()
    head = (200_000, 60_000, 16, 0)
    c.ask(1, head=head, blocks=bytes(20) * 200_000)
    tokens, digest = c.answered(1, head)
    same((b"".join(tokens) == data, digest), (True, hashlib.new("md4", c.seed + data).digest()))
    c.p.stdin.close()
    same(c.end(cut=True)[0], 12)
    assert time.time() - begun < 8, time.time() - begun


@check
def downloads_cut_off(bed, args):
    """The client goes at any moment: the server's process does too."""
    s = bed.folder("s")
    write(s / "a", bytes(30_000_000))
    for i in range(400):
        write(s / f"d{i % 7}" / f"file{i}", b"x")
    for wait in (0, 0.005, 0.02, 0.1, 0.3):
        for asked in (False, True):
            c = RawGet(bed, "-r", f"{s}/", own=True)
            if asked:
                c.entries()
                c.ask(1)
            time.sleep(wait)
            c.p.kill()
            c.p.wait()
    end = time.time() + 10
    while True:
        left = run(["ps", "-axo", "pid,ppid,stat,command"]).stdout.decode()
        left = [l for l in left.split("\n") if "rsync --server --sender" in l and str(s) in l]
        if not left:
            break
        assert time.time() < end, left
        time.sleep(0.1)


@check
def the_memory_of_a_download(bed, args):
    """A client that is always slower than the server: what waits for it does not grow."""
    s = bed.folder("s")
    with open(s / "a", "wb") as f:
        f.truncate(300_000_000)
    c = RawGet(bed, "-r", f"{s}/")
    c.entries()
    c.ask(1)
    c.take(22)
    most, got = 0, 0
    while n := struct.unpack("<i", c.take(4))[0]:
        same(c.take(n) == bytes(n), True)
        got += 1
        if got % 500 == 0:
            most = max(most, *map(int, descendants(bed, "rss").values()))
    assert most < 60_000, f"{most} KB"
    c.end(cut=True)


@check
def links_put_in_the_way_of_downloads(bed, args):
    """A file or a folder that has become a link since the list was made is not read."""
    for way in ("file", "folder"):
        top = bed.folder("s")
        s = top / "s"
        write(s / "d/f", b"open")
        write(top / "secret/f", b"secret")
        c = RawGet(bed, "-r", f"{s}/")
        same(c.entries()[0], [(".", True), ("d", True), ("d/f", False)])
        if way == "file":
            (s / "d/f").unlink()
            (s / "d/f").symlink_to(top / "secret/f")
        else:
            shutil.rmtree(s / "d")
            (s / "d").symlink_to(top / "secret")
        c.ask(2)
        c.send(-1, -1, -1)
        same(c.take(12), b"\xff" * 12)
        c.take(20)
        c.send(-1)
        status, said = c.end()
        assert status == 23 and b"cannot read" in said and b"secret" not in said, (way, status, said)
    # And a pipe does not hold it up.
    s = bed.folder("s")
    write(s / "f", b"x")
    c = RawGet(bed, "-r", f"{s}/")
    c.entries()
    (s / "f").unlink()
    os.mkfifo(s / "f")
    c.ask(1)
    c.send(-1, -1, -1)
    same(c.take(12), b"\xff" * 12)
    c.take(20)
    c.send(-1)
    same(c.end()[0], 23)


@check
def files_that_change_while_they_come(bed, args):
    s = bed.folder("s")
    data = random.Random(1).randbytes(12_000_000)
    for what in ("shorter", "longer", "gone"):
        write(s / "f", data)
        c = RawGet(bed, "-r", f"{s}/")
        c.entries()
        c.ask(1)
        same(struct.unpack("<iH4i", c.take(22))[0], 1)
        if what == "shorter":
            os.truncate(s / "f", 6_000_000)
        elif what == "longer":
            with open(s / "f", "ab") as f:
                f.write(b"more" * 100)
        else:
            (s / "f").unlink()
        parts = []
        while n := struct.unpack("<i", c.take(4))[0]:
            parts.append(c.take(n))
        got = b"".join(parts)
        # Whatever came, the digest is that of it.
        same(c.take(16), hashlib.new("md4", c.seed + got).digest(), what)
        same((len(got) == 6_000_000, got == data[:len(got)]) if what == "shorter" else got == data, (True, True) if what == "shorter" else True, what)
        c.end(cut=True)


@check
def files_that_go_before_they_are_asked_for(bed, args):
    s = bed.folder("s")
    for n in ("a", "b", "c"):
        write(s / n, n.encode())
    c = RawGet(bed, "-r", f"{s}/")
    same([n for n, _ in c.entries()[0]], [".", "a", "b", "c"])
    (s / "b").unlink()
    c.ask(2)
    c.ask(3)
    same(c.answered(3)[0], [b"c"])
    for _ in range(3):
        c.send(-1)
        same(c.take(4), b"\xff" * 4)
    c.take(20)
    c.send(-1)
    status, said = c.end()
    same((status, b"vanished" in said), (24, True), said)


@check
def a_folder_taken_away_while_it_is_read(bed, args):
    """As when a disk is unplugged: the client must not take what is no longer seen for deleted."""
    source, away = bed.folder("s"), bed.folder("s")
    for i in range(20000):
        (source / f"f{i}").touch()
    caught = 0
    for client in bed.clients:
        for i in range(24):
            target = bed.folder("t")
            for k in range(0, 20000, 100):
                (target / f"f{k}").touch()
            p = subprocess.Popen([client, "-a", "--delete", "--existing", "-e", bed.shell(), f"x:{source}/", f"{target}/"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            time.sleep(0.02 + 0.01 * i)
            os.rename(source, away / "s")
            out = p.communicate(timeout=60)[0]
            os.rename(away / "s", source)
            left = len(list(target.iterdir()))
            if left != 200:
                raise AssertionError(f"{client}, {i}: {200 - left} files are lost: {out[-400:]}")
            caught += p.returncode == 23
    if not caught:
        raise AssertionError("the folder never went while it was read")


@check
def sources(bed, args):
    """Every form of a name, and the wildcards, as with a real rsync and a real shell."""
    top = bed.folder("s")
    s = top / "s"
    for name in ("a.txt", "b.txt", "c.o", ".hidden.txt", "d1/x.txt", "d1/y", "d2/x.txt", "d2/.z", "e/f/g/h.txt", "e/f2/g/h.txt", "sp ace/q r", "st*r", "[ab]", "-dash",
                 "b\\c"):
        write(s / name, name.encode())
    (s / "link").symlink_to("d1")
    (s / "flink").symlink_to("a.txt")
    (s / "dead").symlink_to("nowhere")
    (s / "empty").mkdir()
    forms = [["."], ["./"], [""], ["d1"], ["d1/"], ["d1//"], ["d1/."], ["d1/.."], ["d1/../d2"], ["e/f/"], ["e//f"], ["a.txt"], ["a.txt", "d1", "e/"], ["d1", "d1/"],
             ["link"], ["link/"], ["link/."], ["link/x.txt"], ["flink"], ["flink/"], ["dead"], ["dead/"], ["a.txt/"], ["none"], ["none/"], ["none/x"], ["none", "a.txt"], ["empty"],
             ["empty/"], ["*"], ["*.txt"], ["d?"], ["d?/"], ["d*/x*"], ["*/x.txt"], ["e/*/g"], ["e/*/g/*"], [".*.txt"], ["*.none"], ["[ab].txt"], ["[!a].txt"], ["[a-c].*"],
             ["d1/*", "d2/*"], ["d[12]/.z"], ["*/"], ["l*/"], ["a.txt/*"], ["-dash"]]
    quoted = [["sp ace"], ["sp ace/"], ["sp ace/q r"], ["st*r"], ["[ab]"], ["b\\c"]]
    ours = 0
    for client in bed.clients:
        for options in (["-ai"], ["-i"], ["-di"], ["-rLi"], ["-rki", "-l"], ["-a", "--delete"], ["-r", "--list-only"]):
            for form in forms + quoted:
                if form == [""] and client == "/usr/bin/rsync":
                    continue
                one, two = bed.folder("t"), bed.folder("t")
                for t in (one, two):
                    write(t / "old", b"")
                where = [f"{s}/{f}" for f in form]
                got = bed.get(client, options, where, f"{one}/", ok=None)
                want = bed.get(client, options, where, f"{two}/", ok=None, reference=True)
                what = f"{client} {options} {form}"
                if b"unrequested file-list name" in want.stderr:
                    # rsync's client quotes the `!` in `[!a]`, which changes what it means to a shell, and then wonders at the answer.
                    continue
                if got.stderr.startswith(b"ceessh: ") and b"cannot" not in got.stderr:
                    # What a shell would have made of it is not done here, and nothing else either.
                    ours += 1
                    same((client, names_in(one)), ("/usr/bin/rsync", ["old"]), what)
                    continue
                if client == "/usr/bin/rsync" and "--delete" in options and got.returncode == want.returncode == 23:
                    continue
                a, b = (tree(t, times="-a" in options or "-ai" in options) for t in (one, two))
                # Of several folders' contents, which one's own line is shown is each client's choice.
                x, y = ([l for l in listing(g.stdout, options) if not l.endswith(" .")] for g in (got, want))
                a.pop(b""), b.pop(b"")
                if (a, got.returncode, x) != (b, want.returncode, y):
                    raise AssertionError(f"{what}\n{differences(a, b)}\n{got.returncode} {got.stderr.decode()}{want.returncode} {want.stderr.decode()}\n{x}\n{y}")
                shutil.rmtree(one)
                shutil.rmtree(two)
    assert ours < 20, ours


def alike(bed, client, options, sources, prepare=lambda t: None):
    """The same download from both servers: the files and the status."""
    out = []
    for reference in (False, True):
        t = bed.folder("t")
        prepare(t)
        r = bed.get(client, options, sources, f"{t}/", ok=None, reference=reference)
        out.append((r.returncode, {n: (t / n).read_bytes() for n in names_in(t) if (t / n).is_file()}, names_in(t)))
        if not reference:
            said = r.stderr
    same(out[0], out[1], f"{client} {options} {sources} {said}")
    return out[0]


@check
def rules_beside_a_source(bed, args):
    """What a folder's rules leave out is left out when the client names something in that folder, but for that name."""
    s = bed.folder("s")
    write(s / "home/.rsync-filter", b"- secret\n- /proj/other\n")
    write(s / "home/.n", b"- secret\n")
    write(s / "home/secret", b"1")
    for d in ("proj", "proj/deep"):
        for f in ("secret", "other", "ok"):
            write(s / "home" / d / f, b"1")
    for client in bed.clients:
        for rules in (["-F"], ["-FF"], ["--filter=: /.n"], ["--filter=:n /.n"], ["--filter=:e .n"]):
            for form in (["home/proj"], ["home/secret"], ["home/"], ["home"], ["home/*"], ["home/proj/", "home/proj"], ["home/proj/deep"]):
                where = [f"{s}/{f}" for f in form]
                if len(form) > 1:
                    # Here rsync forgets the rules on the way to the second.
                    t = bed.folder("t")
                    bed.get(client, ["-r", *rules], where, f"{t}/")
                    got = (0, {}, names_in(t))
                else:
                    got = alike(bed, client, ["-r", *rules], where)
                assert rules[0].startswith("--filter=:") or not [n for n in got[2] if n.endswith("/secret") and n != "home/secret"], (rules, form, got)
    # The file of rules is a link, or nothing that can be read as one.
    (s / "home/.rsync-filter").unlink()
    (s / "home/.rsync-filter").symlink_to(".n")
    alike(bed, bed.reference, ["-rF"], [f"{s}/home/"])
    (s / "home/.rsync-filter").unlink()
    (s / "home/.rsync-filter").mkdir()
    alike(bed, bed.reference, ["-rF"], [f"{s}/home/"])
    (s / "home/.rsync-filter").rmdir()
    (s / "home/.rsync-filter").symlink_to("nowhere")
    alike(bed, bed.reference, ["-rF"], [f"{s}/home/"])
    for stars in ("***", "****", "*****"):
        for pattern in (f"pro*/{stars}", f"proj{stars}", f"/home/{stars}", f"d*p/{stars}", stars):
            alike(bed, bed.reference, ["-r", f"--exclude={pattern}"], [f"{s}/"])


@check
def links_that_are_followed(bed, args):
    s = bed.folder("s")
    write(s / "d/x", b"x")
    (s / "dead").symlink_to("nowhere")
    far = next((f for f in ("/usr/bin/true", "/proc/version") if os.path.exists(f) and os.stat(f).st_dev != s.stat().st_dev), None)
    if far:
        (s / "far").symlink_to(far)

    def old(t):
        write(t / "old", b"old")
        write(t / "far", b"old")
    for client in bed.clients:
        for options in (["-rL"], ["-rLx"], ["-rLxx"], ["-rkx", "-l"]):
            for more in ([], ["--exclude=dead"], ["--exclude=dead", "--exclude=far"], ["--exclude=dead", "--delete"]):
                if client == "/usr/bin/rsync" and "--delete" in more and "x" in options[0]:
                    continue
                status, files, names = alike(bed, client, [*options, *more], [f"{s}/"], old)
                same(status, 23 if "L" in options[0] and not more else 0, f"{options} {more}")
                if far and "L" in options[0] and "--exclude=far" not in more:
                    assert files["far"] != b"old", (options, more)


@check
def levels_of_compression(bed, args):
    s = bed.folder("s")
    r = random.Random(9)
    write(s / "small", b"0123456789" * 3)
    write(s / "noise", r.randbytes(3000))
    write(s / "text", b"some words again and again " * 20_000)
    for client in bed.clients:
        for z in ("-r", "-rz"):
            for level in ("0", "1", "5", "9", "12", "-1"):
                for way in (bed.get, bed.send):
                    for reference in (True, False):
                        t = bed.folder("t")
                        got = way(client, [z, f"--compress-level={level}"], [f"{s}/"], t, ok=None, reference=reference)
                        if reference and got.returncode:
                            # Not even two of its own agree.
                            break
                        same((got.returncode, tree(t, times=False)), (0, tree(s, times=False)), f"{client} {z} {level} {way.__name__} {got.stderr}")


def descendants(bed, column):
    """A column of `ps` for each process of the server."""
    lines = [l.split() for l in run(["ps", "-axo", f"pid,ppid,{column}"]).stdout.decode().split("\n")[1:] if l]
    inside, before = {bed.process.pid}, 0
    while len(inside) > before:
        before = len(inside)
        inside |= {int(l[0]) for l in lines if int(l[1]) in inside}
    return {int(l[0]): l[2] for l in lines if int(l[0]) in inside}


@check
def a_slow_line_costs_nothing(bed, args):
    """While `--bwlimit` holds the server back and the client has much to say, it sleeps."""
    s = bed.folder("s")
    for i in range(20_000):
        write(s / f"d{i % 50}" / f"file{i}", b"x")

    def seconds(text):
        # [days-][hours:]minutes:seconds
        total = 0
        for part in text.replace("-", ":").split(":"):
            total = total * 60 + float(part)
        return total
    first = {p: seconds(t) for p, t in descendants(bed, "time").items()}
    begun, last = time.time(), {}
    c = subprocess.Popen([bed.reference, "-r", "--bwlimit=250", "-e", bed.shell(), f"x:{s}/", str(bed.folder("t"))])
    while c.poll() is None:
        last.update({p: seconds(t) for p, t in descendants(bed, "time").items()})
        time.sleep(0.2)
    took = time.time() - begun
    most = max(last[p] - first.get(p, 0) for p in last)
    assert c.returncode == 0 and most < 2 + took / 8, (took, most)


@check
def files_that_cannot_be_read(bed, args):
    if os.geteuid() == 0:
        raise Skip("root reads all")
    for client in bed.clients:
        for z in ([], ["-c"], ["-z"]):
            s, t = bed.folder("s"), bed.folder("t")
            write(s / "a", b"a")
            write(s / "no", b"secret", 0)
            write(s / "z", b"z")
            write(s / "d/x", b"x")
            write(s / "locked/x", b"x")
            write(t / "old", b"old")
            (s / "locked").chmod(0)
            r = bed.get(client, ["-r", "--delete", *z], [f"{s}/"], t, ok=23)
            # What cannot be seen is not taken for gone.
            same(names_in(t), ["a", "d", "d/x", "locked", "old", "z"], repr(r))
            assert b"no" in r.stderr and b"locked" in r.stderr and b"permission" in r.stderr, r.stderr
            (s / "locked").chmod(0o755)
            # Rules that cannot be read are no rules to go by.
            write(s / ".rules", b"- secret", 0)
            t = bed.folder("t")
            write(t / "old", b"old")
            if client != "/usr/bin/rsync":
                r = bed.get(client, ["-r", "--delete", "--filter=: .rules"], [f"{s}/"], t, ok=None)
                assert r.returncode and names_in(t) == ["old"], (r, names_in(t))


@check
def special_files(bed, args):
    s = bed.folder("s")
    os.mkfifo(s / "fifo")
    write(s / "f", b"x")
    with socket.socket(socket.AF_UNIX) as one:
        at = os.getcwd()
        os.chdir(s)
        one.bind("socket")
        os.chdir(at)
    if os.geteuid() == 0:
        for name, kind, major, minor in (("c", stat.S_IFCHR, 1, 3), ("b", stat.S_IFBLK, 7, 1), ("big", stat.S_IFBLK, 259, 70_000), ("c2", stat.S_IFCHR, 1, 5)):
            os.mknod(s / name, kind | 0o600, os.makedev(major, minor))
    for client in bed.clients:
        for options in (["-ai"], ["-rti"], ["-ri", "--specials"], ["-aiH"], ["-Di", "-r"], ["-ai", "--no-D"]):
            one, two = bed.folder("t"), bed.folder("t")
            got = bed.get(client, options, [f"{s}/"], one, ok=None)
            want = bed.get(client, options, [f"{s}/"], two, ok=None, reference=True)
            a, b = ([(p.name, stat.S_IFMT(p.lstat().st_mode), p.lstat().st_rdev) for p in sorted(t.iterdir())] for t in (one, two))
            same((a, got.returncode, listing(got.stdout, [])), (b, want.returncode, listing(want.stdout, [])), f"{client} {options} {got.stderr} {want.stderr}")


@check
def other_disks(bed, args):
    """`-x`: /dev and the like are disks of their own everywhere."""
    lists = {}
    for option in ("-rx", "-rxx"):
        for reference in (False, True):
            r = bed.get(bed.reference, [option, "--list-only", "--include=/dev", "--include=/proc", "--exclude=/*"], ["/"], bed.dir / "none", reference=reference)
            lists[option, reference] = sorted(l.split()[-1] for l in r.stdout.decode().split("\n") if l)
    same(lists["-rx", False], lists["-rx", True])
    same(lists["-rxx", False], lists["-rxx", True])
    assert lists["-rx", False] in (["."  , "dev"], [".", "dev", "proc"]) and lists["-rxx", False] == ["."], lists


@check
def the_rate_of_downloads(bed, args):
    s = bed.folder("s")
    write(s / "f", random.Random(3).randbytes(600_000))
    for client in bed.clients:
        t = bed.folder("t")
        begun = time.time()
        bed.get(client, ["-r", "--bwlimit=200"], [f"{s}/"], t)
        took = time.time() - begun
        same((t / "f").read_bytes() == (s / "f").read_bytes(), True)
        assert 2.2 < took < 4.5, took


@check
def refused_download_options(bed, args):
    client = bed.reference
    s = bed.folder("s")
    write(s / "d/x", b"x")
    listed = bed.dir / "names"
    listed.write_text("d/x\n")
    refused = ("-A", "-X", "-R", "--append", "--remove-source-files", "--copy-unsafe-links", f"--files-from={listed}", "-s", "-m", "--copy-devices")
    for option in (*refused, "--max-size=3", "--link-dest=/tmp", "--compare-dest=/tmp", "--partial-dir=.p", "--temp-dir=/tmp", "--delay-updates", "--safe-links", "--chown=1:1",
                   "--fake-super", "-K", "--append-verify", "-E", "-U", "--mkpath", "-y", "--prealloc", "--sparse", "--stats", "--progress", "-q", "-h", "-vv"):
        t = bed.folder("t")
        write(t / "old", b"old")
        r = bed.get(client, ["-r", *option.split()], [f"{s}/"], t, ok=None)
        if r.returncode:
            same(names_in(t), ["old"], option)
            assert b"not supported" in r.stderr or b"must be" in r.stderr or b"unknown option" in r.stderr or b"on this" in r.stderr, (option, r.stderr)
            print(f"         {option}: {r.stderr.decode().splitlines()[0]}")
        else:
            assert option not in refused[:7], f"{option} was taken"
            same(names_in(t), ["d", "d/x", "old"], option)


@check
def a_small_change_in_a_big_download(bed, args):
    r = random.Random(5)
    s, t = bed.folder("s"), bed.folder("t")
    data = bytearray(r.randbytes(200_000_000))
    write(t / "f", bytes(data), when=5)
    data[100_000_000:100_000_010] = b"different."
    del data[150_000_000:150_000_100]
    write(s / "f", bytes(data))
    for client in bed.clients:
        for z in ([], ["-z"]):
            u = bed.folder("t")
            os.link(t / "f", u / "f")
            begun = time.time()
            o = bed.get(client, ["-a", "--stats", *z], [f"{s}/"], u).stdout.decode()
            came = int(re.search(r"(?:Total bytes received|Unmatched data): ([\d,]+)", o)[1].replace(",", ""))
            assert came < 400_000, o
            same((u / "f").read_bytes() == data, True)
            print(f"         {client} {' '.join(z)} 200 MB: {came} bytes came, {time.time() - begun:.1f} s")


class Cage:
    """A new folder `inside` for limited logins, with links that lead out of it, and secrets around it."""

    def __init__(self, bed):
        self.around = bed.folder("cage")
        self.inside = self.around / "in"
        self.keep = bed.folder("kept")
        write(self.inside / "d/f", b"inside")
        write(self.inside / "d/e/g", b"deep")
        write(self.around / "secret/f", b"SECRET")
        write(self.around / "in2/f", b"SECRET")
        write(self.around / ".rsync-filter", b"- *\n")
        for name, target in {"abs": self.around / "secret", "rel": "../secret", "file": "../secret/f", "up": "..", "chain": "d/../rel",
                             "beside": self.around / "in2", "sly": f"{self.inside}/../secret", "none": "../nothing", "good": self.inside / "d",
                             "near": "d/e/../f", "loop": "loop"}.items():
            (self.inside / name).symlink_to(target)
        self.key = bed.login(f"internal-rsync -d {self.inside}")
        self.reader = bed.login(f"internal-rsync -R -d '{self.inside}'")
        self.before = self.outside()

    def outside(self):
        return {name: tree(self.around / name) for name in os.listdir(self.around) if name != "in"}

    def swap(self):
        """`d` becomes a link that leads out."""
        if not (self.inside / "d").is_symlink():
            (self.inside / "d").rename(self.keep / "d")
            (self.inside / "d").symlink_to("../secret")


def no_secret(folder, r, what):
    assert b"SECRET" not in r.stdout + r.stderr, (what, r)
    for p in folder.rglob("*"):
        assert p.is_symlink() or not p.is_file() or b"SECRET" not in p.read_bytes(), (what, p)


@check
def one_folder(bed, args):
    """`internal-rsync -d`: the folder is `/`, for every way to name what is in it."""
    r = random.Random(args.seed)
    for client in bed.clients:
        for name, where in {"/new": "new", "new": "new", "~/new": "new", "/d/../new": "new", "./new": "new", "good/new": "d/new", "d/e/new": "d/e/new"}.items():
            cage, s = Cage(bed), bed.folder("s")
            make_tree(r, s)
            write(s / "z z/f", b"x")
            for turn in range(3):
                loosen(s)
                bed.send(client, ["-a", "--delete"], [f"{s}/"], name, key=cage.key)
                same(differences(tree(cage.inside / where), tree(s)), "", name)
                for key in (cage.key, cage.reader):
                    t = bed.folder("t")
                    bed.get(client, ["-a"], [f"{name}/"], t, key=key)
                    same(differences(tree(t), tree(s)), "", name)
                write(s / "z z/f", bytes(r.randrange(256) for _ in range(3000 + turn)))
                write(s / f"more{r.random()}", b"x")
            same(cage.outside(), cage.before)
        cage = Cage(bed)
        d = ["d", "d/e", "d/e/g", "d/f"]
        for name, options, want in (("d", "-r", d), ("/d", "-r", d), ("~/d", "-r", d), ("d/*", "-r", ["e", "e/g", "f"]), ("/d/[f]", "-r", ["f"]),
                                    ("good/", "-r", ["e", "e/g", "f"]), ("near", "-rL", ["near"]), ("goo*", "-rL", ["good", "good/e", "good/e/g", "good/f"]),
                                    (f"{cage.inside}/d/f", "-r", None)):
            t = bed.folder("t")
            got = bed.get(client, [options], [name], t, key=cage.reader, ok=None)
            same(names_in(t), want or [], name)
            assert (got.returncode == 0) == (want is not None), (name, got)


@check
def nothing_outside_one_folder(bed, args):
    s = bed.folder("s")
    write(s / "f", b"new")
    write(s / "g", b"new")
    for client in bed.clients:
        cage = Cage(bed)
        for name in ("..", "../", "../secret/", "../secret/f", "/../secret/f", "/../../", "d/../../secret/", f"{cage.around}/secret/", f"{cage.around}/secret/f",
                     "abs/", "abs/f", "rel/", "rel/f", "up/", "up/secret/f", "up/in/d/f", "chain/f", "sly/f", "beside/f", "../in2/f", "*/f", "../*", "up/*",
                     "rel/*", "/*/../../secret/f", "loop/f", f"~{getpass.getuser()}/", "~/../secret/f"):
            for options in ("-a", "-rL", "-rk"):
                t = bed.folder("t")
                no_secret(t, bed.get(client, [options], [name], t, key=cage.key, ok=None), (name, options))
        for options in ("-aL", "-ak"):
            # All links, those that lead out among them.
            t = bed.folder("t")
            no_secret(t, bed.get(client, [options], ["/"], t, key=cage.reader, ok=None), options)
            same((t / "good/f").read_bytes(), b"inside")
        for name in ("..", "../", "../new", "../new/", "../secret/", "../secret/f", "/../secret/", "abs/", "abs/f", "abs/new/", "rel/", "rel/new/", "up/", "up/new",
                     "up/secret/", "chain/", "sly/", "beside/", "none/", "none/new", "d/../../secret/", "d/../../new/"):
            for options in (["-a"], ["-a", "--delete"], ["-r", "--inplace"]):
                for sources in ([f"{s}/"], [s / "f"]):
                    r = bed.send(client, options, sources, name, key=cage.key, ok=None)
                    assert r.returncode, (name, options, r)
                    same(cage.outside(), cage.before, name)
        same((cage.inside / "d/f").read_bytes(), b"inside")
        # What is outside looks like what is not there.
        for way in ("../secret/", "rel/", "abs/"):
            # (The client adds its process number.)
            told = {re.sub(rb"\(\d+\)", b"", bed.get(client, ["-r"], [way + n], bed.folder("t"), key=cage.key, ok=None).stderr.replace(n.encode(), b"N"))
                    for n in ("f/", "gone/")}
            same(len(told), 1, repr(told))


@check
def links_put_in_the_way_in_one_folder(bed, args):
    """A folder that becomes a link to the outside during a transfer: also with `-L`, where links are followed."""
    for options in ("-r", "-rL"):
        cage = Cage(bed)
        c = RawGet(bed, options, "/d/", key=cage.key)
        same(c.entries()[0], [(".", True), ("f", False), ("e", True), ("e/g", False)])
        cage.swap()
        c.ask(1)
        c.send(-1, -1, -1)
        same(c.take(12), b"\xff" * 12, options)
        c.take(20)
        c.send(-1)
        status, said = c.end()
        assert status == 23 and b"SECRET" not in said, (options, status, said)
    for own in (True, False):
        cage = Cage(bed)
        c = Raw(bed, "-rtl", "/", key=cage.key)
        if own:
            # The client's own link, then files through it.
            c.send(FOLDER, Raw.entry("n", b"../secret", 0o120777, link=b"../secret"), Raw.entry("n/f", b"new"), Raw.entry("n/h", b"new"), END)
        else:
            c.send(FOLDER, Raw.entry("d/f", b"new"), Raw.entry("d/h", b"new"), END)
        rounds = 0
        while rounds < 4:
            i, head = c.asked()
            if i == -1:
                rounds += 1
                if rounds < 4:
                    c.send(-1)
                continue
            if not own:
                cage.swap()
            c.answer(i, head, struct.pack("<i", 3) + b"new\0\0\0\0", b"new")
        same(c.end()[0], 23)
        same(cage.outside(), cage.before)


@check
def rules_around_one_folder(bed, args):
    """Files of rules above the folder do not count, and none is read through a link that leads out."""
    s = bed.folder("s")
    write(s / "f", b"f")
    for client in bed.clients:
        cage = Cage(bed)
        for key in (cage.key, cage.reader):
            t = bed.folder("t")
            bed.get(client, ["-r", "-F"], ["d/"], t, key=key)
            same(names_in(t), ["e", "e/g", "f"])
        write(cage.inside / "n/old", b"old")
        bed.send(client, ["-r", "-F", "--delete"], [f"{s}/"], "n/", key=cage.key)
        same(names_in(cage.inside / "n"), ["f"])
        (cage.inside / "d/.rsync-filter").symlink_to("../../secret/f")
        t = bed.folder("t")
        r = bed.get(client, ["-r", "-F"], ["d/"], t, key=cage.key, ok=None)
        assert r.returncode, r
        no_secret(t, r, "rules")


@check
def rsync_and_nothing_else(bed, args):
    """A login for rsync gets no shell and no other program, on a terminal either."""
    cage, only = Cage(bed), bed.login("internal-rsync")
    for key in (cage.key, cage.reader, only):
        for words in (["x", "echo", "SHELL"], ["x"], ["x", "rsync --server --daemon ."], ["x", "sh -c 'echo SHELL'"], ["x", "/usr/bin/rsync --server -r . x"],
                      ["x", "internal-sftp"], ["x", "internal-rsync"], ["x", "rsync --server -r . x; echo SHELL"], ["x", "rsync --server -r . $(echo SHELL)"],
                      ["-s", "x", "sftp"], ["-s", "x", "rsync"]):
            for terminal in ([], ["-tt"]):
                r = run([*bed.ssh(key), *terminal, *words], ok=None, stdin=subprocess.DEVNULL)
                assert r.returncode and b"SHELL" not in r.stdout + r.stderr, (words, r)
        r = run([*bed.ssh(key), "-tt", "x", "rsync --server --sender -r . /"], ok=1, stdin=subprocess.DEVNULL)
        assert b"for rsync only" in r.stdout, r
    # Without a folder it is all of the user's files.
    t = bed.folder("t")
    bed.send(bed.clients[0], ["-a"], [bed.dir / "key.pub"], f"{t}/", key=only)
    same(names_in(t), ["key.pub"])


@check
def only_downloads(bed, args):
    s = bed.folder("s")
    write(s / "f", b"f")
    for client in bed.clients:
        cage = Cage(bed)
        before = tree(cage.around)
        for options in (["-r"], ["-r", "--delete"], ["-r", "--inplace"], ["-rn"]):
            r = bed.send(client, options, [f"{s}/"], "d/", key=cage.reader, ok=None)
            assert r.returncode and b"may only download" in r.stderr, r
        bed.get(client, ["-r", "--remove-source-files"], ["d/"], bed.folder("t"), key=cage.reader, ok=None)
        same(tree(cage.around), before)


@check
def limits_that_cannot_be_kept(bed, args):
    """A folder that is not there, or an option that is not known: nothing runs, rather than without a limit."""
    s = bed.folder("s")
    write(s / "f", b"x")
    for command, words in ((f"internal-rsync -d {s}/none", b"folder of this login cannot be used"), (f"internal-rsync -d {s}/f", b"folder of this login"),
                           (f"internal-rsync -d {s} -Q", b"settings for rsync cannot be read"), ("internal-rsync -d", b"settings for rsync"),
                           ("internal-rsync -d %x", b"settings for rsync")):
        t = bed.folder("t")
        r = bed.get(bed.clients[0], ["-r"], ["/"], t, key=bed.login(command), ok=None)
        assert r.returncode and words in r.stderr and not names_in(t), (command, r)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    p.add_argument("--client", action="append", help="an rsync to upload with; again for another (all that are found)")
    p.add_argument("--reference", default=None, help="the rsync to compare with (the first that is found and not Apple's)")
    p.add_argument("--rounds", type=int, default=60)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--at", type=int, help="only the random round with this seed")
    p.add_argument("--only", default="")
    p.add_argument("--loose", action="store_true", help="do not compare what the client prints")
    args = p.parse_args()
    found = [c for c in ("/opt/homebrew/bin/rsync", "/usr/local/bin/rsync", "/usr/bin/rsync") if os.path.exists(c)]
    clients = args.client or found
    if not clients:
        sys.exit("no rsync to test with")
    reference = args.reference or next((c for c in found if b"openrsync" not in run([c, "--version"], ok=None).stdout), clients[0])
    md4_works()
    os.umask(0o022)
    folder = tempfile.mkdtemp(prefix="rsync_check")
    bed = Bed(os.path.abspath(args.server), clients, reference, os.path.realpath(folder))
    failed = 0
    try:
        for c in CHECKS:
            if args.only not in c.__name__:
                continue
            name, begun = c.__name__.replace("_", " "), time.time()
            try:
                c(bed, args)
                print(f"ok       {name} ({time.time() - begun:.1f} s)", flush=True)
            except Skip as e:
                print(f"skipped  {name}: {e}", flush=True)
            except (AssertionError, subprocess.SubprocessError, OSError, struct.error) as e:
                failed += 1
                print(f"FAILED   {name}: {e}", flush=True)
    finally:
        bed.stop()
    if failed:
        print(f"{failed} failed; the files are in {folder}")
        sys.exit(1)
    loosen(folder)
    shutil.rmtree(folder)


if __name__ == "__main__":
    main()
