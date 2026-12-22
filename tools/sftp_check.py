#!/usr/bin/env python3
"""Asks `ceesshd -S` and OpenSSH's sftp-server the same things, and compares what they answer and what they leave on disk.

    tools/sftp_check.py [--server unix/out/ceesshd] [--reference /usr/lib/openssh/sftp-server]

Every message is made here, byte by byte, so that malformed ones can be sent too. Where the two differ on purpose, the
check says so.
"""
import argparse, os, shutil, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INIT, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT, OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, \
    RENAME, READLINK, SYMLINK = 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20
STATUS, HANDLE, DATA, NAME, ATTRS, EXTENDED, REPLY = 101, 102, 103, 104, 105, 200, 201
R, W, APPEND, CREATE, TRUNC, EXCL = 1, 2, 4, 8, 16, 32
u32 = lambda n: struct.pack(">I", n)
u64 = lambda n: struct.pack(">Q", n)


def s(b):
    b = b.encode() if isinstance(b, str) else b
    return u32(len(b)) + b


def attrs(size=None, owner=None, mode=None, times=None):
    flags, out = 0, b""
    if size is not None: flags |= 1; out += u64(size)
    if owner is not None: flags |= 2; out += u32(owner[0]) + u32(owner[1])
    if mode is not None: flags |= 4; out += u32(mode)
    if times is not None: flags |= 8; out += u32(times[0]) + u32(times[1])
    return u32(flags) + out


class In:
    def __init__(self, b): self.b, self.i = b, 0
    def take(self, n):
        assert self.i + n <= len(self.b), "short reply"
        self.i += n
        return self.b[self.i - n:self.i]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]
    def s(self): return self.take(self.u32())
    def attrs(self):
        f, a = self.u32(), {}
        if f & 1: a["size"] = self.u64()
        if f & 2: a["owner"] = (self.u32(), self.u32())
        if f & 4: a["mode"] = self.u32()
        if f & 8: a["times"] = (self.u32(), self.u32())
        return a
    def end(self): assert self.i == len(self.b), "bytes after the reply"


class Server:
    def __init__(self, command, folder):
        self.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=folder)
        self.id = 0
        self.raw(bytes([INIT]) + u32(3))
        r = In(self.receive())
        assert r.take(1) == b"\2" and r.u32() == 3
        self.extensions = {}
        while r.i < len(r.b):
            n = r.s()
            self.extensions[n.decode()] = r.s().decode()

    def raw(self, m):
        self.p.stdin.write(u32(len(m)) + m)
        self.p.stdin.flush()

    def receive(self):
        n = self.p.stdout.read(4)
        if len(n) < 4: raise EOFError
        n = struct.unpack(">I", n)[0]
        assert n <= 256 * 1024 + 4
        return self.p.stdout.read(n)

    def ask(self, kind, *parts):
        self.id += 1
        self.raw(bytes([kind]) + u32(self.id) + b"".join(parts))
        r = In(self.receive())
        kind = r.take(1)[0]
        assert r.u32() == self.id, "another request's reply"
        if kind == STATUS:
            v = ("status", r.u32()); r.s(); r.s()
        elif kind == HANDLE: v = ("handle", r.s())
        elif kind == DATA: v = ("data", r.s())
        elif kind == ATTRS: v = ("attrs", r.attrs())
        elif kind == NAME: v = ("names", [(r.s(), r.s(), r.attrs()) for _ in range(r.u32())])
        elif kind == REPLY: v = ("reply", r.take(len(r.b) - r.i))
        else: raise AssertionError(f"reply {kind}")
        r.end()
        return v

    def x(self, name, *parts): return self.ask(EXTENDED, s(name), *parts)

    def open(self, path, flags, a=attrs()):
        v = self.ask(OPEN, s(path), u32(flags), a)
        return v[1] if v[0] == "handle" else v

    def close(self): self.p.stdin.close(); self.p.wait(10)


def script(v, d):
    """Yields (what was asked, the answer), each comparable between the servers."""
    h = v.open(f"{d}/a", W | CREATE | EXCL, attrs(mode=0o640))
    yield "write", v.ask(WRITE, s(h), u64(0), s(b"hello world"))
    yield "write past the end", v.ask(WRITE, s(h), u64(20), s(b"!"))
    yield "read a handle open for writing", v.ask(READ, s(h), u64(0), u32(5))
    yield "fsetstat times", v.ask(FSETSTAT, s(h), attrs(times=(1_000_000_000, 1_100_000_000)))
    yield "fstat", v.ask(FSTAT, s(h))
    yield "fsetstat mode and size", v.ask(FSETSTAT, s(h), attrs(size=15, mode=0o600))
    yield "fsync", v.x("fsync@openssh.com", s(h))
    yield "close", v.ask(CLOSE, s(h))
    yield "close twice", v.ask(CLOSE, s(h))
    yield "exclusive", v.open(f"{d}/a", W | CREATE | EXCL)
    yield "open nothing", v.open(f"{d}/none", R)
    yield "open under a file", v.open(f"{d}/a/b", R)
    h = v.open(f"{d}/a", R)
    yield "read", v.ask(READ, s(h), u64(0), u32(100))
    yield "read inside", v.ask(READ, s(h), u64(6), u32(5))
    yield "read at the end", v.ask(READ, s(h), u64(15), u32(5))
    yield "read far past", v.ask(READ, s(h), u64(1 << 40), u32(5))
    yield "write a handle open for reading", v.ask(WRITE, s(h), u64(0), s(b"x"))
    yield "readdir of a file", v.ask(READDIR, s(h))
    v.ask(CLOSE, s(h))
    h = v.open(f"{d}/a", W | APPEND)
    yield "append", v.ask(WRITE, s(h), u64(0), s(b"+"))
    v.ask(CLOSE, s(h))
    h = v.open(f"{d}/t", R | W | CREATE | TRUNC)
    yield "big write", v.ask(WRITE, s(h), u64(0), s(b"z" * 200_000))
    n = v.ask(READ, s(h), u64(0), u32(1 << 30))
    yield "big read", (n[0], len(n[1]))
    v.ask(CLOSE, s(h))
    yield "mkdir", v.ask(MKDIR, s(f"{d}/sub"), attrs(mode=0o750))
    yield "mkdir again", v.ask(MKDIR, s(f"{d}/sub"), attrs())
    yield "mkdir under nothing", v.ask(MKDIR, s(f"{d}/no/sub"), attrs())
    yield "symlink", v.ask(SYMLINK, s("a"), s(f"{d}/link"))
    yield "symlink to a directory", v.ask(SYMLINK, s("sub/../sub"), s(f"{d}/dlink"))
    yield "symlink loop", v.ask(SYMLINK, s("loop"), s(f"{d}/loop"))
    yield "dangling", v.ask(SYMLINK, s("gone/x"), s(f"{d}/dangling"))
    for p in ("a", "link", "dlink", "dangling", "loop", "none", "sub"):
        yield f"stat {p}", v.ask(STAT, s(f"{d}/{p}"))
        yield f"lstat {p}", v.ask(LSTAT, s(f"{d}/{p}"))
        yield f"readlink {p}", v.ask(READLINK, s(f"{d}/{p}"))
    for p in ("a", "link", "dlink", "dlink/../a", "none", "no/ne", "./sub//.", "..", "a/b", "loop", "dangling", ""):
        yield f"realpath {p}", v.ask(REALPATH, s(f"{d}/{p}"))
    for p in ("", ".", "/", "/..", "/../usr", "a", "none", "no/ne", "/usr/bin/../lib"):
        yield f"realpath only {p}", v.ask(REALPATH, s(p))
    for p in ("~", "~/", "~/x", "~root", "~root/y", "~nobody-such", "a", "/usr"):
        yield f"expand-path {p}", v.x("expand-path@openssh.com", s(p))
    yield "setstat", v.ask(SETSTAT, s(f"{d}/link"), attrs(mode=0o4711, times=(5, 6)))
    yield "setstat size", v.ask(SETSTAT, s(f"{d}/t"), attrs(size=3))
    yield "setstat owner", v.ask(SETSTAT, s(f"{d}/t"), attrs(owner=(os.getuid(), os.getgid())))
    yield "setstat nothing", v.ask(SETSTAT, s(f"{d}/none"), attrs(mode=0o600))
    yield "lsetstat times", v.x("lsetstat@openssh.com", s(f"{d}/link"), attrs(times=(7, 8)))
    yield "lsetstat size", v.x("lsetstat@openssh.com", s(f"{d}/link"), attrs(size=8))
    yield "hardlink", v.x("hardlink@openssh.com", s(f"{d}/a"), s(f"{d}/hard"))
    yield "hardlink onto a file", v.x("hardlink@openssh.com", s(f"{d}/a"), s(f"{d}/t"))
    yield "rename onto a file", v.ask(RENAME, s(f"{d}/a"), s(f"{d}/t"))
    yield "rename", v.ask(RENAME, s(f"{d}/a"), s(f"{d}/sub/moved"))
    yield "rename a link", v.ask(RENAME, s(f"{d}/link"), s(f"{d}/link2"))
    yield "rename a directory", v.ask(RENAME, s(f"{d}/sub"), s(f"{d}/sub2"))
    yield "rename nothing", v.ask(RENAME, s(f"{d}/none"), s(f"{d}/x"))
    yield "posix-rename onto a file", v.x("posix-rename@openssh.com", s(f"{d}/hard"), s(f"{d}/t"))
    odd = b"%s/odd \xff\n name" % d.encode()
    yield "odd name", v.ask(MKDIR, s(odd), attrs())
    for i in range(250):
        v.ask(CLOSE, s(v.open(f"{d}/sub2/f{i}", W | CREATE)))
    for p in ("", "/sub2"):
        h = v.ask(OPENDIR, s(d + p))[1]
        names = []
        while (n := v.ask(READDIR, s(h)))[0] == "names":
            assert n[1], "an empty list of names"
            names += n[1]
        yield f"readdir {p} ends", n
        yield f"readdir {p}", sorted(names)
        yield "fstat of a directory", v.ask(FSTAT, s(h))
        yield "read of a directory", v.ask(READ, s(h), u64(0), u32(9))
        v.ask(CLOSE, s(h))
    yield "opendir of a file", v.ask(OPENDIR, s(f"{d}/t"))
    yield "opendir of nothing", v.ask(OPENDIR, s(f"{d}/none"))
    yield "remove a directory", v.ask(REMOVE, s(f"{d}/sub2"))
    yield "rmdir, not empty", v.ask(RMDIR, s(f"{d}/sub2"))
    yield "rmdir of a file", v.ask(RMDIR, s(f"{d}/t"))
    yield "remove", v.ask(REMOVE, s(f"{d}/t"))
    yield "remove nothing", v.ask(REMOVE, s(f"{d}/t"))
    yield "rmdir", v.ask(RMDIR, s(odd))
    # copy-data: a part, up to the end, onto itself.
    f, g = v.open(f"{d}/from", R | W | CREATE), v.open(f"{d}/to", R | W | CREATE)
    v.ask(WRITE, s(f), u64(0), s(bytes(range(256)) * 900))
    yield "copy-data a part", v.x("copy-data", s(f), u64(10), u64(20), s(g), u64(5))
    yield "it", v.ask(READ, s(g), u64(0), u32(100))
    yield "copy-data to the end", v.x("copy-data", s(f), u64(0), u64(0), s(g), u64(0))
    yield "copy-data onto itself", v.x("copy-data", s(f), u64(0), u64(5), s(f), u64(9))
    n = v.x("statvfs@openssh.com", s(d))
    yield "statvfs", (n[0], len(n[1]), n[1][:16], n[1][-8:])
    n = v.x("fstatvfs@openssh.com", s(f))
    yield "fstatvfs", (n[0], len(n[1]), n[1][:16])
    n = v.x("limits@openssh.com")
    yield "limits", (n[0], len(n[1]), n[1][:24])
    yield "home-directory", v.x("home-directory", s("root"))
    yield "home-directory of nobody known", v.x("home-directory", s("nobody-such"))
    yield "users-groups-by-id", v.x("users-groups-by-id@openssh.com", s(u32(0) + u32(77777)), s(u32(0) + u32(77777)))
    yield "an unknown extension", v.x("nothing@example.com")
    yield "a handle never given", v.ask(READ, s(u32(700)), u64(0), u32(1))
    yield "a handle of another size", v.ask(FSTAT, s(b"xyz"))


def normal(value, d):
    """The answer without what cannot be the same: the folder, times of now, sizes of directories."""
    if isinstance(value, bytes): return value.replace(d.encode(), b"<d>")
    if isinstance(value, tuple): return tuple(normal(v, d) for v in value)
    if isinstance(value, list): return [normal(v, d) for v in value]
    if isinstance(value, dict):
        out = dict(value)
        if "times" in out: out["times"] = tuple(t if t < time.time() - 86400 else "now" for t in out["times"])
        return out
    return value


def without_longname(value):
    return (value[0], [(n, a) for n, _, a in value[1]]) if value and value[0] == "names" else \
        [(n, a) for n, _, a in value] if isinstance(value, list) else value


def tree(d):
    out = {}
    for p in sorted(Path(d).rglob("*")):
        t = p.lstat()
        body = os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else ""
        out[str(p.relative_to(d))] = (stat.filemode(t.st_mode), t.st_nlink, body)
    return out


# Where ceessh differs on purpose: (what is asked) -> why.
EXPECTED = {
    "expand-path ~": "the user's home, which OpenSSH's takes the directory it was started in to be",
    "close twice": "a failure, as OpenSSH's own answer to any other request with a closed handle",
    "fstat of a directory": "OpenSSH's fails",
}
EXPECTED |= dict.fromkeys(("expand-path ~/", "expand-path ~/x"), EXPECTED["expand-path ~"])


def compare(ours, reference):
    folders, answers, trees, bad = [], [], [], 0
    for command in (ours, reference):
        d = os.path.realpath(tempfile.mkdtemp(prefix="ceessh-sftp-"))
        folders.append(d)
        v = Server(command, d)
        answers.append([(name, normal(a, d)) for name, a in script(v, d)])
        extensions = v.extensions
        v.close()
        trees.append(tree(d))
        if command is ours: mine = extensions
        else: theirs = extensions
    if mine != theirs:
        print("extensions differ:", sorted(mine.items() ^ theirs.items()))
        bad += 1
    count = 0
    for (name, a), (_, b) in zip(*answers):
        count += 1
        if name.startswith("readdir ") and isinstance(a, list):
            # The long names: all but the date, which is in the server's time zone.
            for (n, long, _), (_, other, _) in zip(a, b):
                if n != b".." and long.split()[:5] != other.split()[:5]:
                    print(f"long name: {long!r}, OpenSSH {other!r}")
                    bad += 1
                    break
        a, b = without_longname(a), without_longname(b)
        if a != b and name not in EXPECTED:
            print(f"FAILED {name}: {str(a)[:300]}\n   OpenSSH: {str(b)[:300]}")
            bad += 1
    if trees[0] != trees[1]:
        for k in sorted(trees[0].keys() | trees[1].keys()):
            if trees[0].get(k) != trees[1].get(k):
                print(f"FAILED on disk {k}: {str(trees[0].get(k))[:200]}\n   OpenSSH: {str(trees[1].get(k))[:200]}")
                bad += 1
    for d in folders: shutil.rmtree(d)
    print(f"{count} answers compared, {bad} differ")
    return bad


def alone(server):
    """What is checked without the reference: read-only, malformed messages, many handles, long runs of requests."""
    bad = 0

    def expect(name, got, want):
        nonlocal bad
        if got != want:
            bad += 1
            print(f"FAILED {name}: {str(got)[:200]}, not {want}")

    with tempfile.TemporaryDirectory() as d:
        Path(d, "f").write_bytes(b"data" * 100_000)
        v = Server([server, "-S", "-R"], d)
        denied = ("status", 3)
        h = v.open(f"{d}/f", R)
        expect("read-only: read", v.ask(READ, s(h), u64(0), u32(4)), ("data", b"data"))
        g = v.open(f"{d}/f", R)
        for name, got in {
            "open to write": v.open(f"{d}/f", W), "open to truncate": v.open(f"{d}/f", R | TRUNC),
            "open to create": v.open(f"{d}/g", R | CREATE), "setstat": v.ask(SETSTAT, s(f"{d}/f"), attrs(mode=0)),
            "fsetstat": v.ask(FSETSTAT, s(h), attrs(size=0)), "remove": v.ask(REMOVE, s(f"{d}/f")),
            "mkdir": v.ask(MKDIR, s(f"{d}/m"), attrs()), "rmdir": v.ask(RMDIR, s(d)),
            "rename": v.ask(RENAME, s(f"{d}/f"), s(f"{d}/g")), "symlink": v.ask(SYMLINK, s("f"), s(f"{d}/g")),
            "posix-rename": v.x("posix-rename@openssh.com", s(f"{d}/f"), s(f"{d}/g")),
            "hardlink": v.x("hardlink@openssh.com", s(f"{d}/f"), s(f"{d}/g")),
            "lsetstat": v.x("lsetstat@openssh.com", s(f"{d}/f"), attrs(mode=0)),
            "copy-data": v.x("copy-data", s(h), u64(0), u64(0), s(g), u64(0)),
        }.items():
            expect("read-only: " + name, got, denied)
        expect("read-only: on disk", os.listdir(d), ["f"])
        v.close()

        v = Server([server, "-S"], d)
        # Fields cut short are answered, and the session goes on.
        for kind in list(range(3, 21)) + [EXTENDED]:
            for body in (b"", b"\0", u32(5) + b"ab", u32(0xffffffff), s("x") + b"\0"):
                got = v.ask(kind, body)
                if got[0] != "status" and not (kind in (REALPATH, OPENDIR, STAT, LSTAT) and body[:4] == s("x")[:4]):
                    expect(f"cut short: {kind} {body!r}", got, "a status")
        for name in ("copy-data", "limits@openssh.com", "users-groups-by-id@openssh.com", "fsync@openssh.com"):
            for body in (b"", u32(9)): v.x(name, body)
        # OpenSSH's server leaves this one without an answer.
        expect("an unknown request", v.ask(99), ("status", 8))
        expect("a zero byte in a path", v.ask(STAT, s(b"/\0x")), ("status", 2))
        handles = [v.open(f"{d}/f", R) for _ in range(1100)]
        good = [h for h in handles if isinstance(h, bytes)]
        assert 100 < len(good) <= 1024, len(good)
        expect("too many handles", handles[-1], ("status", 4))
        for h in good: v.ask(CLOSE, s(h))
        h = v.open(f"{d}/f", R)
        # A thousand reads of the most at once: a server that made every reply first would need 390 MB.
        for i in range(1000): v.p.stdin.write(u32(1 + 4 + 8 + 8 + 4) + bytes([READ]) + u32(i) + s(h) + u64(0) + u32(1 << 20))
        v.p.stdin.flush()
        time.sleep(0.5)
        resident = int(Path(f"/proc/{v.p.pid}/statm").read_text().split()[1]) * 4096
        if resident > 30_000_000: expect("memory while replies wait", resident, "at most 30 MB")
        for i in range(1000): assert len(v.receive()) == 9 + 255 * 1024
        expect("still there", v.ask(STAT, s(f"{d}/none")), ("status", 2))
        v.close()
        expect("the end of the input ends it", v.p.returncode, 0)

        for name, bytes_ in (("a message too long", u32(256 * 1024 + 1) + b"x" * 10), ("an empty message", u32(0)),
                             ("no id", u32(2) + b"\3\0")):
            v = Server([server, "-S"], d)
            v.p.stdin.write(bytes_)
            v.p.stdin.flush()
            expect(name, v.p.wait(5), 1)
        p = subprocess.run([server, "-S"], input=u32(5) + bytes([OPEN]) + u32(3), stdout=subprocess.PIPE, timeout=5)
        expect("no INIT", (p.returncode, p.stdout), (1, b""))
    return bad


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    a.add_argument("--reference", default="/usr/lib/openssh/sftp-server")
    o = a.parse_args()
    server = os.path.abspath(o.server)
    bad = alone(server)
    if os.path.exists(o.reference): bad += compare([server, "-S"], [o.reference])
    else: print("no sftp-server to compare with")
    if bad: sys.exit(1)
    print("ok")


main()
