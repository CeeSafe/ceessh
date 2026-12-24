#!/usr/bin/env python3
"""
interop.py - ceesshd against stock clients: OpenSSH's, dropbear's and PuTTY's.

    python3 -I tools/interop.py [--server unix/out/ceesshd] [--only TEXT] [--jobs N]

Starts the server on a free port of 127.0.0.1 with keys made for the run, and runs each check in a process of its own.
The checks that switch user need root and the user `nobody`; without root they say "skipped". Exit status 1 if one fails.
"""

import argparse
import concurrent.futures
import hashlib
import os
import pty
import pwd
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = []


def check(f):
    CHECKS.append(f)
    return f


class Skip(Exception):
    pass


class Bed:
    """A server and its keys."""

    def __init__(self, server, folder, extra=""):
        self.dir = Path(folder)
        self.server = server
        run([server, "-K", str(self.dir / "host_ed25519")])
        run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", str(self.dir / "host_p256")])
        run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f", str(self.dir / "host_p384")])
        run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "521", "-N", "", "-f", str(self.dir / "host_p521")])
        run(["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-f", str(self.dir / "host_rsa")])
        for name, kind in (("ed25519", ["ed25519"]), ("p256", ["ecdsa", "-b", "256"]), ("p384", ["ecdsa", "-b", "384"]), ("p521", ["ecdsa", "-b", "521"]),
                           ("rsa", ["rsa", "-b", "3072"]), ("other", ["ed25519"]), ("forced", ["ed25519"])):
            run(["ssh-keygen", "-q", "-t", *kind, "-N", "", "-C", name, "-f", str(self.dir / name)])
        lines = ["# keys of interop.py", ""]
        lines += [(self.dir / f"{n}.pub").read_text().strip() for n in ("ed25519", "p256", "p384", "p521", "rsa")]
        lines.append('command="echo \\"forced\\": $SSH_ORIGINAL_COMMAND",no-pty ' + (self.dir / "forced.pub").read_text())
        (self.dir / "keys").write_text("\n".join(lines))
        os.chmod(self.dir, 0o755)
        self.port = free_port()
        moduli = Path("/etc/ssh/moduli")
        (self.dir / "moduli").write_text(moduli.read_text() if moduli.exists() else "")
        self.config = self.dir / "config"
        self.config.write_text(f"""
Port {self.port}
ListenAddress 127.0.0.1
HostKey {self.dir}/host_ed25519
HostKey {self.dir}/host_p256
HostKey {self.dir}/host_p384
HostKey {self.dir}/host_p521
HostKey {self.dir}/host_rsa
KexAlgorithms +diffie-hellman*
MACs +umac*,hmac-sha1*
ModuliFile {self.dir}/moduli
PerSourcePenalties no
AuthorizedKeysFile {self.dir}/keys
StrictModes no
MaxAuthTries 4
Subsystem sftp internal-sftp
Subsystem external {sftp_server()}
AcceptEnv LANG TEST_*
{extra}""")
        self.log = open(self.dir / "log", "wb")
        # A file that whoever starts the server has open: `clean_descriptors` sees that no user gets it.
        with open(self.config) as extra:
            self.process = subprocess.Popen([server, "-De", "-f", str(self.config)], stderr=self.log, stdin=subprocess.DEVNULL,
                                            pass_fds=(extra.fileno(),))
        deadline = time.time() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            except OSError:
                if time.time() > deadline or self.process.poll() is not None:
                    sys.exit("the server does not listen:\n" + (self.dir / "log").read_text())
                time.sleep(0.05)

    def stop(self):
        self.process.terminate()
        self.process.wait()

    def options(self, key="ed25519"):
        return ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", str(self.dir / key)]

    def ssh(self, *command, key="ed25519", more=(), user=None, **kw):
        return run(["ssh", *self.options(key), "-p", str(self.port), *more, f"{user or me()}@127.0.0.1", *command], **kw)


def me():
    return pwd.getpwuid(os.geteuid()).pw_name


def sftp_server():
    for p in ("/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/libexec/openssh/sftp-server"):
        if os.path.exists(p):
            return p
    return "/nonexistent"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(command, ok=0, timeout=40, **kw):
    r = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kw)
    if ok is not None and r.returncode != ok:
        raise AssertionError(f"{' '.join(map(str, command))}\nstatus {r.returncode}, not {ok}\n{r.stdout[-500:]}\n{r.stderr[-1500:]}")
    return r


def same(got, want):
    if got != want:
        raise AssertionError(f"got {got[:300]!r}, not {want[:300]!r}")


@check
def kex_algorithms(bed):
    has = run(["ssh", "-Q", "kex"]).stdout.decode().split()
    for a in ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
              "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
              *["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                "diffie-hellman-group-exchange-sha256"] * 5):
        if a not in has: continue # ssh before 9.9
        same(bed.ssh("echo", a, more=["-o", f"KexAlgorithms={a}"]).stdout.decode().strip(), a)


@check
def host_key_algorithms(bed):
    for a in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"):
        same(bed.ssh("echo", a, more=["-o", f"HostKeyAlgorithms={a}"]).stdout.decode().strip(), a)


CIPHERS = ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr")
MACS = ("hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
        "umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha1", "hmac-sha1-etm@openssh.com")


@check
def ciphers_and_macs(bed):
    data = os.urandom(300_000)
    for c in CIPHERS:
        for m in MACS if c.endswith("ctr") else MACS[:1]:
            same(bed.ssh("cat", more=["-c", c, "-m", m], input=data).stdout, data)


@check
def compression(bed):
    data = b"".join(b"line %d of a text that says much the same\n" % i for i in range(60000)) + os.urandom(200_000)
    r = bed.ssh("cat", more=["-C", "-v", "-o", "RekeyLimit=1M"], input=data)
    same(r.stdout, data)
    sent = int(r.stderr.split(b"compress outgoing: raw data ")[-1].split(b"compressed ")[1].split(b",")[0]) if b"compress outgoing" in r.stderr else 0
    assert sent < len(data), r.stderr[-600:]


@check
def user_keys(bed):
    for k in ("ed25519", "p256", "p384", "p521", "rsa"):
        same(bed.ssh("echo", k, key=k).stdout, k.encode() + b"\n")
    for a in ("rsa-sha2-256", "rsa-sha2-512"):
        bed.ssh("true", key="rsa", more=["-o", f"PubkeyAcceptedAlgorithms={a}"])
    # SHA-1 signatures are never taken.
    bed.ssh("true", key="rsa", more=["-o", "PubkeyAcceptedAlgorithms=ssh-rsa"], ok=255)


@check
def refusals(bed):
    bed.ssh("true", key="other", ok=255)
    bed.ssh("true", user="no-such-user", ok=255)
    r = bed.ssh("true", key="other", ok=255)
    assert b"Permission denied (publickey,password,keyboard-interactive)" in r.stderr, r.stderr


@check
def statuses(bed):
    for n in (0, 1, 3, 127, 255):
        bed.ssh(f"exit {n}", ok=n)
    r = bed.ssh("kill -TERM $$", ok=None)
    assert r.returncode == 255, r  # ssh says 255 for a program ended by a signal
    r = bed.ssh("echo out; echo err >&2")
    same(r.stdout, b"out\n")
    same(r.stderr, b"err\n")


@check
def environment(bed):
    env = dict(os.environ, TEST_ONE="1 2", OTHER="x", LANG="C")
    r = bed.ssh('echo "$TEST_ONE|$OTHER|$USER|$HOME|$SHELL"; echo $SSH_CONNECTION; echo $SSH_CLIENT; pwd',
                more=["-o", "SendEnv=TEST_* OTHER LANG"], env=env)
    p = pwd.getpwnam(me())
    lines = r.stdout.decode().split("\n")
    same(lines[0], f"1 2||{p.pw_name}|{p.pw_dir}|{p.pw_shell or '/bin/sh'}")
    assert lines[1].startswith("127.0.0.1 ") and lines[1].endswith(f" 127.0.0.1 {bed.port}"), lines
    assert lines[2].endswith(f" {bed.port}"), lines
    same(lines[3], p.pw_dir)


@check
def clean_descriptors(bed):
    # The program gets its three streams and nothing else of the server's.
    if sys.platform == "darwin":
        here = subprocess.run(["/bin/sh", "-c", "ls /dev/fd"], stdin=subprocess.DEVNULL, capture_output=True).stdout
        same(bed.ssh("/bin/sh -c 'ls /dev/fd'").stdout, here)
        return
    r = bed.ssh("ls -l /proc/self/fd | wc -l")
    same(r.stdout.strip(), b"5")  # a total line, 0, 1, 2 and ls's own


@check
def big_output(bed):
    n = 60_000_000
    r = bed.ssh(f"head -c {n} /dev/zero | tr '\\0' x")
    assert len(r.stdout) == n and r.stdout.count(b"x") == n, len(r.stdout)


@check
def big_input(bed):
    data = os.urandom(30_000_000)
    same(bed.ssh("sha256sum", input=data).stdout.split()[0].decode(), hashlib.sha256(data).hexdigest())


@check
def both_ways_slowly(bed):
    # A program that reads late, and a client that reads late: neither may lose or block for ever.
    data = os.urandom(6_000_000)
    r = bed.ssh("sleep 1; cat", input=data)
    same(hashlib.sha256(r.stdout).hexdigest(), hashlib.sha256(data).hexdigest())
    p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), f"{me()}@127.0.0.1", "head -c 20000000 /dev/zero"],
                         stdout=subprocess.PIPE)
    time.sleep(1.5)
    assert len(p.stdout.read()) == 20_000_000 and p.wait(20) == 0


@check
def unread_input(bed):
    # The program ends without reading what is sent.
    bed.ssh("exit 4", input=os.urandom(8_000_000), ok=4)


@check
def client_stops_reading(bed):
    # `ssh host 'cat big' | head`: the client says that it reads no more, OpenSSH's only to a server named OpenSSH.
    p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), f"{me()}@127.0.0.1", "cat /dev/zero"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    try:
        assert p.stdout.read(1000)
        p.stdout.close()
        assert p.wait(10) != 0
    finally:
        p.kill()
        p.wait()
    try:
        import paramiko
    except ImportError:
        raise Skip("no paramiko")

    def stop(c):
        m = paramiko.Message()
        m.add_byte(b"\x62")  # SSH_MSG_CHANNEL_REQUEST
        m.add_int(c.remote_chanid)
        m.add_string("eow@openssh.com")
        m.add_boolean(False)
        c.transport._send_user_message(m)

    def ended(c, seconds=10):
        assert c.status_event.wait(seconds), "the program still runs"
        return c.recv_exit_status()

    t = paramiko.Transport(socket.create_connection(("127.0.0.1", bed.port), 5))
    try:
        t.connect(username=me(), pkey=paramiko.Ed25519Key.from_private_key_file(str(bed.dir / "ed25519")))
        # The program ends, whether the client's window is full or not, and the channel with it.
        for wait in (0, 1):
            c = t.open_session()
            c.exec_command("cat /dev/zero; echo $? > " + str(bed.dir / f"cat{wait}"))
            assert c.recv(1000)
            time.sleep(wait)
            stop(c)
            ended(c)
            assert int((bed.dir / f"cat{wait}").read_text()) > 0
        # What the client sends still arrives.
        c = t.open_session()
        c.exec_command(f"cat > {bed.dir}/kept")
        stop(c)
        data = os.urandom(3_000_000)
        c.sendall(data)
        c.shutdown_write()
        same(ended(c), 0)
        assert (bed.dir / "kept").read_bytes() == data
        # A program at a terminal goes on, and can be interrupted.
        c = t.open_session()
        c.get_pty()
        c.exec_command("cat /dev/zero")
        assert c.recv(1000)
        stop(c)
        time.sleep(1)
        assert not c.exit_status_ready()
        c.sendall(b"\x03")
        ended(c)
        # A forwarded connection still takes what the client sends, and ends with it.
        with socket.create_server(("127.0.0.1", 0)) as there:
            there.settimeout(10)
            c = t.open_channel("direct-tcpip", there.getsockname(), ("127.0.0.1", 1))
            far, _ = there.accept()
            with far:
                far.settimeout(10)
                stop(c)
                c.sendall(b"hello")
                same(far.recv(100), b"hello")
                c.shutdown_write()
                same(far.recv(100), b"")
    finally:
        t.close()


@check
def rekeying(bed):
    data = os.urandom(12_000_000)
    for c in ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr"):
        r = bed.ssh("cat", more=["-c", c, "-o", "RekeyLimit=1M"], input=data)
        same(hashlib.sha256(r.stdout).hexdigest(), hashlib.sha256(data).hexdigest())


@check
def terminal(bed):
    out = on_terminal(["ssh", *bed.options(), "-tt", "-p", str(bed.port), f"{me()}@127.0.0.1"],
                      [b"stty size; tty; echo T=$TERM; stty -a | grep -o 'intr = [^;]*'\n", (b"intr = ^C", b"sleep 100\n"), b"\x03", b"echo after\n",
                       b"exit 5\n"])
    text = out[0].decode(errors="replace")
    for part in ("33 101", "/dev/ttys" if sys.platform == "darwin" else "/dev/pts/", "T=vt220", "intr = ^C", "after"):
        assert part in text, (part, text)
    assert out[1] == 5, out


def on_terminal(command, lines, rows=33, columns=101):
    """Types `lines`; one with a text before it waits for that text, for ^C drops what a slow shell has not read yet."""
    import fcntl
    import struct
    import termios
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "vt220"
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        os.execvp(command[0], command)
    out = b""
    deadline = time.time() + 25
    pending = list(lines)
    next_at = time.time() + 1.0
    while time.time() < deadline:
        if pending and time.time() >= next_at:
            wanted, line = pending[0] if isinstance(pending[0], tuple) else (b"", pending[0])
            if wanted in out:
                os.write(fd, line)
                pending.pop(0)
            next_at = time.time() + 0.5
        if select.select([fd], [], [], 0.1)[0]:
            try:
                b = os.read(fd, 65536)
            except OSError:
                break
            if not b:
                break
            out += b
    else:
        os.kill(pid, signal.SIGKILL)
    return out, os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


@check
def forced_command(bed):
    same(bed.ssh("uname -a", key="forced").stdout, b"forced: uname -a\n")
    r = bed.ssh("x", key="forced", more=["-tt"], ok=None)
    assert b"PTY allocation request failed" in r.stderr, r


@check
def several_sessions(bed):
    with tempfile.TemporaryDirectory() as d:
        control = ["-o", f"ControlPath={d}/c", "-o", "ControlMaster=auto", "-o", "ControlPersist=20"]
        bed.ssh("true", more=control)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            jobs = [pool.submit(bed.ssh, f"sleep 0.2; head -c 500000 /dev/zero | wc -c; echo {i}", more=control) for i in range(8)]
            for i, j in enumerate(jobs):
                same(j.result().stdout.split(), [b"500000", str(i).encode()])
        run(["ssh", *bed.options(), *control, "-O", "exit", "x"], ok=None)


@check
def scp_and_sftp(bed):
    with tempfile.TemporaryDirectory() as d:
        data = os.urandom(3_000_000)
        Path(d, "a").write_bytes(data)
        o = [*bed.options(), "-P", str(bed.port)]
        run(["scp", *o, f"{d}/a", f"{me()}@127.0.0.1:{d}/b"])
        run(["scp", *o, f"{me()}@127.0.0.1:{d}/b", f"{d}/c"])
        assert Path(d, "c").read_bytes() == data
        run(["scp", "-O", *o, f"{d}/a", f"{me()}@127.0.0.1:{d}/e"])
        assert Path(d, "e").read_bytes() == data
        run(["sftp", *o, "-b", "-", f"{me()}@127.0.0.1"], input=f"rename {d}/b {d}/f\nls {d}\n".encode())
        assert Path(d, "f").exists()
        # A folder, with modes and times, and a file taken up where it stopped.
        tree = Path(d, "tree/deep/er")
        tree.mkdir(parents=True)
        for i in range(300):
            (tree / f"n{i}").write_bytes(b"x" * i)
        os.chmod(tree / "n1", 0o751)
        os.utime(tree / "n2", (1_000_000_000, 1_000_000_001))
        run(["scp", "-pr", *o, f"{d}/tree", f"{me()}@127.0.0.1:{d}/copy"])
        run(["diff", "-r", f"{d}/tree", f"{d}/copy"])
        assert Path(d, "copy/deep/er/n1").stat().st_mode & 0o777 == 0o751
        assert Path(d, "copy/deep/er/n2").stat().st_mtime == 1_000_000_001
        Path(d, "part").write_bytes(data[:1_000_000])
        run(["sftp", *o, "-b", "-", f"{me()}@127.0.0.1"], input=f"reput {d}/a {d}/part\ndf {d}\ncp {d}/a {d}/cp\n".encode())
        assert Path(d, "part").read_bytes() == data == Path(d, "cp").read_bytes()


@check
def external_sftp_server(bed):
    if sftp_server() == "/nonexistent":
        raise Skip("no sftp-server")
    r = run(["sftp", *bed.options(), "-P", str(bed.port), "-s", "external", "-b", "-", f"{me()}@127.0.0.1"], input=b"pwd\n")
    assert b"Remote working directory" in r.stdout

@check
def forwarding(bed):
    r = bed.ssh(more=["-W", f"127.0.0.1:{bed.port}"], ok=None, stdin=subprocess.DEVNULL)
    assert r.stdout.startswith(b"SSH-2.0"), r


@check
def forwarding_to_a_name(bed):
    # Not `localhost`, which macOS knows without the libraries that look names up.
    name = socket.gethostname()
    if sys.platform == "darwin":
        name = run(["scutil", "--get", "LocalHostName"]).stdout.decode().strip() + ".local"
    with socket.create_server(("", 0)) as there:
        there.settimeout(10)
        port = there.getsockname()[1]
        try:
            socket.create_connection((name, port), 5).close()
        except OSError:
            raise Skip("this machine's name has no address")
        there.accept()[0].close()
        came = []

        def greet():
            c, _ = there.accept()
            came.append(True)
            c.close()

        t = threading.Thread(target=greet, daemon=True)
        t.start()
        r = bed.ssh(more=["-W", f"{name}:{port}"], ok=None, stdin=subprocess.DEVNULL)
        assert r.returncode == 0, r
        t.join(10)
        assert came


@check
def short_forwarded_connections(bed):
    # What a place sends before it closes at once must arrive: macOS drops it if the socket is passed on carelessly.
    with socket.create_server(("127.0.0.1", 0), backlog=128) as there, tempfile.TemporaryDirectory() as d:

        def greet():
            while True:
                try:
                    c, _ = there.accept()
                except OSError:
                    return
                c.sendall(b"hello")
                c.close()

        threading.Thread(target=greet, daemon=True).start()
        door = f"{d}/door"
        p = subprocess.Popen(["ssh", *bed.options(), "-p", str(bed.port), "-N", "-L", f"{door}:127.0.0.1:{there.getsockname()[1]}",
                              f"{me()}@127.0.0.1"], stdin=subprocess.DEVNULL)
        try:
            deadline = time.time() + 10
            while not os.path.exists(door):
                assert time.time() < deadline and p.poll() is None
                time.sleep(0.02)
            lost = 0
            for _ in range(300):
                with socket.socket(socket.AF_UNIX) as c:
                    c.settimeout(10)
                    c.connect(door)
                    came = b""
                    while b := c.recv(100):
                        came += b
                    lost += came != b"hello"
            assert lost == 0, f"{lost} of 300 lost what was sent"
        finally:
            p.terminate()
            p.wait()


@check
def dropbear_client(bed):
    if not shutil.which("dbclient"):
        raise Skip("no dbclient")
    with tempfile.TemporaryDirectory() as d:
        run(["dropbearconvert", "openssh", "dropbear", str(bed.dir / "ed25519"), f"{d}/id"])
        data = os.urandom(400_000)
        base = ["dbclient", "-y", "-y", "-i", f"{d}/id", "-p", str(bed.port)]
        same(run([*base, f"{me()}@127.0.0.1", "cat"], input=data).stdout, data)
        run([*base, f"{me()}@127.0.0.1", "exit 6"], ok=6)


@check
def putty_client(bed):
    if not shutil.which("plink") or not shutil.which("puttygen"):
        raise Skip("no plink or puttygen")
    with tempfile.TemporaryDirectory() as d:
        run(["puttygen", str(bed.dir / "ed25519"), "-O", "private", "-o", f"{d}/id.ppk"])
        shown = run([bed.server, "-t", "-f", str(bed.config)])  # the server is still sound
        assert shown.returncode == 0
        finger = run(["ssh-keygen", "-l", "-f", str(bed.dir / "host_ed25519.pub")]).stdout.split()[1].decode()
        data = os.urandom(400_000)
        env = dict(os.environ, HOME=d)
        r = run(["plink", "-batch", "-ssh", "-i", f"{d}/id.ppk", "-hostkey", finger, "-P", str(bed.port), f"{me()}@127.0.0.1", "cat"],
                input=data, env=env)
        same(r.stdout, data)


@check
def another_user(bed):
    if os.geteuid() != 0:
        raise Skip("not root")
    name = "ceesshtest"
    if subprocess.run(["id", name], capture_output=True).returncode != 0:
        raise Skip(f"no user {name}")
    r = bed.ssh("id -un; id -Gn; touch /root/x 2>&1 | grep -c denied; grep -c . /proc/self/status", user=name)
    lines = r.stdout.decode().split()
    assert lines[0] == name and lines[2] == "1", lines


@check
def strict_modes(bed):
    """A key file, or a directory above it, that others can write is not used."""
    with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
        os.chmod(d, 0o755)
        port = free_port()
        keys = Path(d, "in", "keys")
        keys.parent.mkdir(mode=0o755)
        shutil.copy(bed.dir / "ed25519.pub", keys)
        config = Path(d, "config")
        config.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {bed.dir}/host_ed25519\nAuthorizedKeysFile {keys}\n")
        p = subprocess.Popen([bed.server, "-De", "-f", str(config)], stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.4)
            go = ["ssh", *bed.options(), "-p", str(port), f"{me()}@127.0.0.1", "true"]
            # /var/tmp is writable by all, so a key under it is refused; one in the home directory is not.
            run(go, ok=255)
        finally:
            p.terminate()
            p.wait()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    a.add_argument("--only", default="")
    a.add_argument("--jobs", type=int, default=4)
    o = a.parse_args()
    folder = tempfile.mkdtemp(prefix="ceessh-interop-")
    bed = Bed(os.path.abspath(o.server), folder)
    chosen = [c for c in CHECKS if o.only in c.__name__]
    failed = 0
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(o.jobs) as pool:
        jobs = {pool.submit(c, bed): c for c in chosen}
        for j in concurrent.futures.as_completed(jobs):
            name = jobs[j].__name__
            try:
                j.result()
                print(f"ok       {name}", flush=True)
            except Skip as e:
                print(f"skipped  {name}: {e}", flush=True)
            except Exception as e:
                failed += 1
                print(f"FAILED   {name}: {type(e).__name__}: {e}", flush=True)
    bed.stop()
    if failed:
        print(f"{failed} of {len(chosen)} failed; the server's log is {folder}/log")
        sys.exit(1)
    shutil.rmtree(folder)
    print(f"{len(chosen)} checks, {time.time() - started:.0f} s")


main()
