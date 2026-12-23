#!/usr/bin/env python3
"""
hostile.py - ceesshd against clients that break the protocol. Needs paramiko (pip install paramiko), whose transport is
used to get past the key exchange and then to send what it never would.

    python3 -I tools/hostile.py [--server unix/out/ceesshd]

Each case says how the connection must end. After all of them the server must still serve, and its log must hold no
failed CeeSafe check.
"""

import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import paramiko
from paramiko.message import Message

ROOT = Path(__file__).resolve().parents[1]


def s(b):
    b = b.encode() if isinstance(b, str) else b
    return struct.pack(">I", len(b)) + b


def packet(payload, pad=None):
    n = 8 - (len(payload) + 5) % 8
    n += 8 if n < 4 else 0
    n = n if pad is None else pad
    return struct.pack(">IB", len(payload) + 1 + n, n) + payload + bytes(n)


def kexinit(kex="curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com", host="ssh-ed25519", cipher="aes128-ctr",
            mac="hmac-sha2-256", zip_="none", follows=0, tail=b"\0\0\0\0"):
    lists = [kex, host, cipher, cipher, mac, mac, zip_, zip_, "", ""]
    return b"\x14" + bytes(16) + b"".join(s(x) for x in lists) + bytes([follows]) + tail


class Raw:
    def __init__(self, port, line=b"SSH-2.0-hostile\r\n"):
        self.sock = socket.create_connection(("127.0.0.1", port), 5)
        self.sock.settimeout(6)
        self.sock.sendall(line)

    def send(self, *payloads):
        for p in payloads:
            try:
                self.sock.sendall(packet(p))
            except OSError:
                return
            time.sleep(0.01)

    def rest(self):
        """Everything until the server closes; None if it does not."""
        out = b""
        try:
            while True:
                b = self.sock.recv(65536)
                if not b:
                    return out
                out += b
        except ConnectionResetError:
            return out
        except socket.timeout:
            return None


def must_close(name, raw, says=None):
    out = raw.rest()
    if out is None:
        return f"{name}: the server keeps the connection"
    if says and says.encode() not in out:
        return f"{name}: {says!r} is not in {out[-200:]!r}"
    return None


def before_keys(port):
    """Cases in the clear."""
    init = kexinit()
    ecdh = b"\x1e" + s(os.urandom(32))
    cases = {
        "http": (Raw(port, b"GET / HTTP/1.1\r\n\r\n"), [], "identification"),
        "ssh1": (Raw(port, b"SSH-1.5-old\r\n"), [], "identification"),
        "long line": (Raw(port, b"SSH-2.0-" + b"x" * 400), [], "identification"),
        "control characters": (Raw(port, b"SSH-2.0-a\x00b\r\n"), [], "identification"),
        "huge packet": (Raw(port, b"SSH-2.0-x\r\n" + struct.pack(">I", 0x7FFFFFFF) + bytes(16)), [], "packet length"),
        "tiny packet": (Raw(port, b"SSH-2.0-x\r\n" + struct.pack(">I", 1) + bytes(16)), [], "packet length"),
        "odd packet": (Raw(port, b"SSH-2.0-x\r\n" + struct.pack(">I", 13) + bytes(16)), [], "packet length"),
        "all padding": (Raw(port, b"SSH-2.0-x\r\n" + struct.pack(">IB", 12, 11) + bytes(11)), [], "malformed"),
        "short offer": (Raw(port), [init[:40]], "malformed"),
        "long offer": (Raw(port), [init + b"x"], "malformed"),
        "offer without a list": (Raw(port), [b"\x14" + bytes(16) + s("curve25519-sha256")], "malformed"),
        "nothing in common": (Raw(port), [kexinit(kex="diffie-hellman-group1-sha1")], "no matching"),
        "no cipher in common": (Raw(port), [kexinit(cipher="3des-cbc")], "no matching"),
        "no mac in common": (Raw(port), [kexinit(mac="hmac-md5")], "no matching"),
        "only compression": (Raw(port), [kexinit(zip_="zlib")], "no matching"),
        "two offers": (Raw(port), [init, init], "not allowed"),
        "new keys at once": (Raw(port), [b"\x15"], "not allowed"),
        "new keys too early": (Raw(port), [init, b"\x15"], "not allowed"),
        "value before offer": (Raw(port), [ecdh], "not allowed"),
        "short value": (Raw(port), [init, b"\x1e" + s(b"x" * 31)], "key exchange"),
        "zero value": (Raw(port), [init, b"\x1e" + s(bytes(32))], "key exchange"),
        "value of order one": (Raw(port), [init, b"\x1e" + s(b"\x01" + bytes(31))], "key exchange"),
        "point off the curve": (Raw(port), [kexinit(kex="ecdh-sha2-nistp256"), b"\x1e" + s(b"\x04" + b"\x11" * 64)], "key exchange"),
        "point at infinity": (Raw(port), [kexinit(kex="ecdh-sha2-nistp256"), b"\x1e" + s(b"\x00")], "key exchange"),
        # Terrapin: under strict key exchange nothing may be slipped in.
        "ignore in strict exchange": (Raw(port), [init, b"\x02" + s("x"), ecdh], "not allowed"),
        "ignore before the offer": (Raw(port), [b"\x02" + s("x"), init, ecdh], "not allowed"),
        "service before keys": (Raw(port), [kexinit(kex="curve25519-sha256"), b"\x05" + s("ssh-userauth")], "not allowed"),
        "login before keys": (Raw(port), [b"\x32" + s("root") + s("ssh-connection") + s("none")], "not allowed"),
    }
    bad = []
    for name, (raw, payloads, says) in cases.items():
        raw.send(*payloads)
        bad.append(must_close(name, raw, says))
    # Without the strict extension, SSH_MSG_IGNORE is allowed in the first exchange.
    raw = Raw(port)
    raw.send(b"\x02" + s("x"), kexinit(kex="curve25519-sha256"), b"\x02" + s("x"), ecdh)
    time.sleep(0.3)
    out = raw.sock.recv(65536)
    raw.sock.close()
    if b"ssh-ed25519\0\0\0 " not in out:
        bad.append("ignore without strict: no reply to the exchange")
    # A wrong guess (first_kex_packet_follows) is thrown away, and the exchange goes on.
    raw = Raw(port)
    raw.send(kexinit(kex="ecdh-sha2-nistp256", follows=1), b"\x1e" + s(b"wrong guess"))
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    raw.send(b"\x1e" + s(point))
    time.sleep(0.3)
    if b"ssh-ed25519\0\0\0 " not in raw.sock.recv(65536):
        bad.append("wrong guess: no reply to the exchange")
    raw.sock.close()
    return [b for b in bad if b]


def m(*parts):
    msg = Message()
    for p in parts:
        msg.packet.write(p if isinstance(p, bytes) else bytes([p]))
    return msg


def connected(port):
    t = paramiko.Transport(socket.create_connection(("127.0.0.1", port), 5))
    t.start_client(timeout=8)
    return t


def ends(t, seconds=4):
    end = time.time() + seconds
    while time.time() < end:
        if not t.is_active():
            return True
        time.sleep(0.02)
    return False


def after_keys(port, key, log):
    """Cases under encryption: which messages end the connection."""
    bad = []
    u32 = lambda n: struct.pack(">I", n)
    request = lambda user, service="ssh-connection", method="none", rest=b"": b"\x32" + s(user) + s(service) + s(method) + rest
    pub = key.asbytes()

    def said(name, t, log, before, seconds=4, says=(b"connection ended: ",)):
        # paramiko closes by itself on some answers, so the server's own word for the end is what counts.
        if not ends(t, seconds) or not any(x in log.read_bytes()[before:] for x in says):
            bad.append(f"{name}: the server did not end the connection")

    def fatal(name, *messages, **how):
        before = log.stat().st_size
        t = connected(port)
        for x in messages:
            try:
                t._send_message(m(x))
            except Exception:
                break
            time.sleep(0.02)
        said(name, t, log, before, **how)
        if t.is_authenticated():
            bad.append(f"{name}: LOGGED IN")
        t.close()

    service = b"\x05" + s("ssh-userauth")
    open_session = b"\x5a" + s("session") + u32(0) + u32(100000) + u32(32768)
    fatal("login without the service", request("root"))
    fatal("another service", b"\x05" + s("ssh-connection"))
    fatal("the service twice", service, service)
    fatal("a channel before logging in", service, open_session)
    fatal("a success message from the client", service, b"\x34")
    fatal("a success message, then a channel", b"\x34", open_session)
    fatal("another service in the login", service, request("root", service="x"))
    fatal("two users", service, request("root"), request("nobody"))
    fatal("a cut login", service, b"\x32" + s("root") + s("ssh-conn"))
    fatal("a user with a zero byte", service, request(b"ro\0ot"))
    fatal("a user that is not UTF-8", service, request(b"\xff\xfe"))
    fatal("a login with more after it", service, request("root") + b"x")
    # macOS waits after each wrong password, so LoginGraceTime may come before the last try.
    slow = {"seconds": 12, "says": (b"connection ended: ", b"timeout before authentication")} if sys.platform == "darwin" else {}
    fatal("too many tries", service, *[request("root", method="password", rest=b"\0" + s("x"))] * 10, **slow)
    fatal("too many questions", service, *[request("root")] * 40)
    keyed = lambda signature, algorithm="ssh-ed25519", blob=pub: request(
        "root", method="publickey", rest=b"\x01" + s(algorithm) + s(blob) + s(signature))
    wrong = [
        ("no signature", b""),
        ("a zero signature", s("ssh-ed25519") + s(bytes(64))),
        ("a short signature", s("ssh-ed25519") + s(b"x" * 63)),
        ("a signature of other data", s("ssh-ed25519") + s(key._signing_key.sign(b"other").signature)
            if hasattr(key, "_signing_key") and key._signing_key else s("ssh-ed25519") + s(os.urandom(64))),
        ("a signature under another name", s("ssh-rsa") + s(os.urandom(64))),
    ]
    for name, signature in wrong:
        fatal(name, service, *[keyed(signature)] * 5)
    fatal("an algorithm for another key", service, *[keyed(s("rsa-sha2-256") + s(bytes(64)), algorithm="rsa-sha2-256")] * 5)
    fatal("a key of zeros", service, *[keyed(s("ssh-ed25519") + s(bytes(64)), blob=s("ssh-ed25519") + s(bytes(32)))] * 5)
    fatal("a broken key", service, *[keyed(b"", blob=b"\0\0\0\xffx")] * 5)

    # A good signature from one session does not log in to another.
    captured = []
    t = connected(port)
    send = t._send_message
    t._send_message = lambda msg: (captured.append(msg.asbytes()), send(msg))[1]
    t.auth_publickey(me(), key)
    assert t.is_authenticated()
    replay = [c for c in captured if c[:1] == b"\x32" and b"publickey" in c][-1]
    t.close()
    fatal("a login replayed", service, *[replay] * 5)

    def session():
        t = connected(port)
        t.auth_publickey(me(), key)
        c = t.open_session()
        return t, c

    def fatal_after(name, *messages):
        before = log.stat().st_size
        t, c = session()
        for x in messages:
            try:
                t._send_message(m(x))
            except Exception:
                break
            time.sleep(0.02)
        said(name, t, log, before)
        t.close()

    fatal_after("a channel that is not there", b"\x5e" + u32(77) + s("x"))
    fatal_after("a request on no channel", b"\x62" + u32(9) + s("shell") + b"\1")
    fatal_after("a huge channel number", b"\x5e" + u32(0xFFFFFFFF) + s("x"))
    fatal_after("a window that overflows", b"\x5d" + u32(0) + u32(0xFFFFFFFF))
    fatal_after("data after close", b"\x61" + u32(0), b"\x5e" + u32(0) + s("x"))
    fatal_after("a cut request", b"\x62" + u32(0) + s("exec") + b"\1" + u32(50) + b"ls")
    fatal_after("a request with more after it", b"\x62" + u32(0) + s("shell") + b"\1x")
    fatal_after("new keys out of order", b"\x15")

    # More data than the window allows, to a program that does not read.
    t, c = session()
    c.exec_command("sleep 30")
    try:
        for _ in range(80):
            t._send_message(m(b"\x5e" + u32(0) + s(bytes(32000))))
    except Exception:
        pass
    if not ends(t, 6):
        bad.append("a flooded window: the connection goes on")
    t.close()

    # What must not end it: an unknown message, unknown requests, a data-less channel, a client that goes quietly.
    t, c = session()
    t._send_message(m(b"\xc8abc"))
    t._send_message(m(b"\x50" + s("nonsense@example.com") + b"\1"))
    t._send_message(m(b"\x62" + u32(0) + s("nonsense") + b"\0" + b"more"))
    t._send_message(m(b"\x5a" + s("nonsense") + u32(5) + u32(1000) + u32(1000)))
    c.exec_command("echo fine")
    if c.makefile().read() != b"fine\n":
        bad.append("harmless messages: the session does not work after them")
    kept = []
    for _ in range(12):
        try:
            kept.append(t.open_session(timeout=3))
        except paramiko.ChannelException:
            break
    else:
        bad.append("MaxSessions: twelve sessions were opened")
    t.close()

    # A place that is not there, channels of a kind that a client may not open, and names of no use.
    t, c = session()
    for kind, rest in (("direct-tcpip", ("127.0.0.1", 1)), ("direct-tcpip", ("a" * 5000, port)),
                       ("forwarded-tcpip", ("127.0.0.1", port)), ("x11", ("a", 1))):
        try:
            t.open_channel(kind, rest, ("127.0.0.1", 1), timeout=3)
            bad.append(f"{kind} to {rest!r:.40} was opened")
        except paramiko.ChannelException:
            pass
    t.close()
    return bad


def me():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def main():
    import logging
    logging.getLogger('paramiko').addHandler(logging.NullHandler())
    logging.getLogger('paramiko').propagate = False
    a = argparse.ArgumentParser()
    a.add_argument("--server", default=str(ROOT / "unix/out/ceesshd"))
    o = a.parse_args()
    server = os.path.abspath(o.server)
    d = tempfile.mkdtemp(prefix="ceessh-hostile-")
    subprocess.run([server, "-K", f"{d}/host"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/id"], check=True)
    with socket.socket() as x:
        x.bind(("127.0.0.1", 0))
        port = x.getsockname()[1]
    Path(d, "config").write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPerSourcePenalties no\nMaxStartups 500\nAuthorizedKeysFile {d}/id.pub\n"
                                 "StrictModes no\nLoginGraceTime 4\nMaxAuthTries 4\n")
    log = open(f"{d}/log", "wb")
    p = subprocess.Popen([server, "-De", "-f", f"{d}/config"], stderr=log)
    time.sleep(0.4)
    key = paramiko.Ed25519Key.from_private_key_file(f"{d}/id")
    bad = []
    try:
        quiet = Raw(port)
        started = time.time()
        bad += before_keys(port)
        bad += after_keys(port, key, Path(d, "log"))
        if quiet.rest() is None and time.time() - started > 6:
            bad.append("LoginGraceTime: a quiet client is kept")
        t = connected(port)
        t.auth_publickey(me(), key)
        t.close()
    finally:
        p.terminate()
        p.wait()
    text = Path(d, "log").read_text(errors="replace")
    if "panic" in text or "Sanitizer" in text:
        bad.append("a CeeSafe check failed: " + "; ".join(x for x in text.split("\n") if "panic" in x)[:600])
    for b in bad:
        print("FAILED  ", b)
    print(f"{'FAILED' if bad else 'ok'}: the server's log is {d}/log")
    sys.exit(1 if bad else 0)


main()
