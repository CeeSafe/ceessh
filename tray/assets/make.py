#!/usr/bin/env python3
"""Draws the tray's three icons (32 by 32), a terminal's prompt on green, amber or grey, and the Windows programs' own,
the green one in every size that Windows asks for: install/windows/ceessh.ico. And the macOS apps', on the square that
icons have there: install/macos/ceessh.icns."""
import struct, zlib
from pathlib import Path
def distance(x, y, x1, y1, x2, y2):
    t = max(0, min(1, ((x - x1) * (x2 - x1) + (y - y1) * (y2 - y1)) / ((x2 - x1) ** 2 + (y2 - y1) ** 2)))
    return ((x - x1 - t * (x2 - x1)) ** 2 + (y - y1 - t * (y2 - y1)) ** 2) ** 0.5
# Where the corners' centres are, and their radius: the tray's and Windows', and macOS's.
FLAT = (7, 25, 8, 24, 6)
MAC = (8.9, 23.1, 8.9, 23.1, 5.775)
def pixel(x, y, colour, scale, box):
    left, right, top, bottom, radius = box
    # x and y are on the 32 by 32 drawing; an edge is one pixel of the picture wide.
    dx, dy = max(left - x, x - right, 0), max(top - y, y - bottom, 0)
    cover = max(0, min(1, (radius - (dx * dx + dy * dy) ** 0.5) * scale + 0.5))
    ink = min(distance(x, y, 8, 10, 14, 16), distance(x, y, 14, 16, 8, 22), distance(x, y, 17, 22.5, 24, 22.5))
    w = max(0, min(1, (1.6 - ink) * scale + 0.5))
    return bytes(round(c + (255 - c) * w) for c in colour) + bytes([round(255 * cover)])
def png(colour, n=32, box=FLAT):
    s = n / 32
    rows = b"".join(b"\0" + b"".join(pixel((x + 0.5) / s, (y + 0.5) / s, colour, s, box) for x in range(n)) for y in range(n))
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
def ico(colour, sizes):
    pictures = [png(colour, n) for n in sizes]
    head, at = struct.pack("<HHH", 0, 1, len(sizes)), 6 + 16 * len(sizes)
    for n, p in zip(sizes, pictures):
        head += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(p), at)
        at += len(p)
    return head + b"".join(pictures)
def icns(colour):
    # Each type's size in pixels; from ic11 on they are for screens with two pixels a point.
    types = (("icp4", 16), ("icp5", 32), ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic11", 32), ("ic12", 64),
             ("ic13", 256), ("ic14", 512), ("ic10", 1024))
    pictures = {n: png(colour, n, MAC) for n in {n for _, n in types}}
    body = b"".join(t.encode() + struct.pack(">I", 8 + len(pictures[n])) + pictures[n] for t, n in types)
    return b"icns" + struct.pack(">I", 8 + len(body)) + body
GREEN = (30, 142, 62)
for name, colour in (("running", GREEN), ("busy", (214, 130, 0)), ("off", (110, 114, 120))):
    (Path(__file__).parent / f"{name}.png").write_bytes(png(colour))
(Path(__file__).parents[2] / "install/windows/ceessh.ico").write_bytes(ico(GREEN, (16, 20, 24, 32, 40, 48, 64, 128, 256)))
(Path(__file__).parents[2] / "install/macos/ceessh.icns").write_bytes(icns(GREEN))
