#!/usr/bin/env python3
"""Draws the tray's three icons (32 by 32): a terminal's prompt on green, amber or grey."""
import struct, zlib
from pathlib import Path
N = 32
def distance(x, y, x1, y1, x2, y2):
    t = max(0, min(1, ((x - x1) * (x2 - x1) + (y - y1) * (y2 - y1)) / ((x2 - x1) ** 2 + (y2 - y1) ** 2)))
    return ((x - x1 - t * (x2 - x1)) ** 2 + (y - y1 - t * (y2 - y1)) ** 2) ** 0.5
def pixel(x, y, colour):
    dx, dy = max(7 - x, x - 25, 0), max(8 - y, y - 24, 0)
    box = max(0, min(1, 6.5 - (dx * dx + dy * dy) ** 0.5))
    ink = min(distance(x, y, 8, 10, 14, 16), distance(x, y, 14, 16, 8, 22), distance(x, y, 17, 22.5, 24, 22.5))
    w = max(0, min(1, 2.1 - ink))
    return bytes(round(c + (255 - c) * w) for c in colour) + bytes([round(255 * box)])
def png(colour):
    rows = b"".join(b"\0" + b"".join(pixel(x + 0.5, y + 0.5, colour) for x in range(N)) for y in range(N))
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", N, N, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
for name, colour in (("running", (30, 142, 62)), ("busy", (214, 130, 0)), ("off", (110, 114, 120))):
    (Path(__file__).parent / f"{name}.png").write_bytes(png(colour))
