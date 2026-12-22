#!/usr/bin/env python3
"""Whether the time that new cryptography takes depends on its secrets: dudect's test of a fixed secret against random ones.

    tools/timing.py [--samples N] [target ...]        N is for the fast targets; the slow ones take fewer

Welch's t between the two classes' times, on all of them and on those below each of a hundred percentiles, which leaves
out what interrupts did. Above 4.5 is evidence that the time depends on the secret. `control` leaks on purpose and has to be
found. Needs a quiet machine. ceetls has its own such test for the rest of the cryptography.
"""
import argparse, math, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SLOWER = {"control": 1, "umac": 1, "aes192": 2, "mlkem": 4, "sntrup": 20, "p521-share": 60, "p521-public": 60, "p521-sign": 80, "group14": 60}


def welch(a, b):
    if len(a) < 100 or len(b) < 100: return 0.0
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    d = math.sqrt(sum((x - ma) ** 2 for x in a) / (len(a) - 1) / len(a) + sum((x - mb) ** 2 for x in b) / (len(b) - 1) / len(b))
    return (ma - mb) / d if d else 0.0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=100000)
    p.add_argument("targets", nargs="*", default=list(SLOWER))
    o = p.parse_args()
    subprocess.run(["ceesafec", "test", "--filter", "timing"], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    bad = 0
    for target in o.targets:
        n = max(o.samples // SLOWER[target], 500)
        # As `ceesafec test` runs one test of the program that it built above.
        out = subprocess.run([ROOT / "out/ceessh-tests", "--ceesafe-test", "timing", "0", "0", "600000"], cwd=ROOT, text=True,
                             env={**os.environ, "CEESSH_TIMING": f"{target} {n}"}, capture_output=True)
        found = [(int(m[1]), int(m[2])) for m in re.finditer(r"^\s*([01]) (\d+)$", out.stdout, re.M)]
        if len(found) != n: sys.exit(f"{target}: {out.stdout[-500:]}{out.stderr[-500:]}")
        times = sorted(t for _, t in found)
        worst, limit = 0.0, None
        for crop in [None] + [times[int(len(times) * (1 - 0.5 ** (10 * (i + 1) / 100)))] for i in range(100)]:
            a, b = ([t for c, t in found if c == k and (crop is None or t < crop)] for k in (0, 1))
            if abs(t := welch(a, b)) > abs(worst): worst = t
        leaks = abs(worst) >= 4.5
        good = leaks == (target == "control")
        bad += not good
        print(f"{'ok      ' if good else 'LOOK    '} {target}: t = {worst:.1f}, {n} samples of {times[n // 2] / 1000:.1f} us", flush=True)
    sys.exit(1 if bad else 0)


main()
