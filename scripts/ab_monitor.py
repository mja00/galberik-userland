#!/usr/bin/env python3
"""Live monitor for the FD17_DUAL_DONOR fleet A/B on the public ps5-host log.

Treatment = sessions whose P756C beacon carries dualDonor=1; control = the rest.
Compares ready rate, R15-band population (tbB), run-formation and root, and flags a
PANIC PROXY: treatment sessions that reach P756C then go silent (no later beacon) at a
higher rate than control -> the groom change may be crashing consoles -> kill the switch.

Usage: sudo python3 ab_monitor.py /opt/ps5-host/logs/host.log [--since HH:MM]
"""
import re
import sys
from collections import defaultdict

args = [a for a in sys.argv[1:] if not a.startswith("--")]
LOG = args[0] if args else "/opt/ps5-host/logs/host.log"
since = None
for a in sys.argv[1:]:
    if a.startswith("--since"):
        since = a.split("=", 1)[1] if "=" in a else None

sid_re = re.compile(rb"sid=([0-9a-f]+)")
ts_re = re.compile(rb"^\[(\d\d:\d\d:\d\d)")
marker_re = re.compile(rb"\] (P756[A-Z$]|VERDICT|POC_DONE|LOAD_ENTER)\b")


def num(line, key):
    m = re.search(rb"\b" + re.escape(key) + rb"=(-?\d+)", line)
    return int(m.group(1)) if m else None


class S:
    __slots__ = ("firstDup", "treat", "ready", "root", "slotHit",
                 "tbB", "sawC", "lastMarker")

    def __init__(self):
        self.firstDup = None
        self.treat = 0
        self.ready = 0
        self.root = 0
        self.slotHit = 0
        self.tbB = None
        self.sawC = 0
        self.lastMarker = None


sess = defaultdict(S)
serve_treat = serve_total = 0
with open(LOG, "rb") as f:
    for line in f:
        if since:
            mt = ts_re.search(line)
            if mt and mt.group(1).decode() < since:
                continue
        if b"] ab index " in line:
            serve_total += 1
            if b"dualDonor=1" in line:
                serve_treat += 1
            continue
        m = sid_re.search(line)
        if not m:
            continue
        s = sess[m.group(1)]
        fd = num(line, b"firstDup")
        if fd is not None and s.firstDup is None:
            s.firstDup = fd
        if b"dualDonor=1" in line:
            s.treat = 1
        if b"ready=1" in line:
            s.ready = 1
        if b"rootFinal=1" in line:
            s.root = 1
        slot = num(line, b"slot")
        if slot is not None and slot >= 0:
            s.slotHit = 1
        tb = num(line, b"tbB")
        if tb is not None:
            s.tbB = tb if s.tbB is None else max(s.tbB, tb)
        if b"P756C" in line:
            s.sawC = 1
        mk = marker_re.search(line)
        if mk:
            s.lastMarker = mk.group(1).decode()


def med(xs):
    xs = sorted(x for x in xs if x is not None)
    return xs[len(xs) // 2] if xs else float("nan")


print(f"serve-time A/B: {serve_treat}/{serve_total} index loads injected "
      f"({(serve_treat/serve_total*100 if serve_total else 0):.1f}%)\n")

for fdlabel, fdset in (("fd14", {14, 15}), ("fd17", {17, 18}), ("all", None)):
    grp = [s for s in sess.values()
           if fdset is None or (s.firstDup in fdset)]
    for arm, pred in (("CONTROL", lambda s: not s.treat),
                      ("TREAT  ", lambda s: s.treat)):
        g = [s for s in grp if pred(s)]
        if not g:
            continue
        n = len(g)
        rdy = sum(s.ready for s in g)
        rt = sum(s.root for s in g)
        formed = sum(s.slotHit for s in g)
        tbBs = [s.tbB for s in g if s.ready]
        # panic proxy: reached P756C but last beacon IS P756C (nothing after) => stalled/crashed
        silent = sum(1 for s in g if s.sawC and s.lastMarker == "P756C")
        print(f"{fdlabel:4s} {arm}: n={n:5d} ready={rdy/n*100:5.1f}% "
              f"formed-run={formed/n*100:5.1f}% root={rt/n*100:5.2f}% "
              f"tbB(ready)med={med(tbBs):>4} silent-after-C={silent/n*100:4.1f}%")
    print()
