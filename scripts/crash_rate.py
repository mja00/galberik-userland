#!/usr/bin/env python3
"""Measure silent-crash rate: sids that reach SPLIT_TARGET then emit NO further terminal beacon."""
import re, sys
LOG = "/home/ubuntu/ps5-host/logs/host.log"
BOUNDARY = int(sys.argv[1]) if len(sys.argv) > 1 else 222053
sid_re = re.compile(r"sid=([0-9a-f]{16})")
# beacons that prove the WebProcess survived PAST the validation scan
SURVIVED = [" STAGE_VALIDATE ", " STAGE_SCAN ", " VERDICT ", " STAGE_PRE_DECODE ",
            " POC_RESULT ", " STAGE_READY ", " P756", " CAL_UNSAFE "]

def analyze(lines, label):
    fw, split = {}, set()
    survived = set()
    for ln in lines:
        m = sid_re.search(ln)
        if not m: continue
        s = m.group(1)
        if "HELLO" in ln:
            if "/14.00)" in ln: fw[s] = "14.00"
            elif "/14.10)" in ln: fw[s] = "14.10"
        if " SPLIT_TARGET " in ln: split.add(s)
        if any(t in ln for t in SURVIVED): survived.add(s)
    for t in ("14.00", "14.10"):
        sids = set(s for s in fw if fw[s] == t)
        sp = split & sids
        crashed = sp - survived
        n = len(sp)
        c = len(crashed)
        print(f"  [{label}] {t}: SPLIT_TARGET={n:4d}  silent-crash={c:4d}  ({100*c/n if n else 0:.0f}%)  survived-scan={n-c:4d} ({100*(n-c)/n if n else 0:.0f}%)")

with open(LOG, errors="replace") as f:
    al = f.readlines()
print("=== BEFORE (span=128) ===")
analyze(al[max(0,BOUNDARY-60000):BOUNDARY], "pre")
print("=== AFTER (14.10 span=8) ===")
analyze(al[BOUNDARY:], "post")
