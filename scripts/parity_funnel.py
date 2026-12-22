#!/usr/bin/env python3
"""Per-firmware stage funnel from host.log (read-only). Pinpoints where 14.10 diverges from 14.00."""
import re, sys

LOG = sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/ps5-host/logs/host.log"
TAIL = int(sys.argv[2]) if len(sys.argv) > 2 else 80000

# ordered chain stages (WebKit -> bridge -> kernel/ELF -> final)
STAGES = ["HELLO", "BOOT", "SETUP", "MIX_DONE", "RESOLVE", "LOAD_ENTER",
          "WINNER", "STRING_PRE", "CAL_DERIVED", "CAL_TARGET", "SPLIT_TARGET",
          "STAGE_VALIDATE", "STAGE_PRE_DECODE", "STAGE_DEC1", "STAGE_LOCATED",
          "STAGE_READY", "STACK_CAPTURED", "ROUNDTRIP_GATE", "PACKED_SELF_READ",
          "PIVOT_POST", "READER", "POC_RESULT",
          "P756A", "P756B", "P756C", "P756D", "P756S", "P756W", "P756KP", "P756JX",
          "VERDICT"]

sid_re = re.compile(r"sid=([0-9a-f]{16})")
fw = {}
reached = {st: set() for st in STAGES}

with open(LOG, errors="replace") as f:
    lines = f.readlines()[-TAIL:]

for ln in lines:
    m = sid_re.search(ln)
    if not m:
        continue
    s = m.group(1)
    if "HELLO" in ln:
        if "/14.00)" in ln or "5/14.00" in ln:
            fw[s] = "14.00"
        elif "/14.10)" in ln or "5/14.10" in ln:
            fw[s] = "14.10"
    for st in STAGES:
        # word-ish boundary so P756A doesn't match P756AB etc; tags are followed by space
        if (" " + st + " ") in ln or ("] " + st + " ") in ln or ("/" + st + " ") in ln:
            reached[st].add(s)

def col(target):
    sids = set(s for s in fw if fw[s] == target)
    base = len(sids & reached["HELLO"]) or 1
    out = []
    prev = None
    for st in STAGES:
        n = len(reached[st] & sids)
        pct = 100 * n / base
        drop = ""
        if prev is not None and prev > 0:
            d = 100 * (prev - n) / prev
            if d >= 15:
                drop = f"  <-- drop {d:.0f}%"
        out.append(f"  {st:17s} {n:4d}  {pct:5.1f}%{drop}")
        prev = n
    return sids, out

s00 = set(s for s in fw if fw[s] == "14.00")
s10 = set(s for s in fw if fw[s] == "14.10")
print(f"14.00 consoles(sid): {len(s00)}    14.10 consoles(sid): {len(s10)}\n")
_, c00 = col("14.00")
_, c10 = col("14.10")
print(f"{'STAGE':19s}{'14.00':>14s}        {'14.10':>8s}")
for a, b in zip(c00, c10):
    st = a.split()[0]
    n00 = a.split()[1]; p00 = a.split()[2]
    n10 = b.split()[1]; p10 = b.split()[2]
    flag00 = "DROP" if "drop" in a else ""
    flag10 = "DROP" if "drop" in b else ""
    print(f"  {st:17s} {n00:>5s} {p00:>6s} {flag00:4s}   |  {n10:>5s} {p10:>6s} {flag10:4s}")
