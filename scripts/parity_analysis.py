#!/usr/bin/env python3
"""Read-only parity analysis of host.log: 14.00 vs 14.10 funnel, WebKit->kernel split, IP dedup."""
import re, sys, collections

LOG = sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/ps5-host/logs/host.log"
TAIL = int(sys.argv[2]) if len(sys.argv) > 2 else 40000

sid_re = re.compile(r"sid=([0-9a-f]{16})")
ip_re = re.compile(r"ip=([0-9.]+)")
cell_re = re.compile(r"cell=(\d+)")
pid_re = re.compile(r"VERDICT (\d+)")
kern_re = re.compile(r"P75[67][A-Z0-9]*")

fw, cell, branch, ip = {}, {}, {}, {}
reached_cal, reached_kernel = set(), set()
outcome = {}

with open(LOG, errors="replace") as f:
    lines = f.readlines()[-TAIL:]

for ln in lines:
    m = sid_re.search(ln)
    if not m:
        continue
    s = m.group(1)
    im = ip_re.search(ln)
    if im:
        ip[s] = im.group(1)
    if "HELLO" in ln:
        if "/14.00)" in ln or "5/14.00" in ln:
            fw[s] = "14.00"
        elif "/14.10)" in ln or "5/14.10" in ln:
            fw[s] = "14.10"
    if "CAL_DERIVED" in ln:
        reached_cal.add(s)
        cm = cell_re.search(ln)
        if cm:
            cell[s] = int(cm.group(1))
        bm = re.search(r"branch=(\w+)", ln)
        if bm:
            branch[s] = bm.group(1)
    if kern_re.search(ln):
        reached_kernel.add(s)
    if pid_re.search(ln):
        outcome[s] = "ROOT"
    elif "STAGE_ADDRESS_VALIDATION" in ln:
        outcome.setdefault(s, "STAGE_FAIL")
    elif "CAL_UNSAFE" in ln or "phase-unresolved" in ln:
        outcome.setdefault(s, "CAL_UNSAFE")

def funnel(target):
    sids = [s for s in fw if fw[s] == target]
    cal = [s for s in sids if s in reached_cal]
    kern = [s for s in sids if s in reached_kernel]
    root = [s for s in sids if outcome.get(s) == "ROOT"]
    print(f"\n=== {target}  (by run/sid) ===")
    print(f"  HELLO:{len(sids)}  CAL_DERIVED:{len(cal)}  kernel(P756+):{len(kern)}  ROOT:{len(root)}")
    if cal:
        print(f"  CAL->kernel: {100*len(kern)/len(cal):.0f}%   kernel->ROOT: {100*len(root)/max(1,len(kern)):.0f}%   CAL->ROOT: {100*len(root)/len(cal):.0f}%")
    # where do CAL-reaching non-root runs stall?
    stalled = [s for s in cal if outcome.get(s) != "ROOT"]
    reached_k_norooted = [s for s in stalled if s in reached_kernel]
    never_k = [s for s in stalled if s not in reached_kernel]
    print(f"  non-root CAL runs: {len(stalled)}  | reached kernel but no root: {len(reached_k_norooted)}  | never reached kernel: {len(never_k)}")
    # dedup by IP: best outcome per console
    consoles = collections.defaultdict(list)
    for s in sids:
        consoles[ip.get(s, "?")].append(s)
    rank = {"ROOT": 3, "STAGE_FAIL": 1, "CAL_UNSAFE": 1}
    rooted_consoles = 0
    for cip, ss in consoles.items():
        if any(outcome.get(s) == "ROOT" for s in ss):
            rooted_consoles += 1
    print(f"  distinct consoles(IP): {len(consoles)}  | consoles that EVER rooted: {rooted_consoles}")

funnel("14.00")
funnel("14.10")
