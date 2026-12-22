#!/usr/bin/env python3
"""A/B the stage_scan_span fix: 14.10 SPLIT_TARGET->STAGE_VALIDATE pass rate before vs after a log line."""
import re, sys

LOG = "/home/ubuntu/ps5-host/logs/host.log"
BOUNDARY = int(sys.argv[1]) if len(sys.argv) > 1 else 222053

sid_re = re.compile(r"sid=([0-9a-f]{16})")

def analyze(lines, label):
    fw, split, validate = {}, set(), set()
    for ln in lines:
        m = sid_re.search(ln)
        if not m:
            continue
        s = m.group(1)
        if "HELLO" in ln:
            if "/14.00)" in ln: fw[s] = "14.00"
            elif "/14.10)" in ln: fw[s] = "14.10"
        if " SPLIT_TARGET " in ln: split.add(s)
        if " STAGE_VALIDATE " in ln: validate.add(s)
    for target in ("14.00", "14.10"):
        sids = set(s for s in fw if fw[s] == target)
        sp = len(split & sids)
        va = len(validate & sids)
        rate = 100*va/sp if sp else 0
        print(f"  [{label}] {target}: SPLIT_TARGET={sp:4d}  STAGE_VALIDATE={va:4d}  pass={rate:5.1f}%")

with open(LOG, errors="replace") as f:
    all_lines = f.readlines()

before = all_lines[max(0, BOUNDARY-60000):BOUNDARY]
after = all_lines[BOUNDARY:]
print(f"boundary line {BOUNDARY}; before={len(before)} lines, after={len(after)} lines\n")
print("=== BEFORE fix (span=128 everywhere) ===")
analyze(before, "pre")
print("=== AFTER fix (14.10 span=8) ===")
analyze(after, "post")
