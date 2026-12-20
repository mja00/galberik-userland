#!/usr/bin/env python3
# OCR-verified loader bring-up loop: reload (Circle -> verify guide -> Cross),
# wait for each attempt's terminal VERDICT, stop the instant :9021 opens.
import socket, subprocess, sys, time, os

PS5 = "192.168.48.93"
PORT = 9021
NAV = os.path.expanduser("~/.local/share/ps5ocr/venv/bin/ps5nav")
LOG = "galberik-userland/logs/host.log"
MAX = int(sys.argv[1]) if len(sys.argv) > 1 else 60


def port_open(host, port, t=3):
    try:
        with socket.create_connection((host, port), timeout=t):
            return True
    except OSError:
        return False


def nav(*args, t=45):
    try:
        r = subprocess.run([NAV, *args], capture_output=True, text=True, timeout=t)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def screen_of(out):
    for line in out.splitlines():
        if line.startswith("screen:"):
            return line.split(":", 1)[1].strip()
    if "screen " in out:  # the one-line form
        return "seen"
    return "?"


def log_size():
    try:
        return os.path.getsize(LOG)
    except OSError:
        return 0


def new_log(since):
    try:
        with open(LOG, "rb") as f:
            f.seek(since)
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def flush(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


flush(f"DRIVE loader bring-up, max={MAX}")
if port_open(PS5, PORT):
    flush("LOADER UP already (:9021 open)")
    sys.exit(0)

for i in range(1, MAX + 1):
    if port_open(PS5, PORT):
        flush(f"#{i} LOADER UP (:9021 open)")
        sys.exit(0)

    # reload: Circle (back to guide menu), verify we left the webview, then Cross,
    # then CONFIRM a fresh BOOT beacon (the probe actually started). If not,
    # re-plan with goto guide-open so the cycle is never wasted.
    nav("press", "circle")
    for _ in range(8):  # up to ~12s for the menu to settle
        time.sleep(1.5)
        scr = screen_of(nav("where"))
        if scr in ("guide", "unknown", "settings_page"):
            break
        if scr == "webview":
            continue

    mark = log_size()
    nav("press", "cross")  # reopen -> fresh probe attempt
    # confirm the probe started (new BOOT); else re-plan once with goto guide-open
    booted = False
    for _ in range(8):
        time.sleep(1.0)
        if "beacon BOOT" in new_log(mark):
            booted = True
            break
    if not booted:
        mark = log_size()
        nav("goto", "guide-open", t=70)
        for _ in range(8):
            time.sleep(1.0)
            if "beacon BOOT" in new_log(mark):
                booted = True
                break
    if not booted:
        flush(f"#{i} probe did not start (no BOOT) -> retry")
        continue

    # Each page-load = ONE fast attempt whose verdict is the P756$ summary
    # (ready=/hit=/elfOk=/rootFinal=). Authoritative success = :9021 open or
    # elfOk=1/rootFinal=1. A miss (ready=0/hit=-1) reloads immediately.
    outcome = None
    for t in range(55):  # verdict can lag when the ncand=0 path loops slowly
        time.sleep(1.0)
        if port_open(PS5, PORT):
            flush(f"#{i} LOADER UP (:9021 open) <<< t={t}s")
            sys.exit(0)
        chunk = new_log(mark)
        for ln in chunk.splitlines():
            # authoritative verdict
            if "beacon P756$" in ln:
                win = "elfOk=1" in ln or "rootFinal=1" in ln
                rdy = "ready=1" in ln
                hit = "hit=-1" not in ln
                if win:
                    outcome = "WIN"
                    flush(f"#{i} P756$ WIN (elfOk/rootFinal) -> waiting for :9021")
                else:
                    outcome = f"miss(ready={1 if rdy else 0},hit={'y' if hit else '-1'})"
            # early dead-groom miss: no candidates -> reload now, don't wait for P756$
            elif "beacon P756F" in ln and "ncand=0" in ln and "ready=0" in ln:
                outcome = "miss(ncand=0)"
        if outcome:
            break
    if outcome == "WIN":
        # give the elfldr+socksrv spawn a moment to bind :9021
        for _ in range(15):
            time.sleep(1.0)
            if port_open(PS5, PORT):
                flush(f"#{i} LOADER UP <<<")
                sys.exit(0)
        flush(f"#{i} WIN verdict but :9021 not open -> reload (spawn fail candidate)")
    else:
        flush(f"#{i} {outcome or 'no-verdict'} -> reload")

flush("MAX reached without loader")
sys.exit(1)
