#!/usr/bin/env python3
"""Self-correcting F7 bench driver.

The User's Guide page CANNOT self-reload: a fresh heap requires backing OUT
(circle -> kills the WebProcess) and re-entering (cross). This script drives that
cycle, using OCR on the HDMI feed to know the real screen state so it never
presses blindly, and reads the timestamped host.log for each verdict. All input
and navigation goes through ps5nav (see the ps5nav-console-control skill).

States (via tesseract OCR of the HDMI snapshot):
  MENU        - "Discover Tips" visible -> on the Guide & Tips menu, ready to enter
  IN_GUIDE    - "Reload" bottom bar / probe console text -> inside the WebView
  USER_SELECT - "Who's using" / a profile name -> console rebooted after a panic
  UNKNOWN     - anything else (dark/loading/transition)

Usage: python3 drive_f7.py [attempts]   (default 20)
"""
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
HOST_LOG = os.path.join(ROOT, "logs", "host.log")
HDMI_URL = "http://192.168.48.52:8090/snapshot.jpg"
PS5NAV = os.path.expanduser("~/.local/share/ps5ocr/venv/bin/ps5nav")
SNAP = "/tmp/drive_f7_snap.jpg"
VERDICT_RE = re.compile(r"F7KRW RESULT|STAGE_STOP\||INCONCLUSIVE_CAL")
PANIC_CAP = 12   # ~2 boots per HIT; allow several auto-recovered reboots before giving up
ARM_FILE = os.path.join(os.path.dirname(HOST_LOG), "f7_arm")   # host.py bakes this into the probe: "1"=groom, else leak-only


def set_arm(on):
    try:
        with open(ARM_FILE, "w") as f:
            f.write("1" if on else "0")
    except Exception:
        pass


def nav(*args, timeout=240):
    """Run one ps5nav command; returns its exit code (None on timeout). Failures print ps5nav's last line."""
    try:
        r = subprocess.run([PS5NAV, "--wait-lock", "120", *[str(a) for a in args]],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("    -> ps5nav %s timed out" % " ".join(args), flush=True)
        return None
    if r.returncode != 0:
        last = (r.stderr or r.stdout).strip().splitlines()
        print("    -> ps5nav %s rc=%d: %s" % (" ".join(args), r.returncode, last[-1] if last else ""), flush=True)
    return r.returncode


def recover_from_panic(timeout=420):
    """NOSIGNAL is either a WebProcess crash (console and pad stay up) or a kernel panic (console reboots and
    the USB-powered pad Pi cold-boots ~30 s after it). ps5nav clears the PS prompt, user picker and crash
    dialog itself, so keep retrying `goto guide` until the pad is reachable. Returns True if parked at MENU."""
    end = time.time() + timeout
    while time.time() < end:
        if nav("goto", "guide") == 0:
            return True
        time.sleep(20)
    return False


def snapshot():
    try:
        subprocess.run(["curl", "-s", "-m", "5", "-o", SNAP, HDMI_URL],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        return os.path.getsize(SNAP) if os.path.exists(SNAP) else 0
    except Exception:
        return 0


def ocr():
    # tesseract here has no eng data; afr is Latin-script and reads English UI text.
    # PS5 UI is light-on-dark, so threshold+negate to black-on-white first.
    proc = "/tmp/drive_f7_ocr.png"
    try:
        subprocess.run(["magick", SNAP, "-colorspace", "Gray", "-threshold", "60%",
                        "-negate", proc], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=10)
        out = subprocess.run(["tesseract", proc, "-", "--psm", "6", "-l", "afr"],
                             capture_output=True, text=True, timeout=15)
        return out.stdout
    except Exception:
        return ""


def detect_state():
    size = snapshot()
    txt = ocr().lower()
    # Panic = console drops HDMI; the Elgato capture box shows a STATIC "elgato / No Signal" placeholder
    # (byte-identical, ~14934 B). The driver's afr OCR mangles "elgato"->"elgatq", so match the "elgat"
    # prefix, the no-signal text, OR the fixed placeholder size.
    if "elgat" in txt or "no signal" in txt or "no si" in txt or (size and abs(size - 14934) < 160):
        return "NOSIGNAL", size, txt
    if "discover tips" in txt or ("user's guide" in txt and "guide and tips" in txt):
        return "MENU", size, txt
    if "who's using" in txt or "who is using" in txt:
        return "USER_SELECT", size, txt
    if "security of the page" in txt or "display the page" in txt or "certificate provided" in txt:
        return "CERT", size, txt
    if "reload" in txt or "zoom" in txt or "trigger" in txt or "agent:" in txt or "pid =" in txt:
        return "IN_GUIDE", size, txt
    return "UNKNOWN", size, txt


def loglen():
    try:
        with open(HOST_LOG, "r", errors="replace") as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


def tail_since(mark):
    try:
        with open(HOST_LOG, "r", errors="replace") as f:
            return f.readlines()[mark:]
    except Exception:
        return []


def wait_verdict(mark, timeout=60):
    """Poll host.log for a fresh F7KRW RESULT / STAGE_STOP after `mark`.
    Returns (verdict_line, groom_line, slide) where slide is 'OK' | 'STALE' | ''."""
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(2)
        lines = tail_since(mark)
        hits = [ln.rstrip("\n") for ln in lines if VERDICT_RE.search(ln)]
        if hits:
            groom = [ln.rstrip("\n") for ln in lines if "F7KRW groom" in ln]
            slide_lines = [ln for ln in lines if "F7KRW stage=" in ln and "slide=" in ln]
            slide = ""
            if slide_lines:
                slide = "OK" if "slide=OK" in slide_lines[-1] else ("STALE" if "slide=STALE" in slide_lines[-1] else "")
            return hits[-1], (groom[-1] if groom else ""), slide
    return None, "", ""


def reach_menu():
    """Park on the Guide & Tips page with User's Guide focused (MENU), from wherever we are."""
    if detect_state()[0] == "MENU":
        return True
    return nav("goto", "guide") == 0


def main():
    attempts = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    hits = 0
    panics = 0
    # Arm protocol: start every boot DISARMED (leak-only). The groom is only enabled after a load reports
    # slide=OK (this boot's slide confirmed), so no boot is ever wasted on an immediate stale-slide panic.
    armed = False
    set_arm(False)

    def reboot(reason):
        nonlocal armed
        print("    -> %s. Recovering; disarming until slide reconfirmed." % reason, flush=True)
        armed = False
        set_arm(False)
        return recover_from_panic()

    for n in range(1, attempts + 1):
        st0, _, _ = detect_state()
        if st0 == "NOSIGNAL":
            panics += 1
            print("[%d] PANIC #%d: console dropped HDMI." % (n, panics), flush=True)
            if panics >= PANIC_CAP or not reboot("panic"):
                print("    -> stopping (cap or recovery failed).", flush=True)
                break
            continue
        if not reach_menu():
            st, _, _ = detect_state()
            if st == "NOSIGNAL":
                panics += 1
                print("[%d] PANIC #%d during navigation." % (n, panics), flush=True)
                if panics >= PANIC_CAP or not reboot("panic"):
                    print("    -> stopping (cap or recovery failed).", flush=True)
                    break
                continue
            print("[%d] could not reach MENU, skipping" % n, flush=True)
            continue
        phase = "GROOM" if armed else "leak"
        mark = loglen()
        nav("press", "cross", timeout=60)                # enter -> fresh WebProcess/heap
        # Entering raises an HTTPS cert warning (combined_launcher hijack). Accept it with a second Cross.
        for _ in range(4):
            time.sleep(2)
            st, _, _ = detect_state()
            if st == "CERT":
                nav("press", "cross", timeout=60)        # "Yes" -> display page
                time.sleep(2)
                break
            if st in ("IN_GUIDE", "NOSIGNAL"):
                break
        verdict, groom, slide = wait_verdict(mark, timeout=60)
        if verdict is None:
            st, size, _ = detect_state()
            print("[%d] NO VERDICT state=%s size=%d phase=%s" % (n, st, size, phase), flush=True)
            if st == "NOSIGNAL":
                panics += 1
                print("    -> PANIC #%d." % panics, flush=True)
                if panics >= PANIC_CAP or not reboot("panic"):
                    print("    -> stopping (cap or recovery failed).", flush=True)
                    break
            continue
        if "INCONCLUSIVE_CAL" in verdict or re.search(r"STAGE_STOP\|[A-Z_]*(?:ERRNO|STRERROR)_GOT", verdict):
            m = re.search(r"INCONCLUSIVE_CAL[^|]*|STAGE_STOP\|[^ ]*", verdict)
            print("[%d] cal-flake, retry: %s" % (n, m.group(0) if m else "?"), flush=True)
            continue
        if not armed:
            # Leak-only load: no groom ran. Arm once this boot's slide is confirmed fresh.
            if slide == "OK":
                armed = True
                set_arm(True)
                print("[%d] slide=OK -> ARMED (next load grooms with a fresh slide)" % n, flush=True)
            else:
                print("[%d] confirming slide (slide=%s); staying disarmed" % (n, slide or "?"), flush=True)
            continue
        # Armed groom load: real data.
        this = re.search(r"this=\w+", verdict)
        ts = re.match(r"\[[0-9:.]+\]", verdict)
        g = re.search(r"nfill=[0-9]+ nsock=[0-9]+ extra=[0-9]+.*?fireRet=\[[0-9]*\]", groom)
        tag = this.group(0) if this else "?"
        print("[%d] %s :: %s | slide=%s | %s" % (n, ts.group(0) if ts else "", tag, slide, g.group(0) if g else ""), flush=True)
        if slide == "STALE":
            # Slipped stale between confirm and groom (e.g. a reboot): disarm and reconfirm, no data.
            armed = False
            set_arm(False)
            print("    -> slide went STALE; disarming to reconfirm", flush=True)
            continue
        if this and this.group(0) == "this=HIT":
            hits += 1
            print("    ***** HIT ***** %s" % verdict, flush=True)
            break
    set_arm(False)
    print("DONE attempts_run=%d hits=%d panics=%d" % (n, hits, panics), flush=True)


if __name__ == "__main__":
    main()
