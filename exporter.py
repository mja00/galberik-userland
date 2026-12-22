#!/usr/bin/env python3
"""Prometheus exporter for the PS5 tester host.

Tails host.log (exploit beacons, HEN pulls, panel activity) and dns.log
([DNS] spoof/block/fwd) and serves /metrics on 127.0.0.1:9109 for Prometheus.
Stdlib only. Per-sid dedup so a run that emits many beacons counts once.
"""
import http.server
import os
import re
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
HOST_LOG = os.path.join(ROOT, "logs", "host.log")
DNS_LOG = os.path.join(ROOT, "logs", "dns.log")
PORT = int(os.environ.get("PS5_EXPORTER_PORT", "9109"))

BEACON_RE = re.compile(r"\[LOG\] beacon \[ip=([\d.]+) sid=([0-9a-f]+)\] (\S+) ?(.*)$")
HENPULL_RE = re.compile(r"\[LOG\] hen-pull \[ip=([\d.]+)\] (GET|HEAD) (?:(\S+) )?(\d+) bytes")
PANEL_RE = re.compile(r"\[LOG\] panel \[ip=([\d.]+) sid=([0-9a-f]*)\] (.*)$")
FW_RE = re.compile(r"PlayStation 5/(\d+\.\d+)")
DNS_RE = re.compile(r"\[DNS\] (spoof|block|fwd) ")
BOOT_FULL = 40000000  # threshold: full bootstrapper pull is 40+ MB (builds vary 43-46 MB); other payloads <1 MB take the name-branch. Robust to rebuilds/swaps vs a hardcoded exact size.
# Funnel stages worth graphing (per firmware).
STAGES = ("P756A", "P756W", "P756JX", "P756K",
          "P1410A", "P1410W", "P1410JX", "P1410K", "SPLIT_TARGET")


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.sids = {}            # sid -> {"fw", "flags":set()}  (dedup per sid)
        self.runs = {}            # fw -> count of HELLO
        self.codeexec = {}        # fw -> distinct sids with CODEEXEC
        self.root = {}            # fw -> distinct sids rooted
        self.stage = {}           # (fw, stage) -> distinct sids
        self.hen_loads = 0
        self.payloads = {}        # key -> count
        self.panel_opens = 0
        self.dns = {"spoof": 0, "block": 0, "fwd": 0}
        self.consoles = set()

    def _fw_of(self, sid):
        s = self.sids.get(sid)
        return s["fw"] if s else "?"

    def feed_host(self, line):
        m = BEACON_RE.search(line)
        if m:
            ip, sid, tag, data = m.groups()
            st = self.sids.setdefault(sid, {"fw": "?", "flags": set()})
            self.consoles.add(ip)
            fwm = FW_RE.search(line)
            if tag == "HELLO":
                fw = fwm.group(1) if fwm else "?"
                st["fw"] = fw
                if "counted" not in st["flags"]:
                    st["flags"].add("counted")
                    self.runs[fw] = self.runs.get(fw, 0) + 1
                return
            fw = st["fw"]
            for stage in STAGES:
                if tag == stage and ("st:" + stage) not in st["flags"]:
                    st["flags"].add("st:" + stage)
                    self.stage[(fw, stage)] = self.stage.get((fw, stage), 0) + 1
            if "CODEEXEC=1" in data and "ce" not in st["flags"]:
                st["flags"].add("ce")
                self.codeexec[fw] = self.codeexec.get(fw, 0) + 1
            if ("rootFinal=1" in data or "rootOk=1" in data) and "rt" not in st["flags"]:
                st["flags"].add("rt")
                self.root[fw] = self.root.get(fw, 0) + 1
            return
        m = HENPULL_RE.search(line)
        if m:
            ip, method, name, nbytes = m.group(1), m.group(2), (m.group(3) or ""), int(m.group(4))
            if ip == "127.0.0.1" or method != "GET":
                return
            if name and "bootstrapper" not in name:
                key = name.replace("-ps5", "").replace(".elf", "")
                self.payloads[key] = self.payloads.get(key, 0) + 1
            elif nbytes >= BOOT_FULL:
                self.hen_loads += 1
                self.payloads["hen"] = self.payloads.get("hen", 0) + 1
            return
        m = PANEL_RE.search(line)
        if m and m.group(3).strip() == "panel_open":
            self.panel_opens += 1

    def feed_dns(self, line):
        m = DNS_RE.search(line)
        if m:
            self.dns[m.group(1)] += 1

    def render(self):
        with self.lock:
            out = []

            def emit(name, help_, typ, rows):
                out.append("# HELP %s %s" % (name, help_))
                out.append("# TYPE %s %s" % (name, typ))
                for labels, val in rows:
                    out.append("%s%s %s" % (name, labels, val))

            emit("ps5_runs_total", "probe runs (HELLO) by firmware", "counter",
                 [('{fw="%s"}' % fw, v) for fw, v in sorted(self.runs.items())])
            emit("ps5_codeexec_total", "runs reaching CODEEXEC by firmware", "counter",
                 [('{fw="%s"}' % fw, v) for fw, v in sorted(self.codeexec.items())])
            emit("ps5_root_total", "runs reaching root by firmware", "counter",
                 [('{fw="%s"}' % fw, v) for fw, v in sorted(self.root.items())])
            emit("ps5_stage_total", "distinct runs reaching a funnel stage", "counter",
                 [('{fw="%s",stage="%s"}' % (fw, stg), v)
                  for (fw, stg), v in sorted(self.stage.items())])
            emit("ps5_hen_loads_total", "full bootstrapper (HEN) pulls", "counter",
                 [("", self.hen_loads)])
            emit("ps5_payload_loads_total", "payload pulls by type", "counter",
                 [('{payload="%s"}' % k, v) for k, v in sorted(self.payloads.items())])
            emit("ps5_panel_opens_total", "control panel opens", "counter",
                 [("", self.panel_opens)])
            emit("ps5_dns_queries_total", "DNS queries by action", "counter",
                 [('{action="%s"}' % a, v) for a, v in sorted(self.dns.items())])
            emit("ps5_consoles", "distinct console IPs seen", "gauge",
                 [("", len(self.consoles))])
            return "\n".join(out) + "\n"


M = Metrics()


def tail(path, handler):
    pos, inode = 0, None
    # seed from the whole file once, then follow
    while True:
        try:
            st = os.stat(path)
        except OSError:
            time.sleep(1)
            continue
        if inode is None:
            inode = st.st_ino
        elif st.st_ino != inode or st.st_size < pos:
            pos, inode = 0, st.st_ino  # rotated/truncated
        if st.st_size > pos:
            with open(path, "r", encoding="utf-8", errors="replace") as fp:
                fp.seek(pos)
                chunk = fp.read()
                pos = fp.tell()
            with M.lock:
                for line in chunk.splitlines():
                    handler(line)
        time.sleep(1)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?", 1)[0] != "/metrics":
            self.send_error(404)
            return
        body = M.render().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    threading.Thread(target=tail, args=(HOST_LOG, M.feed_host), daemon=True).start()
    threading.Thread(target=tail, args=(DNS_LOG, M.feed_dns), daemon=True).start()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("exporter on 127.0.0.1:%d/metrics" % PORT, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
