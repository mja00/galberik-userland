#!/usr/bin/env python3
"""Realtime PS5 tester dashboard — reads logs/host.log, serves a live view.

Binds to 127.0.0.1 only, so it is reachable solely through an SSH tunnel:

    ssh -L 8899:127.0.0.1:8899 dionysus
    # then open http://127.0.0.1:8899 in your browser

Read-only on host.log; never touches host.py or the exploit.
"""

import argparse
import http.server
import json
import os
import re
import threading
import time
from collections import deque
from urllib.parse import urlsplit, parse_qs

ROOT = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.environ.get("PS5_HOST_LOG", os.path.join(ROOT, "logs", "host.log"))

BEACON_RE = re.compile(r"^\[([\d:.]+)\] \[LOG\] beacon \[ip=([\d.]+) sid=([0-9a-f]+)\] (\S+) ?(.*)$")
HENPULL_RE = re.compile(r"^\[([\d:.]+)\] \[LOG\] hen-pull \[ip=([\d.]+)\] (GET|HEAD) (?:(\S+) )?(\d+) bytes")
PANEL_RE = re.compile(r"^\[([\d:.]+)\] \[LOG\] panel \[ip=([\d.]+) sid=([0-9a-f]*)\] (.*)$")
FW_RE = re.compile(r"PlayStation 5/(\d+\.\d+)")
FIELD_RE = re.compile(r"([A-Za-z0-9_]+)=([^|]*)")
BOOT_FULL = 40000000  # threshold: a full bootstrapper pull is 40+ MB (builds vary 43-46 MB); every other payload is <1 MB and takes the name-branch above. Robust to rebuilds/swaps vs a hardcoded exact size.


def fields(data):
    return dict(FIELD_RE.findall(data))


class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.sids = {}        # sid -> {ip, fw, first, last, codeexec, root, hen_attempt}
        self.ips = {}         # ip  -> {fw, hellos, codeexec, root, hen_loads, last}
        self.fw = {}          # fw  -> {hellos, codeexec, root, hen_loads}
        self.arms = {}        # abArm -> {runs, codeexec, root}  (force-14 A/B buckets)
        self.hen_loads = 0    # total full bootstrapper pulls
        self.hen_consoles = set()
        self.panel_opens = 0            # http-origin control panel opens
        self.panel_consoles = set()
        self.payloads = {}              # payload key -> confirmed socksrv pull count
        self.nativity = {}              # ip -> {verdict, fw, fd, last}  (console nativity detector)
        self.events = deque(maxlen=400)   # recent interesting events
        self.started = time.time()
        self.last_line_ts = ""

    def _fw_bucket(self, fw):
        return self.fw.setdefault(fw or "?", {"hellos": 0, "codeexec": 0, "root": 0, "hen_loads": 0})

    def _arm_bucket(self, arm):
        return self.arms.setdefault(arm or "control", {"runs": 0, "codeexec": 0, "root": 0})

    def _ip_bucket(self, ip):
        return self.ips.setdefault(ip, {"fw": "?", "hellos": 0, "codeexec": 0,
                                        "root": 0, "hen_loads": 0, "last": ""})

    def _event(self, ts, kind, ip, text):
        self.events.append({"ts": ts, "kind": kind, "ip": ip, "text": text})

    def feed(self, line):
        with self.lock:
            self._feed(line)

    def _feed(self, line):
        m = HENPULL_RE.match(line)
        if m:
            ts, ip, method = m.group(1), m.group(2), m.group(3)
            name, nbytes = (m.group(4) or ""), int(m.group(5))
            self.last_line_ts = ts
            if ip == "127.0.0.1" or method != "GET":
                return
            # extra payloads (ftpsrv/shsrv/klogsrv): count by name, not size
            if name and "bootstrapper" not in name:
                key = name.replace("-ps5", "").replace(".elf", "")
                self.payloads[key] = self.payloads.get(key, 0) + 1
                self._event(ts, "payload", ip, "loaded %s (%d bytes)" % (key, nbytes))
                return
            full = nbytes >= BOOT_FULL
            if full:
                self.hen_loads += 1
                self.hen_consoles.add(ip)
                ipb = self._ip_bucket(ip)
                ipb["hen_loads"] += 1
                ipb["last"] = ts
                self._fw_bucket(ipb["fw"])["hen_loads"] += 1
                self.payloads["hen"] = self.payloads.get("hen", 0) + 1
                self._event(ts, "HEN_LOADED", ip, "pulled full bootstrapper (%d bytes)" % nbytes)
            else:
                self._event(ts, "hen_partial", ip, "partial pull %d bytes" % nbytes)
            return

        m = PANEL_RE.match(line)
        if m:
            ts, ip, sid, ev = m.groups()
            self.last_line_ts = ts
            if ip == "127.0.0.1":
                return
            if ev == "panel_open":
                self.panel_opens += 1
                self.panel_consoles.add(ip)
                self._event(ts, "panel_open", ip, "opened panel")
            else:
                self._event(ts, "panel", ip, ev)
            return

        m = BEACON_RE.match(line)
        if not m:
            return
        ts, ip, sid, tag, data = m.groups()
        self.last_line_ts = ts
        sidst = self.sids.setdefault(sid, {"ip": ip, "fw": "?", "first": ts, "last": ts,
                                           "codeexec": False, "root": False, "hen_attempt": False,
                                           "arm": None, "arm_counted": False})
        sidst["last"] = ts
        sidst["ip"] = ip
        ipb = self._ip_bucket(ip)
        ipb["last"] = ts

        if tag == "HELLO":
            fwm = FW_RE.search(data)
            fw = fwm.group(1) if fwm else "?"
            sidst["fw"] = fw
            ipb["fw"] = fw
            ipb["hellos"] += 1
            self._fw_bucket(fw)["hellos"] += 1
            self._event(ts, "hello", ip, "new run %s fw=%s" % (sid[:8], fw))
            return

        if tag == "BOOT":
            # Only A/B-instrumented loads (post-deploy BOOT beacons carry abArm) count,
            # so the control bucket is not inflated by pre-experiment history.
            if "abArm=" in data:
                arm = fields(data).get("abArm", "control")
                sidst["arm"] = arm
                if not sidst["arm_counted"]:
                    sidst["arm_counted"] = True
                    self._arm_bucket(arm)["runs"] += 1
            return

        if tag == "P1410JX" or tag == "P756JX":
            f = fields(data)
            if f.get("step") == "entry" and f.get("CODEEXEC") == "1" and not sidst["codeexec"]:
                sidst["codeexec"] = True
                ipb["codeexec"] += 1
                self._fw_bucket(sidst["fw"])["codeexec"] += 1
                if sidst["arm"]:
                    self._arm_bucket(sidst["arm"])["codeexec"] += 1
                self._event(ts, "codeexec", ip, "CODEEXEC %s fw=%s arm=%s" % (sid[:8], sidst["fw"], sidst["arm"] or "-"))
            return

        if tag in ("P1410$", "P756$"):
            f = fields(data)
            if f.get("rootFinal") == "1" and not sidst["root"]:
                sidst["root"] = True
                ipb["root"] += 1
                self._fw_bucket(sidst["fw"])["root"] += 1
                if sidst["arm"]:
                    self._arm_bucket(sidst["arm"])["root"] += 1
                self._event(ts, "root", ip, "ROOT %s fw=%s arm=%s hit=%s" % (sid[:8], sidst["fw"], sidst["arm"] or "-", f.get("hit", "?")))
            return

        if tag == "HEN_PULL":
            f = fields(data)
            if f.get("nav") == "1":
                self._event(ts, "hen_nav", ip, "nav handoff %s host=%s" % (sid[:8], f.get("host", "?")))
            elif f.get("status") and f.get("status") not in ("error",):
                self._event(ts, "hen_xhr", ip, "xhr %s status=%s done=%s" % (sid[:8], f.get("status"), f.get("done", "?")))
            sidst["hen_attempt"] = True
            return

        if tag == "CONSOLE_DETECT":
            f = fields(data)
            verdict = f.get("verdict", "?")
            self.nativity[ip] = {"verdict": verdict, "fw": sidst["fw"],
                                 "fd": f.get("firstDup", "?"), "last": ts}
            reg = (" reg=" + f["reg"]) if f.get("reg") else ""
            self._event(ts, "detect", ip, "%s fw=%s fD=%s baseReg=%s%s" % (
                verdict, sidst["fw"], f.get("firstDup", "?"), f.get("baseReg", "?"), reg))
            return

        if tag == "VERDICT":
            self._event(ts, "verdict", ip, "verdict pid=%s" % data.strip())
            return

    def snapshot(self):
        with self.lock:
            # Recent consoles sorted by last-seen
            consoles = sorted(
                ({"ip": ip, **v} for ip, v in self.ips.items()),
                key=lambda c: c["last"], reverse=True)[:40]
            totals = {"hellos": 0, "codeexec": 0, "root": 0, "hen_loads": self.hen_loads}
            for b in self.fw.values():
                totals["hellos"] += b["hellos"]
                totals["codeexec"] += b["codeexec"]
                totals["root"] += b["root"]
            nativity = {}
            for v in self.nativity.values():
                nativity[v["verdict"]] = nativity.get(v["verdict"], 0) + 1
            return {
                "uptime_s": round(time.time() - self.started, 1),
                "last_line_ts": self.last_line_ts,
                "totals": totals,
                "hen_consoles": len(self.hen_consoles),
                "panel": {
                    "opens": self.panel_opens,
                    "consoles": len(self.panel_consoles),
                    "payloads": dict(self.payloads),
                },
                "fw": self.fw,
                "arms": self.arms,
                "nativity": nativity,
                "consoles": consoles,
                "events": list(self.events)[-120:][::-1],
            }

    def run_lookup(self, sid):
        sid = (sid or "").strip().lower()
        if not re.match(r"^[0-9a-f]{3,}$", sid):
            return {"error": "enter a run id (hex sid)"}
        events = []
        ip = None
        fw = "?"
        path = getattr(self, "log_path", LOG_FILE)
        try:
            with open(path, "rb") as fp:
                for raw in fp:
                    if sid.encode() not in raw:
                        continue
                    m = BEACON_RE.match(raw.decode("utf-8", "replace").rstrip("\n"))
                    if not m:
                        continue
                    ts, lip, lsid, tag, data = m.groups()
                    if not lsid.startswith(sid):
                        continue
                    ip = lip
                    if tag == "HELLO":
                        g = FW_RE.search(data)
                        fw = g.group(1) if g else fw
                    events.append({"ts": ts, "tag": tag, "data": data[:300]})
        except OSError as e:
            return {"error": str(e)}
        if not events:
            return {"error": "run not found", "sid": sid}

        def has(fn):
            return any(fn(e) for e in events)
        codeexec = has(lambda e: e["tag"] in ("P1410JX", "P756JX") and "step=entry" in e["data"] and "CODEEXEC=1" in e["data"])
        root = has(lambda e: e["tag"] in ("P1410$", "P756$") and "rootFinal=1" in e["data"])
        hen_nav = has(lambda e: e["tag"] == "HEN_PULL" and "nav=1" in e["data"])
        hen_ok = has(lambda e: e["tag"] == "HEN_PULL" and ("done=1" in e["data"] or "welcome=1" in e["data"]))
        with self.lock:
            ip_hen = self.ips.get(ip, {}).get("hen_loads", 0) if ip else 0
        return {"sid": sid, "ip": ip, "fw": fw, "count": len(events),
                "codeexec": codeexec, "root": root, "hen_nav": hen_nav,
                "hen_ok": hen_ok, "ip_hen_loads": ip_hen, "events": events}

    def console_lookup(self, ip):
        ip = (ip or "").strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return {"error": "enter a console IP"}
        runs = {}
        hen = 0
        path = getattr(self, "log_path", LOG_FILE)
        needle = ("ip=" + ip).encode()
        try:
            with open(path, "rb") as fp:
                for raw in fp:
                    if needle not in raw:
                        continue
                    line = raw.decode("utf-8", "replace").rstrip("\n")
                    hm = HENPULL_RE.match(line)
                    if hm:
                        if hm.group(2) == ip and hm.group(3) == "GET" and int(hm.group(4)) >= BOOT_FULL:
                            hen += 1
                        continue
                    m = BEACON_RE.match(line)
                    if not m:
                        continue
                    ts, lip, sid, tag, data = m.groups()
                    if lip != ip:
                        continue
                    r = runs.get(sid)
                    if not r:
                        r = runs[sid] = {"sid": sid, "fw": "?", "first": ts, "last": ts,
                                         "codeexec": False, "root": False,
                                         "hen_nav": False, "hen_ok": False, "n": 0}
                    r["last"] = ts
                    r["n"] += 1
                    if tag == "HELLO":
                        g = FW_RE.search(data)
                        if g:
                            r["fw"] = g.group(1)
                    elif tag in ("P1410JX", "P756JX") and "step=entry" in data and "CODEEXEC=1" in data:
                        r["codeexec"] = True
                    elif tag in ("P1410$", "P756$") and "rootFinal=1" in data:
                        r["root"] = True
                    elif tag == "HEN_PULL":
                        if "nav=1" in data:
                            r["hen_nav"] = True
                        if "done=1" in data or "welcome=1" in data:
                            r["hen_ok"] = True
        except OSError as e:
            return {"error": str(e)}
        if not runs:
            return {"error": "no runs for " + ip, "ip": ip}
        lst = sorted(runs.values(), key=lambda r: r["first"], reverse=True)
        summary = {"total": len(lst),
                   "codeexec": sum(1 for r in lst if r["codeexec"]),
                   "root": sum(1 for r in lst if r["root"]),
                   "hen_loads": hen}
        return {"ip": ip, "summary": summary, "runs": lst[:300]}


def tail_log(state, path):
    # Byte-based tail: read new bytes, split on newline, keep the partial last
    # line buffered. Avoids the Python "tell() disabled by next()" trap.
    offset = 0
    buf = b""
    while True:
        try:
            size = os.path.getsize(path)
        except OSError:
            time.sleep(1)
            continue
        if size < offset:   # truncated / rotated
            offset = 0
            buf = b""
        if size > offset:
            try:
                with open(path, "rb") as fp:
                    fp.seek(offset)
                    data = fp.read(size - offset)
                offset = size
                buf += data
                parts = buf.split(b"\n")
                buf = parts.pop()  # trailing partial line (may be b"")
                for lb in parts:
                    try:
                        state.feed(lb.decode("utf-8", "replace"))
                    except Exception:
                        pass
            except OSError:
                pass
        time.sleep(1.0)


PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>PS5 Tester Dashboard</title>
<style>
 :root{--bg:#0d1117;--card:#161b22;--br:#30363d;--fg:#e6edf3;--mut:#8b949e;--ok:#3fb950;--warn:#d29922;--err:#f85149;--acc:#58a6ff}
 *{box-sizing:border-box}
 body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.4 ui-monospace,Menlo,Consolas,monospace}
 header{padding:12px 18px;border-bottom:1px solid var(--br);display:flex;align-items:center;gap:16px;flex-wrap:wrap}
 h1{font-size:16px;margin:0}
 .mut{color:var(--mut)}
 .wrap{padding:16px 18px;display:grid;grid-template-columns:minmax(0,1fr);gap:16px}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
 .card{background:var(--card);border:1px solid var(--br);border-radius:10px;padding:14px}
 .card .n{font-size:28px;font-weight:700}
 .card .l{color:var(--mut);font-size:12px;margin-top:2px}
 table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--br);border-radius:10px;overflow:hidden}
 th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--br);white-space:nowrap}
 th{color:var(--mut);font-weight:600;font-size:12px}
 tr:last-child td{border-bottom:0}
 .sec{font-size:13px;color:var(--mut);margin:0 0 6px;text-transform:uppercase;letter-spacing:.5px}
 .feed{max-height:420px;overflow:auto}
 .tag{display:inline-block;min-width:78px;font-weight:700}
 .k-hello{color:var(--acc)} .k-codeexec{color:var(--warn)} .k-root{color:var(--ok)}
 .k-HEN_LOADED{color:var(--ok)} .k-hen_nav{color:var(--acc)} .k-hen_xhr{color:var(--acc)}
 .k-verdict{color:var(--mut)} .k-hen_partial{color:var(--warn)} .k-detect{color:var(--acc)}
 .k-payload{color:var(--ok)} .k-panel_open{color:var(--acc)} .k-panel{color:var(--mut)}
 .pill{padding:1px 7px;border-radius:20px;font-size:11px;border:1px solid var(--br)}
 .fw1410{color:var(--acc)} .fw1400{color:var(--ok)}
 .dot{height:8px;width:8px;border-radius:50%;display:inline-block;background:var(--ok);margin-right:6px}
</style></head><body>
<header>
 <h1>PS5 Tester Dashboard</h1>
 <span class=mut><span class=dot></span><span id=live>live</span></span>
 <span class=mut>last log <b id=lastts>-</b></span>
 <span class=mut>up <b id=up>-</b></span>
 <input id=lookup placeholder="run id (sid) + Enter" style="margin-left:auto;background:var(--card);border:1px solid var(--br);color:var(--fg);border-radius:8px;padding:7px 10px;font:13px ui-monospace,monospace;width:240px">
 <span class=mut>refreshing 2s</span>
</header>
<div class=wrap>
 <div class=cards id=cards></div>
 <div id=rundetail style=display:none></div>
 <div>
  <div class=sec>panel &amp; payloads</div>
  <div class=cards id=panelcards></div>
 </div>
 <div>
  <div class=sec>per firmware</div>
  <table><thead><tr><th>fw</th><th>runs</th><th>codeexec</th><th>root</th><th>HEN loaded</th></tr></thead><tbody id=fw></tbody></table>
 </div>
 <div>
  <div class=sec>console nativity (unique consoles)</div>
  <div class=cards id=nativity></div>
 </div>
 <div>
  <div class=sec>force-14 A/B (known-17 consoles)</div>
  <table><thead><tr><th>arm</th><th>runs</th><th>codeexec</th><th>root</th><th>root %</th></tr></thead><tbody id=arms></tbody></table>
 </div>
 <div>
  <div class=sec>consoles (recent 40)</div>
  <table><thead><tr><th>ip</th><th>fw</th><th>runs</th><th>codeexec</th><th>root</th><th>HEN</th><th>last</th></tr></thead><tbody id=cons></tbody></table>
 </div>
 <div>
  <div class=sec>live event feed</div>
  <div class=feed><table><tbody id=feed></tbody></table></div>
 </div>
</div>
<script>
function fwcls(f){return f==='14.10'?'fw1410':(f==='14.00'?'fw1400':'')}
function esc(s){return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
async function tick(){
 let r; try{r=await (await fetch('/api/stats')).json()}catch(e){document.getElementById('live').textContent='disconnected';return}
 document.getElementById('live').textContent='live';
 document.getElementById('lastts').textContent=r.last_line_ts||'-';
 document.getElementById('up').textContent=Math.round(r.uptime_s)+'s';
 const t=r.totals;
 document.getElementById('cards').innerHTML=[
  ['runs',t.hellos],['codeexec',t.codeexec],['root',t.root],
  ['HEN loaded',t.hen_loads],['HEN consoles',r.hen_consoles]
 ].map(([l,n])=>`<div class=card><div class=n>${n}</div><div class=l>${l}</div></div>`).join('');
 const p=r.panel||{opens:0,consoles:0,payloads:{}}; const pl=p.payloads||{};
 document.getElementById('panelcards').innerHTML=[
  ['panel opens',p.opens],['panel consoles',p.consoles],
  ['HEN',pl.hen||0],['FTP',pl.ftpsrv||0],['Shell',pl.shsrv||0],['Klog',pl.klogsrv||0]
 ].map(([l,n])=>`<div class=card><div class=n>${n}</div><div class=l>${esc(l)}</div></div>`).join('');
 const fws=Object.entries(r.fw).sort();
 document.getElementById('fw').innerHTML=fws.map(([f,b])=>
  `<tr><td class=${fwcls(f)}>${esc(f)}</td><td>${b.hellos}</td><td>${b.codeexec}</td><td>${b.root}</td><td>${b.hen_loads}</td></tr>`).join('')||'<tr><td colspan=5 class=mut>waiting…</td></tr>';
 const nat=r.nativity||{}; const natOrder={slim:0,'slim-transient':1,'maybe-slim':2,fat:3,unknown:8};
 const natKeys=Object.keys(nat).sort((a,b)=>(natOrder[a]??9)-(natOrder[b]??9));
 document.getElementById('nativity').innerHTML=natKeys.map(k=>`<div class=card><div class=n>${nat[k]}</div><div class=l>${esc(k)}</div></div>`).join('')||'<div class=card><div class=n>0</div><div class=l>no detections yet</div></div>';
 const armOrder={control:0,fd14_fix:1,fd14_manual:2,fd14_c1500:3,fd14_c2000:4};
 const arms=Object.entries(r.arms||{}).sort((a,b)=>(armOrder[a[0]]??9)-(armOrder[b[0]]??9));
 document.getElementById('arms').innerHTML=arms.map(([a,b])=>{
  const pct=b.runs?((100*b.root/b.runs).toFixed(0)+'%'):'-';
  return `<tr><td>${esc(a)}</td><td>${b.runs}</td><td>${b.codeexec}</td><td>${b.root}</td><td><b>${pct}</b></td></tr>`;
 }).join('')||'<tr><td colspan=5 class=mut>no A/B runs yet</td></tr>';
 document.getElementById('cons').innerHTML=r.consoles.map(c=>
  `<tr><td style="cursor:pointer;color:var(--acc)" onclick="loadConsole('${esc(c.ip)}')">${esc(c.ip)}</td><td class=${fwcls(c.fw)}>${esc(c.fw)}</td><td>${c.hellos}</td><td>${c.codeexec}</td><td>${c.root}</td><td>${c.hen_loads?'<b style=color:var(--ok)>'+c.hen_loads+'</b>':0}</td><td class=mut>${esc(c.last)}</td></tr>`).join('')||'<tr><td colspan=7 class=mut>waiting…</td></tr>';
 document.getElementById('feed').innerHTML=r.events.map(e=>
  `<tr><td class=mut>${esc(e.ts)}</td><td><span class="tag k-${esc(e.kind)}">${esc(e.kind)}</span></td><td class=mut>${esc(e.ip||'')}</td><td>${esc(e.text)}</td></tr>`).join('');
}
function badge(on,label){return '<span class=pill style="border-color:'+(on?'var(--ok)':'var(--br)')+';color:'+(on?'var(--ok)':'var(--mut)')+'">'+label+(on?' \u2713':'')+'</span>'}
async function lookup(sid){
 const box=document.getElementById('rundetail');
 if(!sid){box.style.display='none';return}
 box.style.display='block';
 box.innerHTML='<div class=sec>run '+esc(sid)+'</div><div class=mut>loading...</div>';
 let r; try{r=await (await fetch('/api/run?sid='+encodeURIComponent(sid))).json()}catch(e){box.innerHTML='<div class=mut>error</div>';return}
 if(r.error){box.innerHTML='<div class=sec>run '+esc(sid)+'</div><div class=mut>'+esc(r.error)+'</div>';return}
 const head='<div class=sec>run '+esc(r.sid)+'</div><div style=margin-bottom:8px>'
  +'<span class=pill>ip '+esc(r.ip||'?')+'</span> '
  +'<span class="pill '+fwcls(r.fw)+'">fw '+esc(r.fw)+'</span> '
  +badge(r.codeexec,'codeexec')+' '+badge(r.root,'root')+' '+badge(r.hen_nav,'hen nav')+' '+badge(r.hen_ok,'HEN ok')
  +' <span class=mut>'+r.count+' beacons &middot; console HEN loads '+r.ip_hen_loads+'</span></div>';
 const rows=r.events.map(e=>'<tr><td class=mut style=white-space:nowrap>'+esc(e.ts)+'</td><td><span class=tag>'+esc(e.tag)+'</span></td><td style="white-space:pre-wrap;word-break:break-all">'+esc(e.data)+'</td></tr>').join('');
 box.innerHTML=head+'<div class=feed><table><tbody>'+rows+'</tbody></table></div>';
}
async function loadConsole(ip){
 const box=document.getElementById('rundetail');
 box.style.display='block';
 box.innerHTML='<div class=sec>console '+esc(ip)+'</div><div class=mut>loading...</div>';
 let r; try{r=await (await fetch('/api/console?ip='+encodeURIComponent(ip))).json()}catch(e){box.innerHTML='<div class=mut>error</div>';return}
 if(r.error){box.innerHTML='<div class=sec>console '+esc(ip)+'</div><div class=mut>'+esc(r.error)+'</div>';return}
 const s=r.summary;
 const head='<div class=sec>console '+esc(r.ip)+'</div><div style=margin-bottom:8px>'
  +'<span class=pill>'+s.total+' runs</span> '
  +'<span class=pill style=color:var(--warn)>codeexec '+s.codeexec+'</span> '
  +'<span class=pill style=color:var(--ok)>root '+s.root+'</span> '
  +'<span class=pill style=color:var(--ok)>HEN loads '+s.hen_loads+'</span></div>';
 const rows=r.runs.map(run=>'<tr style=cursor:pointer onclick="lookup(\\''+esc(run.sid)+'\\')">'
  +'<td class=mut style=white-space:nowrap>'+esc(run.first)+'</td>'
  +'<td style=color:var(--acc)>'+esc(run.sid)+'</td>'
  +'<td class='+fwcls(run.fw)+'>'+esc(run.fw)+'</td>'
  +'<td>'+run.n+'</td>'
  +'<td>'+(run.codeexec?'<span style=color:var(--warn)>yes</span>':'')+'</td>'
  +'<td>'+(run.root?'<span style=color:var(--ok)>yes</span>':'')+'</td>'
  +'<td>'+(run.hen_ok?'<span style=color:var(--ok)>HEN</span>':(run.hen_nav?'nav':''))+'</td></tr>').join('');
 box.innerHTML=head+'<div class=feed><table><thead><tr><th>time</th><th>run</th><th>fw</th><th>beacons</th><th>codeexec</th><th>root</th><th>hen</th></tr></thead><tbody>'+rows+'</tbody></table></div>';
}
document.getElementById('lookup').addEventListener('keydown',ev=>{if(ev.key!=='Enter')return;const v=ev.target.value.trim();if(/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(v))loadConsole(v);else lookup(v)});
tick();setInterval(tick,2000);
</script></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/api/stats"):
            body = json.dumps(self.server.state.snapshot()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/run"):
            q = parse_qs(urlsplit(self.path).query)
            sid = (q.get("sid") or [""])[0]
            body = json.dumps(self.server.state.run_lookup(sid)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/console"):
            q = parse_qs(urlsplit(self.path).query)
            ip = (q.get("ip") or [""])[0]
            body = json.dumps(self.server.state.console_lookup(ip)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("/", "/index.html"):
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--log", default=LOG_FILE)
    args = ap.parse_args()

    state = State()
    state.log_path = args.log
    threading.Thread(target=tail_log, args=(state, args.log), name="tail", daemon=True).start()

    srv = Server((args.bind, args.port), Handler)
    srv.state = state
    print("[dashboard] http://%s:%d  (log=%s)" % (args.bind, args.port, args.log), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
