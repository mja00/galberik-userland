import argparse
import functools
import hashlib
import http.server
import json
import os
import random
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.environ.get("PS5_HOST_LOG", os.path.join(ROOT, "logs", "host.log"))


class Tee:
    """Mirror stdout writes to a log file so agents can tail it while the host runs."""

    def __init__(self, stream, path):
        self.stream = stream
        self.file = open(path, "a", buffering=1)
        self._at_start = True   # next file char begins a fresh line -> stamp it

    @staticmethod
    def _stamp():
        t = time.time()
        return "[%s.%03d] " % (time.strftime("%H:%M:%S", time.localtime(t)), int((t % 1) * 1000))

    def write(self, text):
        self.stream.write(text)
        # prefix every line in the FILE copy with a wall-clock timestamp so a tailing
        # agent can tell new beacons from stale ones.
        out = []
        for line in text.splitlines(keepends=True):
            if self._at_start:
                out.append(self._stamp())
            out.append(line)
            self._at_start = line.endswith("\n")
        self.file.write("".join(out))
        self.file.flush()
        return len(text)

    def flush(self):
        self.stream.flush()
        self.file.flush()

    def close(self):
        self.file.close()


def start_logging(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    sys.stdout = Tee(sys.stdout, path)
    print("[LOG] logging to %s" % path, flush=True)
CERT = os.path.join(ROOT, "certs", "localhost.pem")
ACME_WEBROOT = os.path.join(ROOT, "acme")
ARM_FILE = os.environ.get("PS5_F7_ARM", os.path.join(ROOT, "logs", "f7_arm"))  # "1"=groom armed, else leak-only
# Fleet A/B kill-switch: integer percent (0-100) of index.html loads that get FD17_DUAL_DONOR=true.
# Default/missing/parse-error => 0 (off). Write "0" to instantly disable the experiment fleet-wide.
DUALDONOR_PCT_FILE = os.environ.get("PS5_DUALDONOR_PCT_FILE", os.path.join(ROOT, ".dualdonor-pct"))
# 3-arm force-14 A/B. Each file holds an int percent of KNOWN-17 loads for that arm;
# the rest (and every native-14 / unknown IP) stays control. Write "0 0" to kill it.
# Arm A = force firstDup=14 + carrier 1500; arm B = force-14 + carrier 2000.
AB_FD14_C1500_PCT_FILE = os.environ.get("PS5_AB_C1500_PCT_FILE", os.path.join(ROOT, ".ab-fd14-c1500-pct"))
AB_FD14_C2000_PCT_FILE = os.environ.get("PS5_AB_C2000_PCT_FILE", os.path.join(ROOT, ".ab-fd14-c2000-pct"))
# IPs observed at firstDup=17 (where the appcache close is validated safe). The force-14
# arms are served ONLY to these; persisted so a restart keeps the allowlist.
KNOWN17_FILE = os.environ.get("PS5_KNOWN17_FILE", os.path.join(ROOT, ".known17-ips"))
KNOWN17 = set()
try:
    with open(KNOWN17_FILE) as _k:
        for _ln in _k:
            _ip = _ln.strip()
            if _ip:
                KNOWN17.add(_ip)
except Exception:
    pass
DUMP_DIR = os.path.join(ROOT, "dump")
CONFIG_DIR = os.path.join(ROOT, "config")
DNS_CONF = os.path.join(CONFIG_DIR, "dns.conf")
DNS_SCRIPT = os.path.join(ROOT, "scripts", "fakedns.py")
MAX_BEACON_BYTES = 64 * 1024
MAX_DUMP_BYTES = 8 * 1024 * 1024


def _clean(s, limit=1024):
    # Strip control chars so attacker-controlled path/beacon data can't forge or corrupt log lines.
    return re.sub(r"[\x00-\x1f\x7f]", " ", s)[:limit]


class RequestHandler(http.server.SimpleHTTPRequestHandler):
    # HTTP/1.0 (the library default) closes the socket after every response, so
    # each synchronous beacon paid a fresh TCP+TLS handshake (~36 ms measured
    # from the console). Keep-alive turns that into one round trip.
    protocol_version = "HTTP/1.1"

    def log_request(self, code="-", size="-"):
        if not self.path.startswith("/beacon/"):
            print("[LOG] %s %s %s ip=%s" % (self.command, _clean(self.path, 256), code, self.client_address[0]), flush=True)

    def log_error(self, fmt, *args):
        print("[LOG][ERR] " + (fmt % args), flush=True)

    def list_directory(self, path):
        # Public server: never expose directory listings.
        self.send_error(404)
        return None

    def _read_body(self, limit):
        # Bounded body read so a hostile Content-Length can't exhaust memory; None => too large.
        try:
            n = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            return b""
        if n <= 0:
            return b""
        if n > limit:
            return None
        return self.rfile.read(n)

    def replace_locale(self):
        self.path = re.sub(r"^\/document\/(\w{2})\/ps5", "/document/en/ps5", self.path)

    def _fw_from_ua(self):
        # Firmware the requesting console reports in its UA, parsed like core.js
        # (PlayStation <console>/<major>.<minor-hex>). None if not a PS5 UA.
        ua = self.headers.get("User-Agent", "")
        m = re.search(r"PlayStation\s+(\d+)[/ ](\d+)\.(\d+)", ua)
        if not m:
            return None
        return "%d.%02x" % (int(m.group(2)), int(m.group(3), 16))

    def _gated_base(self):
        # 14.20 consoles get the isolated v1420/ bundle (vendored #415 chain +
        # its /elfldr.elf); everyone else keeps the proven 14.00/14.10 tree.
        if self._fw_from_ua() == "14.20":
            v1420 = os.path.join(ROOT, "v1420")
            if os.path.isdir(v1420):
                return v1420
        return ROOT

    def translate_path(self, path):
        saved = self.directory
        self.directory = self._gated_base()
        try:
            return super().translate_path(path)
        finally:
            self.directory = saved

    def do_GET(self):
        self.replace_locale()
        request_path = self.path.split("?", 1)[0]
        # 14.20 consoles get the isolated #415 bundle, served over HTTP/1.0 to
        # match the author's verified environment and keep the WebContent fd
        # baseline stable (keep-alive fds shift the stale-PTE reclaim regime).
        gated = self._gated_base() != ROOT
        if gated:
            self.protocol_version = "HTTP/1.0"
            # The chain fetches /elfldr.elf from root; translate_path maps it into
            # v1420/. Only a 14.20 console ever gets here; others hit the 404 below.
            if request_path == "/elfldr.elf":
                return super().do_GET()
        # Bare "/" now goes straight to the exploit index (one instant 302, same scheme)
        # instead of the old /start hop: that spun up a whole http WebProcess for the
        # loopback jbcheck, then an http->https respawn, churning the kernel-allocator
        # state the groom needs clean. The jbcheck is now inlined in index.html (runs
        # over http, fire-and-forget). /start still serves start.html for old bookmarks.
        if request_path in ("/", "/index.html", "/document", "/document/", "/document/en/ps5"):
            parts = self.path.split("?", 1)
            loc = "/document/en/ps5/index.html" + (("?" + parts[1]) if len(parts) > 1 else "")
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        # Downloads: AniketosHEN payload catalog + homebrew payloads/pkgs (dl dir).
        if request_path == "/payloads.json" or request_path.startswith("/dl/"):
            name = os.path.basename("payloads.json" if request_path == "/payloads.json"
                                    else request_path[len("/dl/"):])
            fpath = os.path.join(ROOT, "dl", name)
            if not name or not os.path.isfile(fpath):
                self.send_error(404)
                return None
            try:
                with open(fpath, "rb") as fp:
                    body = fp.read()
            except OSError:
                self.send_error(404)
                return None
            self.send_response(200)
            self.send_header("Content-Type",
                             "application/json" if name.endswith(".json") else "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return None

        # Allowlist: only the public document tree is served. Everything else (logs, certs, dumps,
        # backups, source scripts, dotfiles, traversal) is denied so hostile clients read nothing.
        if not request_path.startswith("/document/") or "/." in request_path or request_path.endswith((".py", ".pem", ".key")):
            self.send_error(404)
            return None
        # Desktop-gated arming: bake the current arm flag into the F7 probe at serve time so the probe
        # stays synchronous and never grooms with a slide it hasn't confirmed this boot. The driver sets
        # ARM_FILE ("0" leak-only / "1" armed) after watching slide beacons, so no boot is wasted on a
        # stale-slide panic.
        if request_path.endswith("dce_cap62.js"):
            return self.serve_probe_with_arm()
        if request_path.endswith("index.html") or request_path.rstrip("/").endswith("/document/en/ps5"):
            if gated:
                # 14.20 index served from v1420/ via translate_path; the 14.00 A/B
                # dual-donor injection does not apply to this bundle.
                return super().do_GET()
            return self.serve_index_with_ab()
        return super().do_GET()

    def serve_index_with_ab(self):
        # Fleet A/B: inject FD17_DUAL_DONOR=true for a per-load coin-flip fraction read LIVE from
        # DUALDONOR_PCT_FILE (default 0). Per-load roll = within-console randomization, so console
        # quality can't confound treatment vs control. Treatment self-identifies via the dualDonor=1
        # beacon marker (P756C). no-store so every reload re-rolls.
        full = os.path.join(ROOT, "document", "en", "ps5", "index.html")
        if not os.path.isfile(full):
            self.send_error(404)
            return None
        try:
            pct = int((open(DUALDONOR_PCT_FILE).read().strip() or "0"))
        except Exception:
            pct = 0
        treat = pct > 0 and random.randrange(100) < pct
        src = open(full, "r", encoding="utf-8").read()
        if treat:
            src = src.replace("<head>", "<head><script>globalThis.FD17_DUAL_DONOR=true;</script>", 1)
        # Force-14 A/B (single arm): 14.00 KNOWN-17 IPs only — a per-load roll serves the
        # validated probe750 (force firstDup=14 via appcache closes + carrier 1500), else
        # control (probe757). 14.10 / native-14 / unknown IPs always get control, so 14.10
        # stays 100% probe1410 control. abArm rides the BOOT beacon.
        arm = "control"
        ip = self.client_address[0]
        # Manual self-test override: ?fix=1 forces the validated force-14 probe750 on ANY
        # console, bypassing the IP allowlist + roll. Tagged 'fd14_manual' so these
        # cherry-picked 100%-forced runs do not bias the random fd14_fix vs control A/B.
        manual = False
        try:
            manual = bool(re.search(r"[?&]fix=1(?:&|$)", self.path))
        except Exception:
            manual = False
        if manual:
            arm = "fd14_manual"
        elif ip in KNOWN17 and self._fw_from_ua() == "14.00":
            try:
                a_pct = int((open(AB_FD14_C1500_PCT_FILE).read().strip() or "0"))
            except Exception:
                a_pct = 0
            if random.randrange(100) < a_pct:
                arm = "fd14_fix"  # validated probe750 (distinct label: old fd14_c1500 was the wrong probe)
        if arm != "control":
            inject = ("<script>globalThis.AB_ARM='%s';globalThis.FORCE_FD14=true;"
                      "globalThis.FACE_CARRIER_COUNT=1500;</script>" % arm)
            src = src.replace("<head>", "<head>" + inject, 1)
        else:
            src = src.replace("<head>", "<head><script>globalThis.AB_ARM='control';</script>", 1)
        body = src.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        print("[LOG] ab index ip=%s pct=%d dualDonor=%d arm=%s" % (self.client_address[0], pct, 1 if treat else 0, arm), flush=True)
        return None

    def serve_probe_with_arm(self):
        rel = self.path.split("?", 1)[0].lstrip("/")
        full = os.path.join(ROOT, rel)
        if not os.path.isfile(full):
            self.send_error(404)
            return None
        try:
            arm = "1" if open(ARM_FILE).read().strip() == "1" else "0"
        except Exception:
            arm = "0"
        src = open(full, "r", encoding="utf-8").read()
        src = re.sub(r"/\*ARM\*/\d/\*ARM\*/", "/*ARM*/%s/*ARM*/" % arm, src)
        body = src.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        print("[LOG] served dce_cap62.js arm=%s" % arm, flush=True)
        return None

    def do_POST(self):
        self.replace_locale()
        if self._gated_base() != ROOT:
            self.protocol_version = "HTTP/1.0"
        if self.path.startswith("/beacon/"):
            return self.beacon()

        # Only dump uploads under the document tree are accepted; everything else is denied.
        if not self.path.startswith("/document/en/ps5/"):
            self.send_error(404)
            return None
        tn = self.path.split("?", 1)[0].removeprefix("/document/en/ps5/")
        fn = tn
        if not tn.startswith("T_"):
            if fn != "a.bin":
                body = self._read_body(MAX_DUMP_BYTES)
                if body is None:
                    self.send_error(413)
                    return None
                print("!POST!: INFO: " + _clean(body.decode("utf-8", "replace")), flush=True)
                # Keep-alive needs a framed response on every path.
                self.send_response(204)
                self.end_headers()
                return
            fn = time.strftime("%Y%m%d-%H%M%S") + ".bin"

        data = self._read_body(MAX_DUMP_BYTES)
        if data is None:
            self.send_error(413)
            return None
        os.makedirs(DUMP_DIR, exist_ok=True)
        out_path = os.path.join(DUMP_DIR, os.path.basename(fn) or "unnamed.bin")
        print("!POST!: %s -->> %s (%dB)" % (_clean(self.path, 128), os.path.basename(out_path), len(data)), flush=True)
        with open(out_path, "wb") as f:
            f.write(data)

        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def beacon(self):
        raw = self.path[len("/beacon/"):]
        tag, _, qs = raw.partition("?")
        sid = ""
        for kv in qs.split("&"):
            if kv.startswith("s="):
                sid = kv[2:]
        body = self._read_body(MAX_BEACON_BYTES)
        if body is None:
            self.send_error(413)
            return None
        data = body.decode("utf-8", "replace")
        # Tag every beacon with source IP + per-load session id so interleaved multi-console runs demux.
        print("[LOG] beacon [ip=%s sid=%s] %s %s" % (self.client_address[0], _clean(sid, 32), _clean(tag, 64), _clean(data)), flush=True)
        # Learn which IPs are firstDup=17 (appcache present) so the force-14 A/B only
        # ever serves the close to consoles where it is validated safe.
        ip = self.client_address[0]
        if "firstDup=17" in data and ip not in KNOWN17:
            KNOWN17.add(ip)
            try:
                with open(KNOWN17_FILE, "a") as kf:
                    kf.write(ip + "\n")
            except Exception:
                pass
            print("[LOG] known17 add ip=%s (eligible for force-14 A/B)" % ip, flush=True)
        self.send_response(204)
        self.end_headers()


def stop(signum, frame):
    raise KeyboardInterrupt


def local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def ensure_cert():
    if os.path.isfile(CERT):
        return True

    os.makedirs(os.path.dirname(CERT), exist_ok=True)
    key = os.path.join(ROOT, "certs", "key.pem")
    crt = os.path.join(ROOT, "certs", "cert.pem")
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            crt,
            "-days",
            "3650",
            "-subj",
            "/CN=manuals.playstation.net",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        print("[LOG][ERR] failed to generate " + CERT, flush=True)
        return False

    with open(crt, "rb") as cert_file, open(key, "rb") as key_file:
        data = cert_file.read() + key_file.read()
    with open(CERT, "wb") as out:
        out.write(data)
    os.remove(key)
    os.remove(crt)
    print("[LOG] generated self-signed certificate: " + CERT, flush=True)
    return True


def start_dns(ip, port):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(DNS_CONF, "w") as f:
        f.write("A manuals.playstation.net %s\n" % ip)

    # Capture DNS query lines ([DNS] spoof/block/fwd) to a dedicated log the
    # metrics exporter tails. Truncate on start so it can't grow unbounded.
    dns_log_path = os.path.join(ROOT, "logs", "dns.log")
    os.makedirs(os.path.dirname(dns_log_path), exist_ok=True)
    dns_log = open(dns_log_path, "w", buffering=1)
    process = subprocess.Popen(
        # Bind only the LAN IP so we don't collide with systemd-resolved/libvirt on other :53 addresses.
        [sys.executable, "-u", DNS_SCRIPT, "-c", DNS_CONF, "-i", ip, "-p", str(port)],
        stdout=dns_log, stderr=subprocess.STDOUT,
    )
    time.sleep(1)
    if process.poll() is not None:
        return None
    return process


class TLSThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """TLS server that survives the console panicking mid-request.

    The default pattern (wrap_socket on the LISTENING socket) runs the TLS handshake in the main
    accept loop, so a client that dies mid-handshake (exactly what a kernel panic does to the
    WebProcess) blocks serve_forever with no timeout => the host appears to lock up/die and must be
    restarted. Here accept() returns the RAW socket in the main thread (fast, with a read timeout),
    and the handshake happens in the per-connection WORKER thread; a dying console can only stall its
    own daemon worker (which times out), never the accept loop.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler, ssl_context):
        self.ssl_context = ssl_context
        super().__init__(server_address, handler)

    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(30)  # dying client can't hang this connection's handshake/reads forever
        return sock, addr

    def finish_request(self, request, client_address):
        # Handshake + serve in the worker thread so a half-open TLS connection never blocks accept.
        try:
            tls = self.ssl_context.wrap_socket(request, server_side=True)
        except OSError:
            return  # handshake failed (reset/timeout/bad cert path); just drop this worker
        self.RequestHandlerClass(tls, client_address, self)

    def handle_error(self, request, client_address):
        # Console death resets connections mid-response: swallow the expected transport errors
        # (BrokenPipe/ConnectionReset/TLS/timeout) instead of dumping a traceback. Re-raise real bugs.
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                            ssl.SSLError, socket.timeout, TimeoutError)):
            return
        super().handle_error(request, client_address)


POC_DIR = os.path.join(ROOT, "document", "en", "ps5", "src", "poc")
PANEL_FILE = os.path.join(ROOT, "document", "en", "ps5", "panel.html")
START_FILE = os.path.join(ROOT, "document", "en", "ps5", "start.html")
BOOT_PATH = "/hen/bootstrapper.elf"

# URL path -> ELF filename in POC_DIR. Served plain HTTP so the console's
# socksrv (http:// pulls, no TLS) can fetch any of them via ?uri=.
PAYLOAD_FILES = {
    "/hen/bootstrapper.elf": "bootstrapper.elf",
    "/payloads/ftpsrv.elf": "ftpsrv-ps5.elf",
    "/payloads/shsrv.elf": "shsrv-ps5.elf",
    "/payloads/klogsrv.elf": "klogsrv-ps5.elf",
}

# ip -> {payload key: pull count} socksrv has actually pulled. The http-origin panel
# triggers pulls fire-and-forget (CORS hides the response), so the panel polls
# /panel-status to learn, from this server-side truth, what really loaded.
PULL_STATE = {}
PULL_LOCK = threading.Lock()


def _count_pull(ip, key):
    # Callers hold PULL_LOCK.
    keys = PULL_STATE.setdefault(ip, {})
    keys[key] = keys.get(key, 0) + 1

# CDN offload: a ?cdn=1 pull is logged here (keeps detection + dashboard counts)
# then 302'd to the CDN. Objects are named <stem>-<sha1[:8]>.elf by
# scripts/publish_cdn.sh, so a cached copy can never be a stale build.
CDN_BASE = "https://cdn.theairplan.com/elfs"
# Recheck interval for builds not yet published; until then we serve them ourselves.
CDN_MISS_RETRY = 60
CDN_STATE = {}  # local path -> [mtime, size, url, published, checked_at]
CDN_LOCK = threading.Lock()


def _cdn_url(local_path):
    try:
        st = os.stat(local_path)
    except OSError:
        return None
    with CDN_LOCK:
        ent = CDN_STATE.get(local_path)
        if ent is None or ent[0] != st.st_mtime or ent[1] != st.st_size:
            with open(local_path, "rb") as fp:
                sha = hashlib.file_digest(fp, "sha1").hexdigest()[:8]
            stem = os.path.splitext(os.path.basename(local_path))[0]
            ent = [st.st_mtime, st.st_size, "%s/%s-%s.elf" % (CDN_BASE, stem, sha), False, 0.0]
            CDN_STATE[local_path] = ent
        if not ent[3] and time.time() - ent[4] >= CDN_MISS_RETRY:
            ent[4] = time.time()
            req = urllib.request.Request(ent[2], method="HEAD",
                                         headers={"User-Agent": "ps5-host/cdn-check"})
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    ent[3] = resp.status == 200 and int(resp.headers.get("Content-Length", -1)) == st.st_size
            except (OSError, ValueError):
                ent[3] = False
        if ent[3]:
            return ent[2]
        return None


def _payload_key(path):
    if path == "/hen/bootstrapper.elf":
        return "hen"
    if path.startswith("/payloads/"):
        return path[len("/payloads/"):].replace(".elf", "")
    return None


class BootstrapperHandler(http.server.BaseHTTPRequestHandler):
    # Plain HTTP so the http-origin panel can XHR us and socksrv can pull ELFs.
    # Strict allowlist: panel page, known payloads, panel telemetry. Else 404.
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send_bytes(self, body, ctype, head_only):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _serve_elf(self, elf_path, head_only, key=None):
        try:
            size = os.path.getsize(elf_path)
        except OSError:
            self.send_error(404)
            return
        if not head_only and key:
            with PULL_LOCK:
                _count_pull(self.client_address[0], key)
        print("[LOG] hen-pull [ip=%s] %s %s %d bytes" % (
            self.client_address[0], "HEAD" if head_only else "GET",
            os.path.basename(elf_path), size), flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Connection", "close")
        self.end_headers()
        if head_only:
            return
        try:
            with open(elf_path, "rb") as fp:
                self.connection.sendfile(fp)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def _serve(self, head_only):
        path = self.path.split("?", 1)[0].rstrip("/")

        # Let's Encrypt HTTP-01 challenge (certbot --webroot writes tokens here).
        if path.startswith("/.well-known/acme-challenge/"):
            token = "".join(c for c in path.rsplit("/", 1)[-1] if c.isalnum() or c in "-_")
            fpath = os.path.join(ACME_WEBROOT, ".well-known", "acme-challenge", token)
            try:
                with open(fpath, "rb") as fp:
                    body = fp.read()
            except OSError:
                self.send_error(404)
                return
            self._send_bytes(body, "text/plain", head_only)
            return

        if path in ("/panel", "/panel.html", "/start"):
            try:
                with open(START_FILE if path == "/start" else PANEL_FILE, "rb") as fp:
                    body = fp.read()
            except OSError:
                self.send_error(404)
                return
            self._send_bytes(body, "text/html; charset=utf-8", head_only)
            return

        if path == "/panel-log":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            sid = (qs.get("s", [""])[0])[:32]
            ev = (qs.get("ev", [""])[0])[:120]
            sid = "".join(c for c in sid if c.isalnum())
            ev = "".join(c for c in ev if c.isalnum() or c in "_-=:.| ")
            print("[LOG] panel [ip=%s sid=%s] %s" % (
                self.client_address[0], sid, ev), flush=True)
            self._send_bytes(b"", "text/plain", head_only)
            return

        if path == "/panel-status":
            with PULL_LOCK:
                counts = dict(PULL_STATE.get(self.client_address[0], {}))
            # n lets a panel opened on an already-jailbroken console ignore earlier pulls.
            body = json.dumps({"loaded": sorted(counts), "n": counts}).encode()
            self._send_bytes(body, "application/json", head_only)
            return

        name = PAYLOAD_FILES.get(path)
        if name is not None:
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            elf = os.path.join(POC_DIR, name)
            cdn = None
            if "cdn=1" in query and not head_only:
                cdn = _cdn_url(elf)
            if cdn:
                self._redirect_cdn(cdn, elf, _payload_key(path))
            else:
                self._serve_elf(elf, head_only, _payload_key(path))
            return

        # Browser typo'd http:// on the domain -> bounce to https (valid LE cert).
        # Functional endpoints (hen/payloads/panel/acme) are handled above on http.
        host = self.headers.get("Host", "").split(":")[0]
        if host.endswith("mart.fyi"):
            self.send_response(301)
            self.send_header("Location", "https://%s%s" % (host, self.path))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_error(404)

    def _redirect_cdn(self, url, local_path, key):
        try:
            size = os.path.getsize(local_path)
        except OSError:
            size = 0
        if key:
            with PULL_LOCK:
                _count_pull(self.client_address[0], key)
        print("[LOG] hen-pull [ip=%s] GET %s %d bytes cdn=redirect" % (
            self.client_address[0], os.path.basename(local_path), size), flush=True)
        self.send_response(302)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_GET(self):
        self._serve(False)

    def do_HEAD(self):
        self._serve(True)


class HTTPBootServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default=os.environ.get("PS5_HOST_PORT", "443"))
    parser.add_argument("--dns-port", default=os.environ.get("PS5_DNS_PORT", "53"))
    parser.add_argument("--ip", default=os.environ.get("PS5_IP", ""))
    parser.add_argument("--no-dns", action="store_true")
    parser.add_argument("--log-file", default=LOG_FILE,
                        help="mirror host output to this file (default logs/host.log)")
    parser.add_argument("--no-log-file", action="store_true",
                        help="disable file logging")
    args = parser.parse_args()

    if not args.no_log_file and args.log_file:
        start_logging(args.log_file)
    try:
        port = int(args.port)
        dns_port = int(args.dns_port)
    except ValueError:
        print("[LOG][ERR] invalid port", flush=True)
        return 1

    ip = args.ip or local_ip()
    if not ip:
        print("[LOG][ERR] cannot detect local IP, use --ip", flush=True)
        return 1

    if not ensure_cert():
        return 1

    dns_process = None
    if not args.no_dns:
        dns_process = start_dns(ip, dns_port)
        if dns_process is None:
            print("[LOG][ERR] dns failed on port %d" % dns_port, flush=True)
            return 1

    os.makedirs(DUMP_DIR, exist_ok=True)

    handler = functools.partial(RequestHandler, directory=ROOT)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=CERT)
    # SNI: serve the Let's Encrypt cert for the public *.mart.fyi subdomain (valid,
    # no browser warning); keep the self-signed cert for manuals.playstation.net
    # and bare-IP connections (the DNS-spoof flow still expects that).
    le_cert = "/etc/letsencrypt/live/ps5.mart.fyi/fullchain.pem"
    le_key = "/etc/letsencrypt/live/ps5.mart.fyi/privkey.pem"
    if os.path.exists(le_cert) and os.path.exists(le_key):
        le_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        le_context.load_cert_chain(certfile=le_cert, keyfile=le_key)

        def _sni(sock, servername, _ctx):
            if servername and servername.endswith("mart.fyi"):
                sock.context = le_context
        context.sni_callback = _sni
    try:
        # Handshake runs per-connection in worker threads (see TLSThreadingHTTPServer) so a console
        # panic mid-request can't block the accept loop and kill the host.
        httpd = TLSThreadingHTTPServer(("0.0.0.0", port), handler, context)
    except OSError as error:
        print("[LOG][ERR] cannot bind port %d: %s" % (port, error), flush=True)
        if dns_process is not None:
            dns_process.terminate()
        return 1

    signal.signal(signal.SIGTERM, stop)
    print("[LOG] serving[%s]:%d" % (ip, port), flush=True)

    boot_httpd = None
    try:
        boot_httpd = HTTPBootServer(("0.0.0.0", 80), BootstrapperHandler)
        threading.Thread(target=boot_httpd.serve_forever, name="hen-http", daemon=True).start()
        print("[LOG] hen bootstrapper http[%s]:80 %s" % (ip, BOOT_PATH), flush=True)
    except OSError as error:
        print("[LOG][ERR] cannot bind http:80 (hen pull disabled): %s" % error, flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if boot_httpd is not None:
            boot_httpd.server_close()
        if dns_process is not None:
            dns_process.terminate()
            try:
                dns_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dns_process.kill()
            print("[LOG] dns stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
