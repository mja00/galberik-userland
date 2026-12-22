import argparse
import functools
import http.server
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time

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
ARM_FILE = os.environ.get("PS5_F7_ARM", os.path.join(ROOT, "logs", "f7_arm"))  # "1"=groom armed, else leak-only
DUMP_DIR = os.path.join(ROOT, "dump")
CONFIG_DIR = os.path.join(ROOT, "config")
DNS_CONF = os.path.join(CONFIG_DIR, "dns.conf")
DNS_SCRIPT = os.path.join(ROOT, "scripts", "fakedns.py")


class RequestHandler(http.server.SimpleHTTPRequestHandler):
    # HTTP/1.0 closes the socket after every response. This is REQUIRED: HTTP/1.1
    # keep-alive leaves ~7 persistent connection fds open in WebContent at groom
    # time, shifting the fd-dup baseline from 14 to 17 — the failing calibration
    # regime (every firstDup=17 run is ready=0). Closing per-response keeps the
    # process at firstDup=14 (the passing regime MotoSquid uses). Worth the handshakes.
    protocol_version = "HTTP/1.0"

    def log_request(self, code="-", size="-"):
        if not self.path.startswith("/beacon/"):
            print("[LOG] %s %s %s" % (self.command, self.path, code), flush=True)

    def log_error(self, fmt, *args):
        print("[LOG][ERR] " + (fmt % args), flush=True)

    def replace_locale(self):
        self.path = re.sub(r"^\/document\/(\w{2})\/ps5", "/document/en/ps5", self.path)

    def _fw_from_ua(self):
        # Firmware the requesting console reports in its UA, parsed exactly like
        # core.js (PlayStation <console>/<major>.<minor-hex>). None if not a PS5 UA.
        ua = self.headers.get("User-Agent", "")
        m = re.search(r"PlayStation\s+(\d+)[/ ](\d+)\.(\d+)", ua)
        if not m:
            return None
        return "%d.%02x" % (int(m.group(2)), int(m.group(3), 16))

    def translate_path(self, path):
        # Firmware-gate the served bundle: 14.20 consoles get the isolated v1420/
        # tree (vendored #415 chain + its /elfldr.elf); every other console keeps
        # the proven 14.00/14.10 bundle at ROOT. Gating on the console's own
        # reported firmware means a 14.00 console never receives a byte of 14.20
        # code, and a 14.20 console never runs the 14.00 offsets.
        base = ROOT
        if self._fw_from_ua() == "14.20":
            v1420 = os.path.join(ROOT, "v1420")
            if os.path.isdir(v1420):
                base = v1420
        saved = self.directory
        self.directory = base
        try:
            return super().translate_path(path)
        finally:
            self.directory = saved

    def do_GET(self):
        self.replace_locale()
        blocked = ("/docs/", "/tools/", "/certs/", "/dump/", "/config/", "/scripts/", "/.git/")
        request_path = self.path.split("?", 1)[0]
        if request_path.startswith(blocked) or request_path.endswith((".py", ".pem", ".key")):
            self.send_error(404)
            return None
        # Desktop-gated arming: bake the current arm flag into the F7 probe at serve time so the probe
        # stays synchronous and never grooms with a slide it hasn't confirmed this boot. The driver sets
        # ARM_FILE ("0" leak-only / "1" armed) after watching slide beacons, so no boot is wasted on a
        # stale-slide panic.
        if request_path.endswith("dce_cap62.js"):
            return self.serve_probe_with_arm()
        return super().do_GET()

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
        if self.path.startswith("/beacon/"):
            return self.beacon()

        tn = self.path.removeprefix("/document/en/ps5/")
        print("!POST!: tn:\n" + tn)
        fn = tn
        if not tn.startswith("T_"):
            if fn != "a.bin":
                body = self.rfile.read(int(self.headers["Content-length"]))
                print("!POST!: INFO: " + body.decode("utf-8", "replace"))
                # Keep-alive needs a framed response on every path.
                self.send_response(204)
                self.end_headers()
                return
            fn = time.strftime("%Y%m%d-%H%M%S") + ".bin"

        os.makedirs(DUMP_DIR, exist_ok=True)
        out_path = os.path.join(DUMP_DIR, os.path.basename(fn))
        print("!POST!: " + self.path + " -->> " + out_path)
        print("test: %d" % int(self.headers["Content-length"]))
        data = self.rfile.read(int(self.headers["Content-length"]))
        with open(out_path, "wb") as f:
            f.write(data)

        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def beacon(self):
        tag = self.path[len("/beacon/"):]
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        print("[LOG] beacon %s %s" % (tag, data), flush=True)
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

    process = subprocess.Popen(
        # Bind only the LAN IP so we don't collide with systemd-resolved/libvirt on other :53 addresses.
        [sys.executable, "-u", DNS_SCRIPT, "-c", DNS_CONF, "-i", ip, "-p", str(port)],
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
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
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
