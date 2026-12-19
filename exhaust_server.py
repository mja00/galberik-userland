#!/usr/bin/env python3
"""Minimal TLS listener that accepts and holds connections (no protocol).
Each accepted conn = one kernel socket allocated in the WebProcess.
Run: python3 exhaust_server.py   (uses the same cert as host.py)
"""
import os, socket, ssl, sys, threading

ROOT = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(ROOT, "certs", "localhost.pem")
PORT = int(os.environ.get("EXHAUST_PORT", "8888"))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=CERT)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", PORT))
srv.listen(4096)
ssrv = ctx.wrap_socket(srv, server_side=True)

conns = []
print(f"[exhaust] listening :{PORT} (TLS, hold-open)", flush=True)
while True:
    try:
        c, addr = ssrv.accept()
        conns.append(c)  # hold the connection open (kernel socket stays allocated)
        if len(conns) % 200 == 0:
            print(f"[exhaust] {len(conns)} conns held", flush=True)
    except ssl.SSLError:
        pass  # client may close early; that's fine (socket was allocated)
    except Exception as e:
        print(f"[exhaust] err: {e}", flush=True)
