#!/usr/bin/env python3
"""
Test receiver for the SMS gateway webhook (docs/api.md, "Webhook").

It verifies every request's signature (X-Signature = hex HMAC-SHA256 of
X-Timestamp + "." + body with the shared secret), records the events
(one JSON line each) and counts duplicates by event_id - the gateway
delivers at least once. Its answer can be changed while it runs, for the
failure tests:

    POST /_mode  {"mode": "ok" | "500" | "slow" | "timeout" | "close" | "redirect",
                  "delay": seconds}           (slow: answer 200 after delay;
                                                timeout: never answer)
    GET  /_stats                               counters, as JSON
    POST /_reset                               clears the counters

Nothing secret lives here: the secret comes from the environment
(SMSGW_WEBHOOK_SECRET) or --secret.

    tools/webhook_receiver.py --port 8580 --log events.jsonl
    tools/webhook_receiver.py --port 8443 --tls-cert rsa.pem --tls-key rsa.key
                                          (HTTPS, e.g. a tools/tls_lab.py gen leaf)

Python 3.8+, standard library only.
"""

import argparse
import hashlib
import hmac
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
STATE = {"mode": "ok", "delay": 0.0}
STATS = {}


def reset():
    STATS.clear()
    STATS.update(
        requests=0,
        events=0,
        unique=0,
        duplicates=0,
        bad_signature=0,
        no_time=0,
        answered={},
        types={},
        max_batch=0,
        max_body=0,
        truncated=0,
        last_event_id=0,
        with_authorization=0,
    )
    STATS["_seen"] = set()


reset()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "webhook-receiver"

    def log_message(self, fmt, *args):
        if self.server.verbose:
            sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def reply(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/_stats":
            with LOCK:
                out = {k: v for k, v in STATS.items() if not k.startswith("_")}
                out["mode"] = STATE["mode"]
            self.reply(200, json.dumps(out).encode(), {"Content-Type": "application/json"})
            return
        self.reply(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n else b""
        if self.path == "/_mode":
            m = json.loads(body or b"{}")
            with LOCK:
                STATE["mode"] = m.get("mode", "ok")
                STATE["delay"] = float(m.get("delay", 0))
            self.reply(200, json.dumps(STATE).encode())
            return
        if self.path == "/_reset":
            with LOCK:
                reset()
            self.reply(200)
            return
        self.hook(body)

    def hook(self, body):
        ts = self.headers.get("X-Timestamp", "")
        sig = self.headers.get("X-Signature", "")
        want = hmac.new(self.server.secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        good = hmac.compare_digest(want, sig)
        with LOCK:
            STATS["requests"] += 1
            if self.headers.get("Authorization"):
                STATS["with_authorization"] += 1  # an extra header of the settings (the value is not kept)
            mode, delay = STATE["mode"], STATE["delay"]
            if not good:
                STATS["bad_signature"] += 1
            if ts == "0" or self.headers.get("X-Time-Valid") == "false":
                STATS["no_time"] += 1
        if not good:
            self.reply(401, b"bad signature")
            return
        try:
            doc = json.loads(body)
        except ValueError:
            self.reply(400, b"not JSON")
            return
        # The failure modes answer before anything is recorded (not delivered)
        if mode == "timeout":
            time.sleep(3600)
            return
        if mode == "close":
            self.close_connection = True
            self.connection.close()
            return
        if mode == "slow":
            time.sleep(delay)
        if mode == "500":
            self.count_answer(500)
            self.reply(500, b"receiver error")
            return
        if mode == "redirect":
            self.count_answer(302)
            self.reply(302, b"", {"Location": "/elsewhere"})
            return
        events = doc.get("events", [])
        with LOCK:
            STATS["max_batch"] = max(STATS["max_batch"], len(events))
            STATS["max_body"] = max(STATS["max_body"], len(body))
            for e in events:
                eid = e.get("event_id")
                STATS["events"] += 1
                STATS["types"][e.get("type")] = STATS["types"].get(e.get("type"), 0) + 1
                if (e.get("data") or {}).get("truncated"):
                    STATS["truncated"] += 1
                if eid:
                    key = (doc.get("gateway", {}).get("instance_id"), eid)
                    if key in STATS["_seen"]:
                        STATS["duplicates"] += 1
                    else:
                        STATS["_seen"].add(key)
                        STATS["unique"] += 1
                    STATS["last_event_id"] = max(STATS["last_event_id"], eid)
            if self.server.log:
                with open(self.server.log, "a") as f:
                    for e in events:
                        f.write(json.dumps({"ts": ts, "received": time.time(), "event": e,
                                            "instance": doc.get("gateway", {}).get("instance_id")}) + "\n")
        self.count_answer(200)
        self.reply(200, b"ok")

    def count_answer(self, code):
        with LOCK:
            STATS["answered"][str(code)] = STATS["answered"].get(str(code), 0) + 1


class Server(ThreadingHTTPServer):
    """With TLS the handshake runs in the request's own thread with a timeout: a client that stalls
    or dies mid-handshake (a gateway restarted during a delivery) never blocks the accept loop."""

    tls = None

    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(20)
        if self.tls:
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def handle_error(self, request, client_address):
        # a failed handshake / a reset connection (nothing was delivered) - or a fault of the handler
        e = sys.exc_info()[1]
        sys.stderr.write("%s %s: %s: %s\n" % (time.strftime("%H:%M:%S"), client_address[0], type(e).__name__, e))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8580)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--secret", default=os.environ.get("SMSGW_WEBHOOK_SECRET", ""))
    ap.add_argument("--log", default="", help="append every event as a JSON line to this file")
    ap.add_argument("--tls-cert", default="", help="serve HTTPS with this certificate (PEM)")
    ap.add_argument("--tls-key", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    if not a.secret:
        ap.error("the secret: --secret or SMSGW_WEBHOOK_SECRET")
    srv = Server((a.bind, a.port), Handler)
    srv.daemon_threads = True
    srv.secret = a.secret.encode()
    srv.log = a.log
    srv.verbose = a.verbose
    if a.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.tls_cert, a.tls_key or None)
        srv.tls = ctx
    print("webhook receiver on %s:%d%s" % (a.bind, a.port, " (TLS)" if a.tls_cert else ""), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
