#!/usr/bin/env python3
"""
SMTP sink for the SMS gateway's e-mail notifications (docs/api.md,
"E-mail notifications"): a small ESMTP server that records every dialogue
and stores every message as an .eml file - nothing is relayed anywhere.

    tools/smtp_sink.py serve --port 2525 --dir mails [--auth user:pass]
                             [--tls-cert C.pem --tls-key K.pem [--smtps-port 4650]]
    tools/smtp_sink.py check --dir mails     parse the stored mails
                                                  (python's email package)

While it runs, its answers can be changed for the failure tests through a
control port (default 8581):

    POST /_mode {"fail_at": "GREETING" | "EHLO" | "AUTH" | "MAIL" | "RCPT" | "DATA" | "BODY" | null,
                 "code": 451, "reject_rcpt": ["a@b.c"], "slow": seconds,
                 "auth": "user:pass" | null, "mechs": "PLAIN LOGIN",
                 "starttls": true | false,      (offer STARTTLS - with --tls-cert)
                 "starttls_inject": false}      (send an extra reply line right
                                                 after the 220 to STARTTLS: the
                                                 client must refuse the session)

With --tls-cert / --tls-key the plain port offers STARTTLS (RFC 3207; the
capabilities are sent again after the handshake, AUTH only over TLS when
the session started plain and STARTTLS is offered) and --smtps-port is an
implicit-TLS port (SMTPS). Test certificates come from tools/tls_lab.py gen.
    GET  /_stats  counters and the last dialogue
    POST /_reset

The checks of `check`: every line ends with CRLF and is at most 998
characters (RFC 5322), the headers decode (RFC 2047 subjects), the body
decodes as UTF-8 (quoted-printable / base64), and no header came from an
SMS text (only the gateway's own header names).

Python 3.8+, standard library only.
"""

import argparse
import asyncio
import base64
import email
import email.policy
import glob
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = {"fail_at": None, "code": 451, "reject_rcpt": [], "slow": 0, "auth": None, "mechs": "PLAIN LOGIN",
        "starttls": True, "starttls_inject": False}
TLS = {"ctx": None}
STATS = {}
LOCK = threading.Lock()

GATEWAY_HEADERS = {
    "date", "from", "to", "subject", "message-id", "mime-version", "content-type",
    "content-transfer-encoding", "auto-submitted", "x-sms-gateway-event", "x-sms-gateway-event-id",
}


def reset():
    STATS.clear()
    STATS.update(sessions=0, mails=0, failed=0, auth_ok=0, auth_bad=0, last=[], rcpts=0, tls_sessions=0,
                 starttls=0, plain_mails=0, tls_mails=0)


reset()


class Session:
    def __init__(self, reader, writer, args, tls=False):
        self.r, self.w, self.args = reader, writer, args
        self.log = []
        self.tls = tls

    async def send(self, line):
        self.log.append("S: " + line)
        self.w.write((line + "\r\n").encode())
        await self.w.drain()

    async def readline(self):
        line = await asyncio.wait_for(self.r.readline(), 120)
        if not line:
            raise ConnectionError("closed")
        text = line.decode("latin-1").rstrip("\r\n")
        return text

    def fails(self, step):
        with LOCK:
            return MODE["fail_at"] == step, MODE["code"]

    async def run(self):
        with LOCK:
            STATS["sessions"] += 1
            slow = MODE["slow"]
        if slow:
            await asyncio.sleep(slow)
        f, code = self.fails("GREETING")
        if f:
            await self.send("%d sink not available" % code)
            return
        if self.tls:
            with LOCK:
                STATS["tls_sessions"] += 1
        await self.send("220 sink.test ESMTP ready")
        authed = False
        mail_from, rcpts = None, []
        while True:
            line = await self.readline()
            up = line.upper()
            if up.startswith("AUTH PLAIN "):
                self.log.append("C: AUTH PLAIN ****")
            else:
                self.log.append("C: " + line)
            if up.startswith("EHLO") or up.startswith("HELO"):
                f, code = self.fails("EHLO")
                if f:
                    await self.send("%d no hello" % code)
                    continue
                with LOCK:
                    auth, mechs = MODE["auth"], MODE["mechs"]
                if up.startswith("HELO"):
                    await self.send("250 sink.test")
                    continue
                with LOCK:
                    offer = MODE["starttls"] and TLS["ctx"] is not None and not self.tls
                await self.send("250-sink.test greets you")
                if offer:
                    await self.send("250-STARTTLS")
                if auth and (self.tls or not offer):
                    await self.send("250-AUTH " + mechs)
                await self.send("250 8BITMIME")
            elif up == "STARTTLS":
                with LOCK:
                    ok = MODE["starttls"] and TLS["ctx"] is not None and not self.tls
                    inject = MODE["starttls_inject"]
                if not ok:
                    await self.send("454 4.7.0 TLS not available")
                    continue
                if inject:
                    # a reply line in the same packet as the 220: a client
                    # that reads it after the handshake was fooled (RFC 3207 5)
                    self.log.append("S: 220 go + injected line")
                    self.w.write(b"220 2.0.0 go ahead\r\n250 injected\r\n")
                    await self.w.drain()
                else:
                    await self.send("220 2.0.0 go ahead")
                await self.w.start_tls(TLS["ctx"])
                self.tls = True
                authed, mail_from, rcpts = False, None, []  # RFC 3207: the state starts again
                with LOCK:
                    STATS["starttls"] += 1
                    STATS["tls_sessions"] += 1
            elif up.startswith("AUTH "):
                with LOCK:
                    auth = MODE["auth"]
                f, code = self.fails("AUTH")
                user = passwd = None
                if up.startswith("AUTH PLAIN "):
                    raw = base64.b64decode(line[11:]).split(b"\0")
                    if len(raw) == 3:
                        user, passwd = raw[1].decode(), raw[2].decode()
                elif up == "AUTH LOGIN":
                    await self.send("334 VXNlcm5hbWU6")
                    u = await self.readline()
                    self.log.append("C: ****")
                    await self.send("334 UGFzc3dvcmQ6")
                    p = await self.readline()
                    self.log.append("C: ****")
                    user, passwd = base64.b64decode(u).decode(), base64.b64decode(p).decode()
                if f:
                    await self.send("%d auth trouble" % code)
                elif auth and "%s:%s" % (user, passwd) == auth:
                    authed = True
                    with LOCK:
                        STATS["auth_ok"] += 1
                    await self.send("235 2.7.0 authenticated")
                else:
                    with LOCK:
                        STATS["auth_bad"] += 1
                    await self.send("535 5.7.8 authentication failed")
            elif up.startswith("MAIL FROM:"):
                with LOCK:
                    need = MODE["auth"]
                f, code = self.fails("MAIL")
                if f:
                    await self.send("%d mail refused" % code)
                elif need and not authed:
                    await self.send("530 5.7.0 authentication required")
                else:
                    mail_from, rcpts = line[10:].strip(), []
                    await self.send("250 ok")
            elif up.startswith("RCPT TO:"):
                addr = line[8:].strip().strip("<>")
                f, code = self.fails("RCPT")
                with LOCK:
                    rej = addr in MODE["reject_rcpt"]
                if f:
                    await self.send("%d rcpt trouble" % code)
                elif rej:
                    await self.send("550 5.1.1 no such user")
                else:
                    rcpts.append(addr)
                    await self.send("250 ok")
            elif up == "DATA":
                f, code = self.fails("DATA")
                if f:
                    await self.send("%d no data now" % code)
                    continue
                await self.send("354 end with <CRLF>.<CRLF>")
                data = bytearray()
                while True:
                    raw = await asyncio.wait_for(self.r.readline(), 120)
                    if not raw:
                        raise ConnectionError("closed in DATA")
                    if raw == b".\r\n":
                        break
                    if raw.startswith(b"."):
                        raw = raw[1:]  # dot-stuffing
                    data += raw
                f, code = self.fails("BODY")
                if f:
                    await self.send("%d message refused" % code)
                    with LOCK:
                        STATS["failed"] += 1
                    continue
                with LOCK:
                    STATS["mails"] += 1
                    STATS["tls_mails" if self.tls else "plain_mails"] += 1
                    STATS["rcpts"] += len(rcpts)
                    n = STATS["mails"]
                os.makedirs(self.args.dir, exist_ok=True)
                path = os.path.join(self.args.dir, "%05d-%d.eml" % (n, int(time.time())))
                with open(path, "wb") as out:
                    out.write(bytes(data))
                await self.send("250 2.0.0 queued as %d" % n)
            elif up == "RSET":
                mail_from, rcpts = None, []
                await self.send("250 ok")
            elif up == "QUIT":
                await self.send("221 bye")
                return
            else:
                await self.send("500 unknown command")


async def handle(reader, writer, args, tls=False):
    s = Session(reader, writer, args, tls)
    try:
        await s.run()
    except (ConnectionError, asyncio.TimeoutError, OSError) as e:
        s.log.append("-- %s" % e)
    finally:
        with LOCK:
            STATS["last"] = s.log[-40:]
        if args.log:
            with open(args.log, "a") as f:
                f.write("== %s\n%s\n" % (time.strftime("%H:%M:%S"), "\n".join(s.log)))
        writer.close()


class Control(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        with LOCK:
            self.reply({"stats": STATS, "mode": MODE})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        with LOCK:
            if self.path == "/_reset":
                reset()
            else:
                MODE.update(body)
            self.reply({"mode": MODE})


def serve(args):
    if args.auth:
        MODE["auth"] = args.auth
    if args.tls_cert:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        TLS["ctx"] = ctx
    ctl = ThreadingHTTPServer((args.bind, args.control), Control)
    threading.Thread(target=ctl.serve_forever, daemon=True).start()

    async def main():
        srv = await asyncio.start_server(lambda r, w: handle(r, w, args), args.bind, args.port)
        print("smtp sink on %s:%d (control %d), mails in %s" % (args.bind, args.port, args.control, args.dir),
              flush=True)
        if TLS["ctx"] and args.smtps_port:
            tls_srv = await asyncio.start_server(lambda r, w: handle(r, w, args, True), args.bind, args.smtps_port,
                                                 ssl=TLS["ctx"])
            print("smtps (implicit TLS) on %s:%d" % (args.bind, args.smtps_port), flush=True)
            asyncio.ensure_future(tls_srv.serve_forever())
        async with srv:
            await srv.serve_forever()

    asyncio.run(main())


def check(args):
    files = sorted(glob.glob(os.path.join(args.dir, "*.eml")))
    bad = 0
    for path in files[-args.last:] if args.last else files:
        raw = open(path, "rb").read()
        problems = []
        for i, line in enumerate(raw.split(b"\n")[:-1]):
            if not line.endswith(b"\r"):
                problems.append("line %d: bare LF" % (i + 1))
            if len(line) - 1 > 998:
                problems.append("line %d: %d characters" % (i + 1, len(line) - 1))
        if b"\r" in raw.replace(b"\r\n", b""):
            problems.append("a bare CR")
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        for k in msg.keys():
            if k.lower() not in GATEWAY_HEADERS:
                problems.append("unexpected header %r" % k)
        try:
            text = msg.get_content()
        except Exception as e:  # noqa: BLE001
            text = ""
            problems.append("body does not decode: %s" % e)
        print("%s: %s | %s | to %s | %s" % (os.path.basename(path), msg["X-SMS-Gateway-Event"], msg["Subject"],
                                             msg["To"], msg["Content-Transfer-Encoding"]))
        if args.body:
            print("    " + text.replace("\n", "\n    "))
        for p in problems:
            print("    PROBLEM: " + p)
        bad += bool(problems)
    print("%d mails, %d with problems" % (len(files), bad))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=2525)
    s.add_argument("--control", type=int, default=8581)
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--dir", default="mails")
    s.add_argument("--log", default="", help="append every dialogue to this file (AUTH masked)")
    s.add_argument("--auth", default=os.environ.get("SMSGW_SMTP_AUTH", ""), help="user:pass to require AUTH")
    s.add_argument("--tls-cert", default="", help="certificate (PEM) for STARTTLS / SMTPS")
    s.add_argument("--tls-key", default="")
    s.add_argument("--smtps-port", type=int, default=0, help="an implicit-TLS port (with --tls-cert)")
    c = sub.add_parser("check")
    c.add_argument("--dir", default="mails")
    c.add_argument("--last", type=int, default=0)
    c.add_argument("--body", action="store_true")
    a = ap.parse_args()
    if a.cmd == "serve":
        serve(a)
    else:
        sys.exit(check(a))


if __name__ == "__main__":
    main()
