#!/usr/bin/env python3
"""
Host-side checks of the admin web interface (M6): every page, the form
token (CSRF) refusals, hostile received content rendered inert, paging of
the message pages, the admin actions (acknowledge, cancel, Send test SMS)
and the heap while pages load (alone and next to the API stress).

Nothing secret lives here: the address, the admin password and the API
tokens come from the environment (as tools/api_test.py).

    SMSGW_URL          the gateway, e.g. http://192.0.2.10 (required)
    SMSGW_ADMIN        the admin password
    SMSGW_TOKEN        a send + read API token (hostile ref, checks via the API)
    SMSGW_TOKEN_ADMIN  an admin token (bench: hold / release the real sending)

Commands:
    pages              every page: 200, complete HTML, the navigation, every
                       form of a page carries the session's form token
    csrf               POSTs without the token, with another token, from a
                       foreign Origin: refused (403); with it: accepted
    hostile            bench builds: synthetic received messages with
                       markup, attribute breakers, bidi overrides, a lone
                       surrogate, invalid UTF-8 and a hostile alphanumeric
                       sender (POST /diag/bench/inject, no SMS cost), a
                       queued message with a hostile ref (to the
                       unallocated +999123456789, sending held): the pages
                       contain only the interface's own markup
    paging [--inject N] the received and sent pages walked by their Older
                       links: every message once, newest first
    actions            acknowledge from a detail page, Send test SMS to
                       +999123456789 (sending held: no SMS), the same form
                       again (a replay, not a second message), a refused
                       number, cancel from the detail page
    heap [--seconds S] [--stress]  pages loaded by 3 clients for S seconds
                       (with --stress: api_test.py stress next to them),
                       /diag/heap sampled: the lowest 8-bit heap, the stacks
    framing            chunked answers parsed strictly from a raw
                       socket - a refused Send test SMS with 3,000 '&' (the
                       form comes back with a 15 kB escaped echo), the message
                       pages while the StoreTask runs a long job, a settings
                       save; a non-hex nonce never echoed; clients that leave
                       right after posting a send; logout by POST only;
                       Referrer-Policy on the pages
    flood --mode M     a flood that ignores Retry-After -
                       pages (logged in), unauth (login redirects, API 401s,
                       404s) or conn (connections opened and closed without
                       a request) - from --threads clients for --seconds,
                       optionally with the API stress; meanwhile a valid API
                       key polls /api/v1/status (latency), the uptime is
                       watched (resets) and the tasks' CPU shares are read
                       (/diag/tasks, bench builds); at the end the modem's
                       counters, the loop task's longest gap, the heap
    tls --lab DIR --host IP [--runs N] [--only NAME ...]
                       0.7.0: the webhook's and the e-mail's TLS through the
                       Notifications forms (not a bench shortcut): form
                       refusals (https accepted, insecure with http://, a bad
                       fingerprint, a reserved / CR-LF header, a CA that is
                       not PEM / too large), header values never shown, the
                       insecure alarm; then every webhook mode and failure
                       case against tools/tls_lab.py serve DIR (bench builds:
                       POST /diag/bench/tls runs with the configured
                       settings) and the SMTP security modes against
                       tools/smtp_sink.py with --tls-cert (the test button).
                       The lab's certificates for IP come from
                       `tools/tls_lab.py gen DIR --host IP`. Leaves both
                       channels disabled
    upload FILE        install a firmware image by the Firmware page (the
                       form token in the query string); prints the result
    send NUMBER        ONE real SMS through the Send test SMS page with a
                       delivery report (costs one part); the real sending is
                       released for it and held again; waits for the report

Exit code 0 when every check passed. Python 3.8+, standard library only.
"""

import argparse
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import api_test as A  # noqa: E402  (call(), the URL)

URL = A.URL
FAKE = "+999123456789"
FAILS = []


def log(*a):
    print(*a, flush=True)


def ok(cond, what):
    log("  ok   " if cond else "  FAIL ", what)
    if not cond:
        FAILS.append(what)
    return cond


class Session:
    """A logged-in admin session (cookie jar)."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                              NoRedirect())
        pw = os.environ.get("SMSGW_ADMIN")
        if pw is None:
            sys.exit("SMSGW_ADMIN (the admin password) is not set")
        st, _, _ = self.req("POST", "/login", {"password": pw, "next": "/"})
        if st != 302:
            sys.exit("login failed: HTTP %d" % st)

    def req(self, method, path, form=None, headers=None, timeout=30):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        r = urllib.request.Request(URL + path, data=data, method=method, headers=headers or {})
        try:
            with self.op.open(r, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8", "replace")

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def token(self, page="/"):
        _, _, html = self.get(page)
        m = re.search(r"name=ft value=([0-9a-f]{32})", html)
        return m.group(1) if m else ""

    def heap(self):
        _, _, t = self.get("/diag/heap")
        return json.loads(t)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


# The interface's own markup: any other tag in a page came from content
TAGS = {"html", "head", "meta", "title", "link", "body", "header", "b", "nav", "a", "main", "section", "h2", "h3",
        "p", "table", "tr", "th", "td", "bdi", "span", "small", "div", "form", "input", "button", "i", "code",
        "footer", "script", "select", "option", "label", "textarea", "pre", "br"}


def foreign_markup(html):
    """Tags that are not the interface's, and script elements other than the asset link."""
    bad = []
    for m in re.finditer(r"<(/?)([a-zA-Z][a-zA-Z0-9]*)", html):
        if m.group(2).lower() not in TAGS:
            bad.append(html[m.start():m.start() + 40])
    for m in re.finditer(r"<script([^>]*)>", html):
        if not re.match(r" src='/a\.js\?v=[0-9a-f]{8}'$", m.group(1)):
            bad.append(m.group(0))
    if "‮" in html or "⁦" in html or "⁧" in html:
        bad.append("a bidi control applied")
    if re.search(r"\son[a-z]+=", html.replace("onerror=alert", "")):
        bad.append("an event handler attribute")
    return bad


PAGES = ["/", "/logout", "/msg/in", "/msg/out", "/send", "/keys", "/cost", "/notify", "/network", "/system", "/firmware",
         "/logs", "/logs?level=warning", "/logs?level=error&refresh=10", "/password"]


def cmd_pages(_):
    s = Session()
    for p in PAGES:
        t0 = time.time()
        st, hd, html = s.get(p)
        dt = (time.time() - t0) * 1000
        forms = len(re.findall(r"<form method=post", html))
        tokens = len(re.findall(r"<form method=post[^>]*>(<input type=hidden name=ft value=[0-9a-f]{32}>|)", html))
        with_token = len(re.findall(r"<form method=post[^>]*><input type=hidden name=ft value=[0-9a-f]{32}>", html))
        upload = len(re.findall(r"action='/firmware\?ft=[0-9a-f]{32}'", html))
        ok(st == 200 and html.rstrip().endswith("</html>") and "<nav>" in html,
           "%-28s 200, %5d B, %4.0f ms, complete" % (p, len(html), dt))
        ok(forms == with_token + upload and tokens == forms, "%-28s %d form(s), each with the form token" % (p, forms))
        ok(not foreign_markup(html), "%-28s only the interface's markup" % p)
        ok(hd.get("Content-Security-Policy", "").startswith("default-src 'self'"), "%-28s CSP header" % p)
    h = s.heap()
    log("  heap after the pages: %d B free, lowest since boot %d B" % (h["free8bit"], h["min8bit"]))


def cmd_csrf(_):
    s = Session()
    ft = s.token("/send")
    ok(len(ft) == 32, "the session has a form token")
    st, _, html = s.req("POST", "/logs/clear", {})
    ok(st == 403 and "Form refused" in html, "no token: 403")
    st, _, _ = s.req("POST", "/logs/clear", {"ft": "0" * 32})
    ok(st == 403, "another token: 403")
    st, _, _ = s.req("POST", "/logs/clear", {"ft": ft}, headers={"Origin": "http://evil.example"})
    ok(st == 403, "the right token from a foreign Origin: 403")
    other = Session()
    st, _, _ = s.req("POST", "/logs/clear", {"ft": other.token("/send")})
    ok(st == 403, "the token of another session: 403")
    host = urllib.parse.urlparse(URL).netloc
    st, hd, _ = s.req("POST", "/logs/clear", {"ft": ft}, headers={"Origin": "http://" + host})
    ok(st == 302, "the right token, the own Origin: accepted (302 back to the log)")
    st, _, _ = s.req("POST", "/system/restart", {})
    ok(st == 403, "restart without the token: 403 (nothing restarted)")
    st, _, _ = s.req("POST", "/send", {"to": FAKE, "text": "x", "encoding": "auto", "nonce": "0" * 16})
    ok(st == 403, "Send test SMS without the token: 403")
    # the upload takes the token in its query string
    body = b"--b\r\nContent-Disposition: form-data; name=\"firmware\"; filename=\"x.bin\"\r\n" \
           b"Content-Type: application/octet-stream\r\n\r\nnot an image\r\n--b--\r\n"
    r = urllib.request.Request(URL + "/firmware", data=body, method="POST",
                               headers={"Content-Type": "multipart/form-data; boundary=b"})
    try:
        with s.op.open(r, timeout=30) as resp:
            st = resp.status
    except urllib.error.HTTPError as e:
        st = e.code
    ok(st == 403, "firmware upload without the token: 403")
    logout = Session()
    logout.req("POST", "/logout", {"ft": logout.token("/send")})
    st, _, _ = logout.req("POST", "/logs/clear", {"ft": ft})
    ok(st == 401, "logged out: 401")
    h = s.heap()
    log("  formRefused counter:", h.get("web", {}).get("formRefused"))


def inject(s, **kw):
    st, _, t = s.req("POST", "/diag/bench/inject", kw, timeout=120)
    if st != 200:
        sys.exit("inject: HTTP %d %s (a bench build is needed)" % (st, t[:200]))
    return json.loads(t)


def gsm7_pack(text):
    bits, n = 0, 0
    out = bytearray()
    acc = 0
    for ch in text:
        acc |= (ord(ch) & 0x7F) << n
        n += 7
        while n >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            n -= 8
    if n:
        out.append(acc & 0xFF)
    return bytes(out)


def deliver_8bit(sender, data):
    """An 8-bit DELIVER from a number (binary data, shown as hex)."""
    d = sender.lstrip("+")
    a = bytes([len(d), 0x91]) + bytes(int((d + "F")[i + 1] + (d + "F")[i], 16) for i in range(0, len(d), 2))
    return (bytes([0x04]) + a + bytes([0x00, 0x04]) + bytes([0x62, 0x11, 0x52, 0x21, 0x00, 0x00, 0x00]) +
            bytes([len(data)]) + data).hex()


HOSTILE = [
    "<script>alert('x')</script>",
    "\"'><img src=x onerror=alert(1)>",
    "pay ‮1234‬ now ⁧rtl⁩ end",
    "&lt;b&gt; already &amp; escaped",
    "</td></tr></table><form action=//evil>",
]


def cmd_hostile(a):
    s = Session()
    first = None
    run = "%04d" % (int(time.time()) % 10000) # a run's messages are new (not duplicates of an earlier run)
    for t in HOSTILE:
        r = inject(s, kind="text", text=t + " " + run, to="+420700000041")
        first = first or r["nextInId"] - 1
    # a lone surrogate (CESU-8 bytes become one UTF-16 unit) and invalid UTF-8
    inject(s, kind="text", text="A\udcff".encode("utf-8", "surrogatepass") + run.encode(), to="+420700000041")
    inject(s, kind="raw", tpdu=deliver_8bit("+420700000041", b"<script>\xff\xfe" + run.encode()))
    r = inject(s, kind="alnum", sender="<b>\"x'&", text="from a hostile alphanumeric sender " + run)
    last = r["nextInId"] - 1
    log("  injected ids %d..%d" % (first, last))
    st, _, html = s.get("/msg/in")
    ok(st == 200, "received list 200")
    bad = foreign_markup(html)
    ok(not bad, "received list: only the interface's markup %s" % (bad[:3] if bad else ""))
    ok("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;" in html, "markup shown as text")
    ok("[U+202E]" in html and "[U+2067]" in html, "bidi controls shown, not applied")
    ok("<bdi>&lt;b&gt;&quot;x&#39;&amp;</bdi>" in html, "the alphanumeric sender escaped in <bdi>")
    for i in range(first, last + 1):
        st, _, h = s.get("/msg/i?id=%d" % i)
        bad = foreign_markup(h)
        ok(st == 200 and not bad and "Received message %d" % i in h,
           "detail %d: only the interface's markup %s" % (i, bad[:2] if bad else ""))
    st, _, h = s.get("/msg/i?id=%d" % (last - 2))
    ok("�" in h, "the lone surrogate shown as U+FFFD")
    st, _, h = s.get("/msg/i?id=%d" % (last - 1))
    ok("3C7363726970743EFFFE" in h, "8-bit data shown as hex")
    # A hostile ref through the API (queued to the unallocated number, sending held)
    tok = os.environ.get("SMSGW_TOKEN")
    if tok:
        st, _, j = A.call("POST", "/api/v1/sms", {"to": FAKE, "text": "ref test <b>", "ref":
                                                 "<script>r</script>\"'‮"}, token=tok)
        ok(st == 202, "queued with a hostile ref (202; got %d %s)" % (st, json.dumps(j)[:120] if st != 202 else ""))
        if st == 202:
            st, _, h = s.get("/msg/o?id=%d" % j["id"])
            bad = foreign_markup(h)
            ok(not bad and "&lt;script&gt;r&lt;/script&gt;&quot;&#39;[U+202E]" in h, "sent detail: the ref inert")
            st, _, h = s.get("/msg/out")
            ok(not foreign_markup(h), "sent list: only the interface's markup")
            A.call("POST", "/api/v1/sms/%d/cancel" % j["id"], token=tok)
    else:
        log("  (SMSGW_TOKEN not set: the hostile ref check skipped)")


def walk(s, first, link_re, row_re):
    ids, pages, path = [], 0, first
    while path and pages < 40:
        st, _, h = s.get(path)
        if st != 200:
            ok(False, "page %s: HTTP %d" % (path, st))
            break
        pages += 1
        section = h[h.find("<h2>Sent log</h2>"):] if "Sent log" in h else h
        ids += [int(x) for x in re.findall(row_re, section)]
        m = re.search(link_re, h)
        path = "/msg/" + m.group(1) if m else None  # the links are relative to /msg/
    return ids, pages


def cmd_paging(a):
    s = Session()
    if a.inject:
        inject(s, kind="single", count=a.inject, chars=60)
    ids, pages = walk(s, "/msg/in", r"href='(in\?before=\d+)'", r"<a href=i\?id=(\d+)>")
    ids_in = ids
    ok(len(ids) == len(set(ids)), "received: %d messages on %d pages, each once" % (len(ids), pages))
    ok(ids == sorted(ids, reverse=True), "received: newest first across the pages")
    ids, pages = walk(s, "/msg/out", r"href='(out\?c=[0-9a-f]{20})'", r"<a href=o\?id=(\d+)>")
    ok(len(ids) == len(set(ids)), "sent: %d messages on %d pages, each once" % (len(ids), pages))
    for path in ("/msg/in?before=abc", "/msg/out?c=zzzz", "/msg/out?c=" + "0" * 20, "/msg/i?id=0",
                 "/msg/i?id=999999999"):
        st, _, h = s.get(path)
        ok(st in (200, 400) and not foreign_markup(h), "bad link %s answered (HTTP %d)" % (path, st))


def form_of(html, action):
    m = re.search(r"<form method=post action='%s'[^>]*>(.*?)</form>" % re.escape(action), html, re.S)
    if not m:
        return None
    return dict(re.findall(r"<input type=hidden name=(\w+) value='?([^'> ]*)'?>", m.group(1)))


def cmd_actions(a):
    s = Session()
    r = inject(s, kind="single", count=1, chars=40)
    iid = r["nextInId"] - 1
    st, _, h = s.get("/msg/i?id=%d" % iid)
    f = form_of(h, "/msg/ack")
    ok(f is not None and f.get("id") == str(iid), "detail %d has the acknowledge form" % iid)
    st, _, h = s.req("POST", "/msg/ack", f or {})
    ok(st == 200 and "Acknowledged" in h, "acknowledged from the page")
    st, _, h = s.get("/msg/i?id=%d" % iid)
    ok("<span class=ok>yes</span>" in h and "/msg/ack" not in h, "detail: acknowledged, no form any more")
    tok = os.environ.get("SMSGW_TOKEN")
    if tok:
        st, _, j = A.call("GET", "/api/v1/inbox/%d" % iid, token=tok)
        ok(st == 200 and j.get("acked") is True, "the API sees it acknowledged")
    # Send test SMS to the unallocated number (the sending is held on a bench build)
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    ok(f is not None and len(f.get("nonce", "")) == 16, "the send form has a nonce")
    f.update({"to": FAKE, "text": "Web test\r\nline two žš", "encoding": "auto", "report": "1"})
    st, _, h = s.req("POST", "/send", f)
    m = re.search(r"Message (\d+) is in the queue: (\d+) part\(s\), (\w+)", h)
    ok(st == 200 and m is not None, "queued from the page: %s" % (m.group(0) if m else h[-300:]))
    if not m:
        return
    oid = int(m.group(1))
    ok(m.group(3) == "ucs2", "UCS-2 for the diacritics")
    st, _, h = s.req("POST", "/send", f)
    ok("the same message, not a second one" in h and ("Message %d" % oid) in h,
       "the same form again: a replay of message %d" % oid)
    st, _, h = s.get("/msg/o?id=%d" % oid)
    ok("<tr><td>Key<td>web" in h and "line two" in h and "(in the queue)" in h, "detail: key web, the text")
    if tok:
        st, _, j = A.call("GET", "/api/v1/sms/%d" % oid, token=tok)
        ok(st == 200 and j.get("key_id") is None and j.get("ref") == "web" and j.get("text") == "Web test\nline two "
           "žš", "the API: key_id null, ref web, CR LF became LF")
    cf = form_of(h, "/msg/cancel")
    ok(cf is not None, "the queued message has the cancel form")
    st, _, h = s.req("POST", "/msg/cancel", cf or {})
    ok(st == 200 and "Canceled" in h and "canceled" in h, "canceled from the page")
    # Refusals: the API's own messages, the form kept
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    f.update({"to": "+420900000123", "text": "premium?", "encoding": "auto"})
    st, _, h = s.req("POST", "/send", f)
    ok("<p class=e>" in h and "premium?" in h and "is in the queue" not in h, "a premium number refused, the text kept: %s" %
       (re.search(r"<p class=e>([^<]*)", h).group(1) if "<p class=e>" in h else "?"))
    f.update({"to": "", "text": "x"})
    st, _, h = s.req("POST", "/send", f)
    ok(st == 400 and "Enter the recipient" in h, "an empty number refused (400)")
    f.update({"to": FAKE, "text": "x", "encoding": "latin1"})
    st, _, h = s.req("POST", "/send", f)
    ok(st == 400 and "Unknown encoding" in h, "an unknown encoding refused (400)")


def cmd_heap(a):
    s = Session()
    stop = [False]
    lows = []
    counts = [0, 0]

    def loader():
        c = Session()
        k = 0
        while not stop[0]:
            p = PAGES[k % len(PAGES)]
            k += 1
            try:
                st, hd, _ = c.get(p, timeout=30)
                counts[0 if st == 200 else 1] += 1
                if st == 503:
                    # A client that honours the refusal (as a browser
                    # reload would) - three loaders
                    # retrying at once flooded the web server at ~80
                    # requests/s and starved the loop task (watchdog)
                    time.sleep(float(hd.get("Retry-After", "0") or 0) or 0.5)
            except Exception:
                counts[1] += 1

    th = [threading.Thread(target=loader, daemon=True) for _ in range(3)]
    for t in th:
        t.start()
    stress = None
    if a.stress:
        stress = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "api_test.py"),
                                   "stress", "--only", "2", "3", "4", "6"], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT)
    t0 = time.time()
    while time.time() - t0 < a.seconds:
        try:
            h = s.heap()
            lows.append(h["free8bit"])
        except Exception:
            pass
        time.sleep(1)
    stop[0] = True
    for t in th:
        t.join(timeout=40)
    # How soon the valid key is answered once the flood stopped
    t_end = time.time()
    recovered = None
    while time.time() - t_end < 60:
        try:
            if A.call("GET", "/api/v1/status", token=tok, timeout=10)[0] == 200:
                recovered = time.time() - t_end
                break
        except Exception:
            pass
        time.sleep(0.2)
    if stress:
        out = stress.communicate(timeout=600)[0].decode()
        log("  api stress:", out.strip().splitlines()[-1] if out.strip() else "?")
    h = s.heap()
    log("  pages: %d x 200, %d other answers (503 = admission refused)" % (counts[0], counts[1]))
    log("  8-bit heap sampled: lowest %d B, last %d B; lowest since boot %d B" %
        (min(lows) if lows else -1, h["free8bit"], h["min8bit"]))
    log("  stacks never used:", json.dumps(h["stackFree"]))
    log("  web:", json.dumps(h.get("web")))
    ok(counts[0] > 0, "pages loaded")


def cmd_send(a):
    s = Session()
    adm = os.environ.get("SMSGW_TOKEN_ADMIN")
    tok = os.environ.get("SMSGW_TOKEN")
    if not adm or not tok:
        sys.exit("SMSGW_TOKEN and SMSGW_TOKEN_ADMIN are needed (release / hold, the result)")
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    f.update({"to": a.number, "text": a.text, "encoding": "auto", "report": "1"})
    A.call("POST", "/api/v1/bench/sending", {"held": False}, token=adm)
    try:
        st, _, h = s.req("POST", "/send", f)
        m = re.search(r"Message (\d+) is in the queue: (\d+) part\(s\), (\w+)", h)
        if not ok(m is not None, "queued from the page"):
            log(h[-400:])
            return
        oid = int(m.group(1))
        log("  message %d, %s part(s), %s" % (oid, m.group(2), m.group(3)))
        t0 = time.time()
        last = None
        while time.time() - t0 < 120:
            st, _, j = A.call("GET", "/api/v1/sms/%d" % oid, token=tok)
            if st == 200 and j["status"] != last:
                last = j["status"]
                log("  %5.1f s  %s %s" % (time.time() - t0, last, [p.get("report") for p in j["parts"]]))
            if st == 200 and j["final"] and j["status"] in ("delivered", "undelivered", "failed", "unknown"):
                break
            time.sleep(0.5)
        st, _, h = s.get("/msg/o?id=%d" % oid)
        ok(not foreign_markup(h), "the detail page of the real message")
        log("  parts row:", re.findall(r"<tr><td>1<td>[^\n]*?(?=<tr>|</table>)", h)[:1])
    finally:
        A.call("POST", "/api/v1/bench/sending", {"held": True}, token=adm)
        log("  real sending held again")


def raw_request(s, method, path, form=None, close_early=False, timeout=60):
    """One request on a raw socket with the session's cookie; returns (status, headers, body) with the
    chunked body parsed strictly (a size line, exactly that many bytes, CR LF) - a framing error raises."""
    import socket
    u = urllib.parse.urlparse(URL)
    cookie = "; ".join("%s=%s" % (c.name, c.value) for c in s.jar)
    body = urllib.parse.urlencode(form).encode() if form is not None else b""
    head = "%s %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nConnection: close\r\n" % (method, path, u.netloc, cookie)
    if form is not None:
        head += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n" % len(body)
    sock = socket.create_connection((u.hostname, u.port or 80), timeout=timeout)
    sock.sendall(head.encode() + b"\r\n" + body)
    if close_early:
        sock.close()
        return None
    data = b""
    while True:
        try:
            k = sock.recv(65536)
        except socket.timeout:
            break
        if not k:
            break
        data += k
    sock.close()
    hend = data.find(b"\r\n\r\n")
    if hend < 0:
        raise ValueError("no end of the headers in %d bytes: %r" % (len(data), data[:80]))
    lines = data[:hend].decode("latin-1").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 "):
        raise ValueError("bad status line %r" % lines[0][:60])
    status = int(lines[0].split()[1])
    hd = {}
    for l in lines[1:]:
        k2, _, v = l.partition(":")
        hd[k2.strip().lower()] = v.strip()
    rest = data[hend + 4:]
    if hd.get("transfer-encoding", "").lower() != "chunked":
        return status, hd, rest.decode("utf-8", "replace")
    out, pos, chunks = b"", 0, 0
    while True:
        e = rest.find(b"\r\n", pos)
        if e < 0:
            raise ValueError("chunk %d: no size line (%d bytes left)" % (chunks, len(rest) - pos))
        size = int(rest[pos:e].split(b";")[0], 16)
        pos = e + 2
        if size == 0:
            break
        if len(rest) < pos + size + 2 or rest[pos + size:pos + size + 2] != b"\r\n":
            raise ValueError("chunk %d of %d bytes: framing broken" % (chunks, size))
        out += rest[pos:pos + size]
        pos += size + 2
        chunks += 1
    return status, hd, out.decode("utf-8", "replace")


def cmd_framing(a):
    s = Session()
    # 1. A refused send with a long text that escapes large
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    # 1,500 '&': 4.5 kB URL-encoded (the form takes up to 8 kB), 7.5 kB escaped in the echo
    f.update({"to": "+420900000123", "text": "&" * 1500, "encoding": "auto"})
    try:
        st, hd, page = raw_request(s, "POST", "/send", f)
        ok(st == 200 and page.rstrip().endswith("</html>") and page.count("&amp;") >= 1500 and "<p class=e>" in page,
           "refused send, 1,500 '&' (%d B page): framing intact, the whole echo" % len(page))
    except (ValueError, OSError) as e:
        ok(False, "refused send with 1,500 '&': %s" % e)
    # the longest UCS-2 text (670 characters with diacritics: ~4.4 kB URL-encoded) is accepted by the form
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    f.update({"to": "+420900000123", "text": "\u017e" * 670, "encoding": "auto"})
    st, _, page = s.req("POST", "/send", f)
    ok(st == 200 and "<p class=e>" in page and page.count("\u017e") >= 670,
       "670 x '\u017e' (%d B posted): reaches the API (refused for the number), the text kept" %
       len(urllib.parse.urlencode(f)))
    # 2. Message pages while the StoreTask is busy with a long job
    done = [False]

    def busy():
        for _ in range(2):
            inject(s, kind="single", count=300, chars=150)
        done[0] = True

    t = threading.Thread(target=busy, daemon=True)
    t.start()
    n = bad = 0
    while not done[0] and n < 40:
        for path in ("/msg/in", "/msg/out"):
            try:
                st, hd, page = raw_request(s, "GET", path)
                n += 1
                if not (st == 200 and page.rstrip().endswith("</html>")):
                    bad += 1
            except ValueError as e:
                bad += 1
                log("  framing:", e)
    t.join(timeout=300)
    ok(n > 0 and bad == 0, "message pages during a long StoreTask job: %d pages, %d broken" % (n, bad))
    # 3. A loop-task job's result page (respondWhenDone)
    ft = s.token("/cost")
    try:
        st, hd, page = raw_request(s, "POST", "/cost", {"prefixes": "+420, +999", "exceptions": "", "hour": "0",
                                                         "day": "0", "ft": ft})
        ok(st == 200 and "were saved" in page and page.rstrip().endswith("</html>"), "settings save: framing intact")
    except ValueError as e:
        ok(False, "settings save: %s" % e)
    ok(hd.get("referrer-policy") == "no-referrer", "Referrer-Policy: no-referrer")
    # 4. A 16-character nonce that is not hex is never echoed
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    f.update({"to": FAKE, "text": "x", "encoding": "auto", "nonce": "x><b>injected</b"})
    st, _, page = s.req("POST", "/send", f)
    m = re.search(r"name=nonce value='([0-9a-f]{16})'", page)
    ok(st == 400 and "injected" not in page and m is not None, "a non-hex nonce: refused, a new one in the form")
    # 5. Clients that leave right after posting a send (sending held, +999)
    for i in range(10):
        st, _, h = s.get("/send")
        f = form_of(h, "/send")
        f.update({"to": FAKE, "text": "left early %d" % i, "encoding": "auto"})
        raw_request(s, "POST", "/send", f, close_early=True)
    time.sleep(8)
    st, _, h = s.get("/send")
    f = form_of(h, "/send")
    f.update({"to": FAKE, "text": "after the early leavers", "encoding": "auto"})
    st, _, page = s.req("POST", "/send", f)
    mm = re.search(r"Message (\d+) is in the queue", page)
    ok(mm is not None, "a send after 10 clients that left: queued (no write slot lost)")
    tok = os.environ.get("SMSGW_TOKEN")
    if tok:
        st, _, j = A.call("GET", "/api/v1/sms/active", token=tok)
        ids = [e["id"] for e in j.get("outbox", [])] if st == 200 else []
        for i in ids:
            A.call("POST", "/api/v1/sms/%d/cancel" % i, token=tok)
        log("  cancelled %d queued test messages" % len(ids))
    # 6. Logout: the GET changes nothing, the POST needs the token
    st, _, page = s.get("/logout")
    ok(st == 200 and "action='/logout'" in page and s.get("/send")[0] == 200, "GET /logout: a page, still logged in")
    st, _, _ = s.req("POST", "/logout", {})
    ok(st == 403 and s.get("/send")[0] == 200, "POST /logout without the token: 403, still logged in")
    ft = s.token("/send")
    st, _, _ = s.req("POST", "/logout", {"ft": ft})
    ok(st == 302 and s.get("/send")[0] == 302, "POST /logout with the token: logged out")


def cmd_flood(a):
    import http.client
    import socket
    u = urllib.parse.urlparse(URL)
    host, port = u.hostname, u.port or 80
    mon = Session()
    cookie = "; ".join("%s=%s" % (c.name, c.value) for c in Session().jar)
    tok = os.environ.get("SMSGW_TOKEN", "")
    stop = [False]
    stats = {"req": 0, "codes": {}, "errors": 0}
    lock = threading.Lock()

    def count(k):
        with lock:
            stats["req"] += 1
            stats["codes"][k] = stats["codes"].get(k, 0) + 1

    def flooder(i):
        paths = {"pages": PAGES, "unauth": ["/", "/api/v1/status", "/nothing-here", "/msg/in", "/login"]}.get(a.mode)
        k = i
        while not stop[0]:
            try:
                if a.mode == "conn":
                    sk = socket.create_connection((host, port), timeout=5)
                    sk.close()
                    count("conn")
                    continue
                c = http.client.HTTPConnection(host, port, timeout=10)
                h = {"Connection": "close"}
                if a.mode == "pages":
                    h["Cookie"] = cookie
                c.request("GET", paths[k % len(paths)], headers=h)
                k += 1
                r = c.getresponse()
                r.read()
                c.close()
                count(r.status)
            except Exception:
                with lock:
                    stats["errors"] += 1

    lat = []
    lat_err = [0]

    def probe_call():
        if not a.probe_from:
            return A.call("GET", "/api/v1/status", token=tok, timeout=30)[0]
        # From a second address of this host (another client on the LAN)
        c = http.client.HTTPConnection(host, port, timeout=30, source_address=(a.probe_from, 0))
        try:
            c.request("GET", "/api/v1/status", headers={"Authorization": "Bearer " + tok, "Connection": "close"})
            r = c.getresponse()
            r.read()
            return r.status
        finally:
            c.close()

    def prober():
        while not stop[0]:
            t0 = time.time()
            try:
                st = probe_call()
                if st == 200:
                    lat.append(time.time() - t0)
                else:
                    lat_err[0] += 1
            except Exception:
                lat_err[0] += 1
            time.sleep(0.5)

    def tasks():
        try:
            return json.loads(mon.get("/diag/tasks", timeout=20)[2])
        except Exception:
            return None

    def modem():
        try:
            return json.loads(mon.get("/diag/modem", timeout=20)[2])["counters"]
        except Exception:
            return None

    h0 = mon.heap()
    m0 = modem()
    t0 = tasks()
    up0 = h0["uptimeMs"]
    log("start: uptime %d s, heap %d B, access point %s" % (up0 // 1000, h0["free8bit"],
                                                             "running" if up0 < 300000 else "stopped (if on)"))
    th = [threading.Thread(target=flooder, args=(i,), daemon=True) for i in range(a.threads)]
    th.append(threading.Thread(target=prober, daemon=True))
    for t in th:
        t.start()
    stress = None
    if a.stress:
        stress = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "api_test.py"),
                                   "stress", "--only", "2", "3", "4", "6", "7"], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT)
    resets = 0
    last_up = up0
    shares = []
    tprev = t0
    start = time.time()
    while time.time() - start < a.seconds:
        time.sleep(5)
        try:
            h = mon.heap()
            if h["uptimeMs"] < last_up:
                resets += 1
                log("  RESET seen (uptime %d s)" % (h["uptimeMs"] // 1000))
                mon = Session()
            last_up = h["uptimeMs"]
        except Exception:
            continue
        tn = tasks()
        if tprev and tn and tn["total"] > tprev["total"]:
            dt = tn["total"] - tprev["total"]
            prev = {x["name"]: x for x in tprev["tasks"]}
            sh = {}
            for x in tn["tasks"]:
                p = prev.get(x["name"])
                if p and x["run"] >= p["run"]:
                    sh[x["name"]] = round(100.0 * (x["run"] - p["run"]) / dt, 1)
            shares.append(sh)
        tprev = tn
    stop[0] = True
    for t in th:
        t.join(timeout=40)
    # How soon the valid key is answered once the flood stopped
    t_end = time.time()
    recovered = None
    while time.time() - t_end < 60:
        try:
            if A.call("GET", "/api/v1/status", token=tok, timeout=10)[0] == 200:
                recovered = time.time() - t_end
                break
        except Exception:
            pass
        time.sleep(0.2)
    if stress:
        out = stress.communicate(timeout=900)[0].decode()
        log("  api stress:", out.strip().splitlines()[-1] if out.strip() else "?")
    time.sleep(3)
    try:
        h = Session().heap()
    except Exception:
        h = None
    if h and h["uptimeMs"] < last_up:
        resets += 1
    m1 = modem()
    log("  flood %s, %d threads, %d s: %d requests/connections (%.0f/s), codes %s, client errors %d" %
        (a.mode, a.threads, a.seconds, stats["req"], stats["req"] / float(a.seconds), stats["codes"], stats["errors"]))
    if lat:
        ls = sorted(lat)
        log("  valid API key: %d answers, latency median %.2f s, max %.2f s, %d failed" %
            (len(ls), ls[len(ls) // 2], ls[-1], lat_err[0]))
    else:
        log("  valid API key: no answer, %d failed" % lat_err[0])
    if shares:
        names = ["async_tcp", "loopTask", "store", "modem", "tiT", "IDLE0", "IDLE1"]
        avg = {n: round(sum(x.get(n, 0) for x in shares) / len(shares), 1) for n in names}
        mn = {n: min(x.get(n, 0) for x in shares) for n in names}
        log("  CPU share %% of one core (average / lowest 5 s window): " +
            ", ".join("%s %s/%s" % (n, avg[n], mn[n]) for n in names))
        if t0:
            log("  cores: " + ", ".join("%s core %s prio %s" % (x["name"], x["core"], x["prio"]) for x in t0["tasks"]
                                        if x["name"] in names[:5]))
    if m0 and m1:
        keys = ["timeouts", "uartFifoOverflows", "uartBufferFull", "resyncDrops", "powerCycles", "unexpectedReboots",
                "permitTimeouts"]
        log("  modem counters during the flood: " + ", ".join("%s +%d" % (k, m1[k] - m0[k]) for k in keys))
    if h:
        log("  heap low-water since boot %d B, loop task's longest gap %d ms, web %s" %
            (h["min8bit"], h["web"].get("loopMaxGapMs", -1), {k: h["web"].get(k) for k in
                                                               ("acceptRefused", "rateRefused", "rateRefusedIp",
                                                                "asyncYields", "refusedLow")}))
    log("  the valid key answered %s after the flood stopped" %
        ("%.1f s" % recovered if recovered is not None else "NOT within 60 s"))
    ok(resets == 0, "no reset during the flood (%d)" % resets)
    if a.expect_api:
        ok(bool(lat) and max(lat) < 15, "the valid API key answered throughout (max latency < 15 s)")
    else:
        ok(recovered is not None, "the valid API key answered again after the flood")


def cmd_upload(a):
    s = Session()
    st, _, h = s.get("/firmware")
    m = re.search(r"action='(/firmware\?ft=[0-9a-f]{32})'", h)
    if not m:
        sys.exit("no upload form")
    data = open(a.file, "rb").read()
    b = "gwupload%d" % int(time.time())
    body = ("--%s\r\nContent-Disposition: form-data; name=\"firmware\"; filename=\"fw.bin\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n" % b).encode() + data + ("\r\n--%s--\r\n" % b).encode()
    r = urllib.request.Request(URL + m.group(1), data=body, method="POST",
                               headers={"Content-Type": "multipart/form-data; boundary=" + b})
    try:
        with s.op.open(r, timeout=240) as resp:
            st, h = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        st, h = e.code, e.read().decode("utf-8", "replace")
    text = re.sub(r"<[^>]+>", " ", h)
    log("HTTP %d:" % st, " ".join(text.split())[-300:])
    ok(st == 200 and "activated" in text, "installed")


# --- 0.7.0: TLS through the Notifications forms -----------------------------------------------------

LAB_SECRET = os.environ.get("SMSGW_WEBHOOK_SECRET", "bench-secret-not-configured")


def page_token(s, action):
    # The page answers 503 + Retry-After while a notify TLS session holds its memory reservation.
    for _ in range(12):
        st, hd, h = s.get("/notify")
        if st != 503:
            break
        ra = {k.lower(): v for k, v in (hd or {}).items()}.get("retry-after", "")
        try:
            wait = int(ra)
        except ValueError:
            wait = 5  # an HTTP-date or nothing
        time.sleep(min(max(wait, 1), 10))
    else:
        sys.exit("the Notifications page kept answering 503 (busy)")
    f = form_of(h, action)
    return (f or {}).get("ft", ""), h


def webhook_form(s, url, mode="bundle", pin="", headers=(), enabled=False, secret=LAB_SECRET):
    ft, _ = page_token(s, "/notify/webhook")
    f = {"ft": ft, "url": url, "wr": "1", "ws": "1", "wy": "1", "hb": "0", "secret": secret, "wtv": mode,
         "wpin": pin}
    if enabled:
        f["en"] = "1"
    for i in range(4):
        n, v = headers[i] if i < len(headers) else ("", "")
        f["hn%d" % i], f["hv%d" % i] = n, v
    return s.req("POST", "/notify/webhook", f)


def smtp_form(s, host, port, sec="starttls", mode="bundle", pin="", user="", pw="", auth_plain=False,
              enabled=False, rcpt="ops@example.test"):
    ft, _ = page_token(s, "/notify/smtp")
    f = {"ft": ft, "host": host, "port": str(port), "ehlo": "sms-gw.test", "from": "sms-gw@example.test",
         "to": rcpt, "user": user, "pass": pw, "subj": "", "rate": "0", "mr": "1", "my": "1", "txt": "1",
         "full": "1", "sec": sec, "mtv": mode, "mpin": pin}
    if enabled:
        f["en"] = "1"
    if auth_plain:
        f["ap"] = "1"
    if not pw:
        f["clr"] = "1"
    return s.req("POST", "/notify/smtp", f)


def ca_form(s, ch, pem=None):
    ft, _ = page_token(s, "/notify/ca")
    f = {"ft": ft, "ch": str(ch)}
    if pem is None:
        f["clear"] = "1"
    else:
        f["pem"] = pem
    return s.req("POST", "/notify/ca", f)


def saved(r):
    st, _, h = r
    return st == 200 and ">Saved<" in h


def refusal(r):
    st, _, h = r
    m = re.search(r"<p class=e>([^<]*)", h) or re.search(r"<h2>Not saved</h2><p>([^<]*)", h)
    return (m.group(1) if m else re.sub(r"<[^>]+>", " ", h)[-200:]) if not saved(r) else ""


def fingerprint(path):
    out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-fingerprint", "-sha256"], capture_output=True,
                         text=True, check=True).stdout
    return out.strip().split("=", 1)[1]


def bench_run(s, count, hs=False, url="", timeout=3600):
    s.req("POST", "/diag/bench/tls", {"action": "url", "url": url})
    st, _, t = s.req("POST", "/diag/bench/tls", {"action": "run", "count": str(count), "gap": "0",
                                                  "hs": "1" if hs else "0", "nogate": "0"})
    if st != 202:
        return {"error": "HTTP %d %s" % (st, t[:100])}
    t0 = time.time()
    while time.time() - t0 < timeout:
        time.sleep(0.5 if count < 5 else 3)
        try:
            st, _, t = s.get("/diag/bench/tls")
            if st in (302, 401):
                # the session was evicted (other clients logged in meanwhile): log in again
                # (a page answers 302 to the login, /diag/* 401)
                s.__init__()
                continue
            j = json.loads(t)
        except (ValueError, OSError):
            continue
        if not j["running"]:
            s.req("POST", "/diag/bench/tls", {"action": "url", "url": ""})
            return j
    s.req("POST", "/diag/bench/tls", {"action": "stop"})
    return {"error": "timeout"}


def summary(j):
    keys = ("runs", "ok", "failed", "held", "lastError", "maxUse", "minFree", "minLargestHandshake", "maxTlsPeak",
            "maxTlsLeft", "hsMin", "hsAvg", "hsMax", "before", "after", "stack", "cipher", "dates")
    return {k: j.get(k) for k in keys}


def last_test(s, ch):
    _, _, h = s.get("/notify")
    sec = h.split("<h2>E-mail</h2>")[1 if ch else 0].split("<h2>E-mail</h2>")[0]
    m = re.search(r"<tr><td>Last test</td><td>([^<]*)</td>", sec)
    return m.group(1) if m else ""


def smtp_test(s, wait=40):
    _, h = page_token(s, "/notify/test")
    fts = re.findall(r"action='/notify/test'[^>]*><input type=hidden name=ft value=([0-9a-f]{32})", h)
    s.req("POST", "/notify/test", {"ft": fts[-1] if fts else "", "ch": "1"})
    t0 = time.time()
    while time.time() - t0 < wait:
        time.sleep(1)
        r = last_test(s, 1)
        if r and r != "sending ...":
            return r
    return "timeout"


def cmd_tls(a):
    s = Session()
    lab, host = a.lab, a.host
    pem = lambda n: open(os.path.join(lab, n)).read()  # noqa: E731
    pin_self = fingerprint(os.path.join(lab, "selfsigned.pem"))
    only = set(a.only or [])
    want = lambda n: not only or n in only  # noqa: E731
    results = []

    if want("forms"):
        log("forms: refusals and masking")
        ok(saved(webhook_form(s, "https://%s:8443/hook" % host)), "an https:// URL is accepted (bundle)")
        ca_form(s, 0, None)  # no stored CA for the next check
        ok(not saved(webhook_form(s, "http://%s:8580/hook" % host, "insecure")), "insecure with http:// refused")
        ok(not saved(webhook_form(s, "https://%s:8448/hook" % host, "pin", "12:34")), "a short fingerprint refused")
        ok(not saved(webhook_form(s, "https://%s:8448/hook" % host, "pin", "")), "pin mode without a pin refused")
        ok(not saved(webhook_form(s, "https://%s:8443/hook" % host, "ca")), "ca mode without a CA refused")
        for bad in (("Host", "x"), ("Content-Length", "1"), ("X-Signature", "f"), ("Bad Name", "x"),
                    ("X-A", "a\r\nX-Injected: 1")):
            ok(not saved(webhook_form(s, "https://%s:8443/hook" % host, headers=[bad])), "header %r refused" % bad[0])
        ok(not saved(ca_form(s, 0, "not a certificate")), "a CA that is not PEM refused")
        big = pem("ca-rsa.pem") * 4
        st, _, h = ca_form(s, 0, big[:5000])
        ok(st in (400, 413) or "4096" in h, "a CA over 4096 bytes refused (HTTP %d)" % st)
        ok(saved(webhook_form(s, "https://%s:8443/hook" % host, headers=[("Authorization", "Bearer lab-token-123")])),
           "a header saved")
        _, _, h = s.get("/notify")
        ok("lab-token-123" not in h and "Authorization" in h, "the header value is never shown, its name is")
        ok(saved(webhook_form(s, "https://%s:8443/hook" % host, headers=[("Authorization", "")])),
           "the form again with the value empty: kept")
        ok(not saved(webhook_form(s, "https://%s:8444/hook" % host, headers=[("Authorization", "")])),
           "another receiver (port) with the value empty: refused (the value must be entered again)")
        ok(not saved(webhook_form(s, "https://%s:8443/hook" % host, headers=[("X-Other", "")])),
           "a renamed header with the value empty: refused")
        ok(saved(webhook_form(s, "http://%s:8580/hook" % host, headers=[("Authorization", "Bearer lab-token-123")])),
           "Authorization with http:// (allowed, warned)")
        _, _, h = s.get("/notify")
        ok("carries a credential and goes UNENCRYPTED" in h, "the page warns about the credential over http://")
        ok(saved(webhook_form(s, "https://%s:8443/hook" % host, "insecure", enabled=True)), "insecure explicitly")
        _, _, h = s.get("/notify")
        ok("INSECURE" in h, "the Notifications page warns (insecure)")
        _, _, h = s.get("/")
        ok("without verification (insecure)" in h, "the Status page has the insecure alarm")
        tok = os.environ.get("SMSGW_TOKEN_READ") or os.environ.get("SMSGW_TOKEN")
        if tok:
            st, _, j = A.call("GET", "/api/v1/status", token=tok)
            ok("notify.tls_insecure" in j.get("alarms", []) and j["webhook"]["tls_verify"] == "insecure"
               and j["webhook"]["transport"] == "https", "/api/v1/status: the alarm, transport https, tls_verify")
        ok(saved(webhook_form(s, "https://%s:8443/hook" % host, headers=[("Authorization", "Bearer lab-token-123")])),
           "back to bundle, the header set again (the receiver ignores it)")

    if not only or not only <= {"forms", "smtp"}:
        cases = [
            # name, url port, mode, pin, CA file, count, expect ("ok" or an error text)
            ("http", "http", 8580, "bundle", "", None, a.runs, "ok"),
            ("ca_rsa", "https", 8443, "ca", "", "ca-rsa.pem", a.runs, "ok"),
            ("ca_ec", "https", 8444, "ca", "", "ca-ec.pem", a.runs, "ok"),
            ("ca_big", "https", 8443, "ca", "", "ca-big.pem", a.runs, "ok"),
            ("pin", "https", 8448, "pin", pin_self, None, a.runs, "ok"),
            ("insecure_rsa", "https", 8443, "insecure", "", None, a.runs, "ok"),
            ("insecure_ec", "https", 8444, "insecure", "", None, a.runs, "ok"),
            ("f_bundle_local", "https", 8443, "bundle", "", None, 1, "no CA of the bundle"),
            ("f_wronghost", "https", 8445, "ca", "", "ca-rsa.pem", 1, "another host name"),
            ("f_expired", "https", 8446, "ca", "", "ca-rsa.pem", 1, "expired"),
            ("f_future", "https", 8449, "ca", "", "ca-rsa.pem", 1, "not valid yet"),
            ("f_otherca", "https", 8447, "ca", "", "ca-rsa.pem", 1, "unknown CA"),
            ("f_wrongpin", "https", 8443, "pin", pin_self, None, 1, "does not match the pin"),
            ("f_close", "https", 8450, "insecure", "", None, 1, "closed the connection during the handshake"),
            ("f_stall", "https", 8451, "insecure", "", None, 1, "handshake timeout"),
            ("f_refused", "https", 8453, "insecure", "", None, 1, "connect failed"),
            ("insecure_expired", "https", 8446, "insecure", "", None, 1, "ok"),
            # the oversized chain (~15 kB Certificate message): delivered, or a clean
            # "out of memory" (the guarded mbedTLS allocator) - never a reset
            ("bigchain_insecure", "https", 8452, "insecure", "", None, 5, "ok|out of memory"),
            ("bigchain_pin", "https", 8452, "pin", fingerprint(os.path.join(lab, "bigchain-leaf.pem")), None, 5,
             "ok|out of memory"),
            ("bigchain_ca", "https", 8452, "ca", "", "ca-chain-root.pem", 5, "ok|out of memory"),
            # many small certificates (~15 kB): the most parsed structures per byte
            ("smallchain_insecure", "https", 8454, "insecure", "", None, 3, "ok|out of memory"),
            ("smallchain_pin", "https", 8454, "pin", fingerprint(os.path.join(lab, "smallchain-leaf.pem")), None, 3,
             "ok|out of memory"),
        ]
        for name, scheme, port, mode, pin, ca, count, expect in cases:
            if only and name not in only and "webhook" not in only:
                continue
            if ca:
                ok(saved(ca_form(s, 0, pem(ca))), "%s: CA %s uploaded" % (name, ca))
            r = webhook_form(s, "%s://%s:%d/hook" % (scheme, host, port), mode, pin)
            if not saved(r):
                ok(False, "%s: settings refused: %s" % (name, refusal(r)))
                continue
            j = bench_run(s, count)
            sm = summary(j)
            results.append({"case": name, **sm})
            log("  %-18s %s" % (name, json.dumps(sm)))
            if expect == "ok":
                ok(j.get("ok") == count and not j.get("failed"), "%s: %s of %d delivered" % (name, j.get("ok"), count))
            elif expect == "ok|out of memory":
                ok(j.get("runs") == count and (not j.get("failed") or "out of memory" in (j.get("lastError") or "")),
                   "%s: %s delivered, %s failed cleanly (%s)" % (name, j.get("ok"), j.get("failed"), j.get("lastError")))
            else:
                ok(j.get("failed") == count and expect in (j.get("lastError") or ""),
                   "%s: refused with '%s' (%s)" % (name, expect, j.get("lastError")))
        if want("webhook") or want("headers"):
            # an extra header goes out (the receiver counts Authorization; its value is never logged)
            def lab_stats():
                with urllib.request.urlopen("http://127.0.0.1:8580/_stats", timeout=5) as r:
                    return json.loads(r.read())
            try:
                n0 = lab_stats().get("with_authorization", 0)
                ok(saved(webhook_form(s, "https://%s:8443/hook" % host, "insecure",
                                      headers=[("Authorization", "Bearer lab-token-123"), ("X-Tenant", "7")])),
                   "headers saved")
                j = bench_run(s, 3)
                ok(j.get("ok") == 3 and lab_stats().get("with_authorization", 0) - n0 == 3,
                   "the extra header went out with each of 3 HTTPS sends")
                ok(saved(webhook_form(s, "https://%s:8443/hook" % host, "insecure")), "headers removed")
            except OSError as e:
                ok(False, "the lab receiver's /_stats on this host: %s" % e)
        if want("webhook") or want("public"):
            webhook_form(s, "https://%s:8443/hook" % host)  # bundle
            for pub in a.public:
                j = bench_run(s, 3, hs=True, url=pub)
                sm = summary(j)
                results.append({"case": "bundle_hs " + pub, **sm})
                log("  bundle hs %-30s %s" % (pub, json.dumps(sm)))
                ok(j.get("ok") == 3, "bundle handshake to %s verified (nothing sent)" % pub)
        webhook_form(s, "http://%s:8580/hook" % host)
        if not only or "webhook" in only:
            ca_form(s, 0, None)

    if want("smtp"):
        log("smtp: security modes through the form and the test button (tools/smtp_sink.py)")
        ok(saved(ca_form(s, 1, pem("ca-rsa.pem"))), "the e-mail CA uploaded")
        ok(not saved(smtp_form(s, host, 2525, "plain", user="u", pw="p")), "AUTH over plain without the permission refused")
        ok(not saved(smtp_form(s, host, 2525, "plain", "insecure")), "a TLS verification with plain SMTP refused")
        scases = [
            ("starttls_ca", 2525, "starttls", "ca", "", "delivered"),
            ("smtps_ca", 4650, "smtps", "ca", "", "delivered"),
            ("starttls_pin", 2525, "starttls", "pin", fingerprint(os.path.join(lab, "rsa.pem")), "delivered"),
            ("starttls_insecure", 2525, "starttls", "insecure", "", "delivered"),
            ("plain", 2525, "plain", "bundle", "", "delivered"),
            ("f_starttls_bundle", 2525, "starttls", "bundle", "", "no CA of the bundle"),
            ("f_smtps_wronghost", 4651, "smtps", "ca", "", "another host name"),
        ]
        ctl = "http://127.0.0.1:%d" % a.sink_control

        def sink(mode):
            urllib.request.urlopen(urllib.request.Request(ctl + "/_mode", data=json.dumps(mode).encode(),
                                                          method="POST"), timeout=5).read()
        for name, port, sec, mode, pin, expect in scases:
            # a relay that offers STARTTLS gives AUTH only over TLS: the plain case talks to one without it
            sink({"starttls": sec != "plain"})
            if not saved(smtp_form(s, host, port, sec, mode, pin, user=a.smtp_user, pw=a.smtp_pass,
                                   auth_plain=sec == "plain" and bool(a.smtp_user))):
                ok(False, "%s: settings refused" % name)
                continue
            r = smtp_test(s)
            log("  %-18s %s" % (name, r))
            ok(expect in r, "%s: %s" % (name, r))
        # STARTTLS required but not offered / a line injected after the 220
        smtp_form(s, host, 2525, "starttls", "ca", user=a.smtp_user, pw=a.smtp_pass)
        sink({"starttls": False})
        r = smtp_test(s)
        log("  %-18s %s" % ("f_no_starttls", r))
        ok("does not offer STARTTLS" in r, "STARTTLS not offered: failed, not continued in plain (%s)" % r)
        sink({"starttls": True, "starttls_inject": True})
        r = smtp_test(s)
        log("  %-18s %s" % ("f_inject", r))
        ok("before the handshake" in r, "a line injected after the 220: refused (%s)" % r)
        sink({"starttls": True, "starttls_inject": False})
        smtp_form(s, host, 2525, "starttls", "bundle")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(results, f, indent=1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pages")
    sub.add_parser("csrf")
    sub.add_parser("hostile")
    g = sub.add_parser("paging")
    g.add_argument("--inject", type=int, default=0)
    sub.add_parser("actions")
    sub.add_parser("framing")
    fl = sub.add_parser("flood")
    fl.add_argument("--mode", choices=["pages", "unauth", "conn"], default="pages")
    fl.add_argument("--threads", type=int, default=6)
    fl.add_argument("--seconds", type=int, default=180)
    fl.add_argument("--stress", action="store_true")
    fl.add_argument("--probe-from", default="", help="the API prober's source address (a second address of this host)")
    fl.add_argument("--expect-api", action="store_true",
                    help="the API key must be answered during the flood (not when it shares the flood's address)")
    h = sub.add_parser("heap")
    h.add_argument("--seconds", type=int, default=60)
    h.add_argument("--stress", action="store_true")
    t = sub.add_parser("tls")
    t.add_argument("--lab", required=True, help="the tools/tls_lab.py gen directory")
    t.add_argument("--host", required=True, help="this PC's address (the lab servers)")
    t.add_argument("--runs", type=int, default=20)
    t.add_argument("--only", nargs="*")
    t.add_argument("--public", nargs="*", default=[], help="https URLs for handshake-only bundle checks")
    t.add_argument("--smtp-user", default="")
    t.add_argument("--smtp-pass", default="")
    t.add_argument("--sink-control", type=int, default=8581)
    t.add_argument("--out", default="")
    u = sub.add_parser("upload")
    u.add_argument("file")
    s = sub.add_parser("send")
    s.add_argument("number")
    s.add_argument("--text", default="SMS brana M6: test ze stranky Send test SMS (s dorucenkou).")
    a = p.parse_args()
    if not URL:
        sys.exit("SMSGW_URL is not set (e.g. SMSGW_URL=http://192.0.2.10; see the help)")
    {"pages": cmd_pages, "csrf": cmd_csrf, "hostile": cmd_hostile, "paging": cmd_paging, "actions": cmd_actions,
     "heap": cmd_heap, "send": cmd_send, "upload": cmd_upload, "framing": cmd_framing,
     "flood": cmd_flood, "tls": cmd_tls}[a.cmd](a)
    log("%d failed" % len(FAILS) if FAILS else "all passed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
