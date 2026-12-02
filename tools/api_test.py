#!/usr/bin/env python3
"""
Host-side test driver for the SMS gateway REST API v1 (docs/api.md).

Nothing secret lives here: the gateway address, the admin password and
the tokens come from the environment or the command line.

    SMSGW_URL        the gateway, e.g. http://192.0.2.10 (required)
    SMSGW_ADMIN      the admin password (only for `keys`)
    SMSGW_TOKEN      a token with send + read (most checks)
    SMSGW_TOKEN_READ a read-only token (scope checks)
    SMSGW_TOKEN_ADMIN an admin token (bench: release / hold sending)

Commands:
    keys             create three keys through the admin pages (send+read,
                     read, admin) and print them as shell exports
    check            functional checks that cost no SMS: auth, throttle,
                     scopes, validation, cost protection, idempotency,
                     cancel, inbox, cursor, errors. Queued messages go to
                     --fake (default +999123456789, unallocated) and are
                     cancelled again; a bench build must hold its sending
    stress           the stress cases of design 2 (see `stress -h`)
    send NUMBER      ONE real message (costs an SMS part per 153 / 67
                     characters) with a delivery report, waits for the
                     final state; --replay repeats the POST with the same
                     Idempotency-Key and checks that no second message
                     exists; --parts N makes it N parts long
    hold on|off      bench builds: hold / release the real sending
    openapi [FILE]   checks live answers of every endpoint against
                     docs/openapi.yaml (types, required fields, enums;
                     needs PyYAML)

Exit code 0 when every check passed. Python 3.8+, standard library only.
"""

import argparse
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request

URL = os.environ.get("SMSGW_URL", "")
HOST = urllib.parse.urlparse(URL).hostname
PORT = urllib.parse.urlparse(URL).port or 80

FAILS = []


def log(*a):
    print(*a, flush=True)


def ok(cond, what):
    if cond:
        log("  ok   ", what)
    else:
        log("  FAIL ", what)
        FAILS.append(what)
    return cond


def call(method, path, body=None, token=None, headers=None, timeout=20, raw=None):
    """One request on its own connection: (status, headers dict, parsed JSON or text)."""
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    h = {"Connection": "close"}
    if token:
        h["Authorization"] = "Bearer " + token
    data = None
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    try:
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        text = r.read()
        hd = {k.lower(): v for k, v in r.getheaders()}
        try:
            j = json.loads(text) if text else None
        except ValueError:
            j = text.decode("utf-8", "replace")
        return r.status, hd, j
    finally:
        c.close()


def code(j):
    return j.get("error", {}).get("code") if isinstance(j, dict) else None


# --- keys through the admin pages -------------------------------------------------------------

def admin_opener():
    import http.cookiejar

    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    pw = os.environ.get("SMSGW_ADMIN")
    if pw is None:
        sys.exit("SMSGW_ADMIN (the admin password) is not set")
    data = urllib.parse.urlencode({"password": pw, "next": "/"}).encode()
    op.open(URL + "/login", data, timeout=10)
    return op


def form_token(op, page="/keys"):
    """The session's form token from a page's forms (0.6.0: every form POST carries it)."""
    html = op.open(URL + page, timeout=30).read().decode()
    m = re.search(r"name=ft value=([0-9a-f]{32})", html)
    return m.group(1) if m else ""


def create_key(op, name, scopes, hour=0, day=0):
    form = {"name": name, "hour": str(hour), "day": str(day), "ft": form_token(op)}
    for s in scopes:
        form[s] = "1"
    data = urllib.parse.urlencode(form).encode()
    html = op.open(URL + "/keys/create", data, timeout=30).read().decode()
    m = re.search(r"<code>(sgw_[0-9a-f]{32})</code>", html)
    if not m:
        sys.exit("key not created: " + re.sub("<[^>]+>", " ", html)[-300:])
    return m.group(1)


def cmd_keys(_):
    op = admin_opener()
    for var, name, scopes in (("SMSGW_TOKEN", "bench-send", ["send", "read"]),
                              ("SMSGW_TOKEN_READ", "bench-read", ["read"]),
                              ("SMSGW_TOKEN_ADMIN", "bench-admin", ["admin"])):
        print("export %s=%s" % (var, create_key(op, name, scopes)))


def env_token(var):
    t = os.environ.get(var)
    if not t:
        sys.exit(var + " is not set (see `keys`)")
    return t


# --- functional checks ---------------------------------------------------------------------------

def cmd_check(a):
    tok = env_token("SMSGW_TOKEN")
    rd = env_token("SMSGW_TOKEN_READ")
    fake = a.fake
    log("healthz / status")
    s, h, j = call("GET", "/api/v1/healthz")
    ok(s == 200 and j == {"status": "ok"}, "healthz 200 without a token")
    s, h, j = call("GET", "/api/v1/status", token=rd)
    ok(s == 200 and j.get("api_version") == "1" and "instance_id" in j, "status 200 with read")
    ok(h.get("cache-control") == "no-store", "no-store")
    held = j.get("queues", {}).get("sending_held")
    log("       sending held:", held)

    log("auth")
    s, h, j = call("GET", "/api/v1/status")
    ok(s in (401, 429) and code(j) in ("unauthorized", "rate_limited"), "no token: 401")
    time.sleep(2.5)
    s, h, j = call("GET", "/api/v1/status", token="sgw_" + "0" * 32)
    ok(s in (401, 429), "unknown token: 401")
    ok(s != 401 or h.get("www-authenticate", "").startswith("Bearer"), "401 with WWW-Authenticate: Bearer")
    s, h, j = call("GET", "/api/v1/status", headers={"Authorization": "Basic Zm9vOmJhcg=="})
    ok(s in (401, 429), "basic auth: 401")
    s, h, j = call("POST", "/api/v1/sms", {"to": fake, "text": "x"}, token=rd)
    ok(s == 403 and code(j) == "forbidden", "read key POST /sms: 403")
    s, h, j = call("GET", "/api/v1/nope", token=tok)
    ok(s == 404 and code(j) == "not_found", "unknown endpoint 404")
    s, h, j = call("DELETE", "/api/v1/sms", token=tok)
    ok(s == 405 and "GET" in h.get("allow", ""), "DELETE /sms 405 + Allow")

    log("throttle: invalid tokens burst, a valid token still served")
    codes = []
    for _ in range(14):
        s, h, j = call("GET", "/api/v1/status", token="sgw_" + "1" * 32)
        codes.append(s)
    ok(429 in codes, "429 within the burst (%s)" % codes)
    s, h, j = call("GET", "/api/v1/status", token="sgw_" + "1" * 32)
    ok(s == 429 and int(h.get("retry-after", "0")) >= 1, "429 has Retry-After")
    s, h, j = call("GET", "/api/v1/status", token=rd)
    ok(s == 200, "valid token served while throttled")
    time.sleep(21)

    log("validation")
    cases = [
        (b"", "application/json", 400, "invalid_json"),
        (b"{", "application/json", 400, "invalid_json"),
        (b'{"to":"%s","to":"%s","text":"x"}' % (fake.encode(), fake.encode()), "application/json", 400, "invalid_json"),
        (b'{"to":"%s","text":"\\ud800"}' % fake.encode(), "application/json", 400, "invalid_json"),
        (b'{"to":"%s","text":"\xc0\x80"}' % fake.encode(), "application/json", 400, "invalid_json"),
        (b'{"to":"%s","text":"x","colour":1}' % fake.encode(), "application/json", 400, "invalid_request"),
        (b'{"to":"%s","text":"x","ttl":30}' % fake.encode(), "application/json", 400, "invalid_request"),
        (b'{"to":"700000001","text":"x"}', "application/json", 422, "invalid_number"),
        (b'{"to":"%s","text":""}' % fake.encode(), "application/json", 422, "invalid_text"),
        (b'{"to":"+420900000001","text":"x"}', "application/json", 422, "number_not_allowed"),
        (b'{"to":"+421905000001","text":"x"}', "application/json", 422, "number_not_allowed"),
        (b'{"to":"+420950000001","text":"x"}', "application/json", 422, "number_not_allowed"),
        (b'{"to":"+420976000001","text":"x"}', "application/json", 422, "number_not_allowed"),
        (b'{"to":"+420820000001","text":"x"}', "application/json", 422, "number_not_allowed"),
        (b'{"to":"%s","text":"x"}' % fake.encode(), "text/plain", 415, "unsupported_media_type"),
    ]
    for raw, ct, st, cd in cases:
        s, h, j = call("POST", "/api/v1/sms", token=tok, raw=raw, headers={"Content-Type": ct})
        ok(s == st and code(j) == cd, "%r -> %d %s (got %d %s)" % (raw[:40], st, cd, s, code(j)))
    s, h, j = call("POST", "/api/v1/sms", token=tok, raw=b"{" + b" " * 4200 + b"}",
                   headers={"Content-Type": "application/json"})
    ok(s == 413 and code(j) == "payload_too_large", "4.2 kB body: 413")
    s, h, j = call("POST", "/api/v1/sms", {"to": fake, "text": "x"}, token=tok,
                   headers={"Idempotency-Key": "x" * 65})
    ok(s == 400 and code(j) == "invalid_idempotency_key", "65-char Idempotency-Key: 400")
    s, h, j = call("GET", "/api/v1/inbox?limit=51", token=rd)
    ok(s == 400 and code(j) == "invalid_parameter", "limit 51: 400")
    s, h, j = call("GET", "/api/v1/sms?cursor=00000001000077777777", token=rd)
    ok(s == 400 and code(j) == "invalid_cursor", "tampered cursor: 400")

    log("POST /sms, idempotency, cancel (to %s, sending %s)" % (fake, "held" if held else "NOT held"))
    if not held and not a.force:
        log("  skipped: sending is not held (bench: `hold on` first, or --force)")
    else:
        key = "check-%d" % int(time.time())
        s, h, j = call("POST", "/api/v1/sms", {"to": fake, "text": "Bench č \U0001F600", "ref": "check"},
                       token=tok, headers={"Idempotency-Key": key})
        ok(s == 202 and j.get("status") == "queued" and j.get("encoding") == "ucs2", "202 queued ucs2 (%s)" % j)
        mid = j.get("id") if isinstance(j, dict) else None
        s2, h2, j2 = call("POST", "/api/v1/sms", {"ref": "check", "text": "Bench č \U0001F600", "to": fake},
                          token=tok, headers={"Idempotency-Key": key})
        ok(s2 == 202 and j2 == j and h2.get("idempotent-replayed") == "true", "replay: the same answer")
        s3, h3, j3 = call("POST", "/api/v1/sms", {"to": fake, "text": "other"}, token=tok,
                          headers={"Idempotency-Key": key})
        ok(s3 == 422 and code(j3) == "idempotency_conflict", "same key, other body: 422")
        s, h, j = call("GET", "/api/v1/sms/%s" % mid, token=rd)
        ok(s == 200 and j.get("id") == mid and j.get("ref") == "check" and j.get("key_id") is not None,
           "GET /sms/{id}")
        s, h, j = call("GET", "/api/v1/sms/active", token=rd)
        ok(s == 200 and any(m["id"] == mid for m in j["outbox"]), "in /sms/active")
        s, h, j = call("POST", "/api/v1/sms/%s/cancel" % mid, token=tok)
        ok(s == 200 and j.get("status") == "canceled", "cancel 200")
        s, h, j = call("POST", "/api/v1/sms/%s/cancel" % mid, token=tok)
        ok(s == 409 and code(j) == "conflict", "cancel again 409")
        s, h, j = call("POST", "/api/v1/sms/4000000000/cancel", token=tok)
        ok(s == 404, "cancel unknown 404")
        s, h, j = call("GET", "/api/v1/sms/%s" % mid, token=rd)
        ok(s == 200 and j.get("status") == "canceled", "canceled, archived")

    log("sent log and inbox")
    s, h, j = call("GET", "/api/v1/sms?limit=5", token=rd)
    ok(s == 200 and "next_cursor" in j and "has_more" in j, "GET /sms page")
    if s == 200:
        s2, h2, j2 = call("GET", "/api/v1/sms?limit=5&cursor=" + j["next_cursor"], token=rd)
        ok(s2 == 200, "next page by cursor")
    s, h, j = call("GET", "/api/v1/sms?ref=check&limit=50", token=rd)
    ok(s == 200 and all(m["ref"] == "check" for m in j["messages"]), "ref filter")
    s, h, j = call("GET", "/api/v1/sms?from=2026-01-01&to=2030-01-01T00:00:00Z", token=rd)
    ok(s == 200, "time filter")
    s, h, j = call("GET", "/api/v1/sms?from=yesterday", token=rd)
    ok(s == 400, "bad time: 400")
    s, h, j = call("GET", "/api/v1/inbox?limit=3", token=rd)
    ok(s == 200 and "next_since_id" in j, "inbox page")
    if s == 200 and j["messages"]:
        first = j["messages"][0]["id"]
        s, h, j1 = call("GET", "/api/v1/inbox/%d?raw=1" % first, token=rd)
        ok(s == 200 and "tpdu" in j1 and "text" not in j1, "inbox raw: TPDUs without text")
        s, h, j1 = call("POST", "/api/v1/inbox/ack", {"ids": [first, 4000000000]}, token=rd)
        ok(s == 200 and "acked" in j1, "ack (unknown id ignored)")
    s, h, j = call("POST", "/api/v1/inbox/ack", {"ids": list(range(1, 52))}, token=rd)
    ok(s == 400, "ack of 51 ids: 400")
    s, h, j = call("GET", "/api/v1/inbox/4000000000", token=rd)
    ok(s == 404 and code(j) == "not_found", "inbox unknown 404")


# --- stress ----------------------------------------------------------------------------------------

def parallel(n, fn):
    out = [None] * n
    def run(i):
        try:
            out[i] = fn(i)
        except Exception as e:  # noqa: BLE001
            out[i] = ("exc", repr(e))
    ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


def heap():
    s, h, j = call("GET", "/api/v1/status", token=os.environ.get("SMSGW_TOKEN_READ"))
    return j.get("heap", {}) if s == 200 else {}


def cmd_stress(a):
    def case(n):
        return not a.only or n in a.only

    tok = env_token("SMSGW_TOKEN")
    rd = env_token("SMSGW_TOKEN_READ")
    fake = a.fake
    lows = []

    def sample():
        h = heap()
        if h:
            lows.append(h.get("min", 0))
        return h

    log("heap before:", sample())
    if case(1):
        log("1. burst of POSTs: 202 or 503 busy + Retry-After, never anything else")
        ids = []
        hist = {}
        for rnd in range(3):
            # 6 at once: the web server receives at most 6 requests at a time (M1)
            res = parallel(6, lambda i: call("POST", "/api/v1/sms", {"to": fake, "text": "burst %d" % i, "ref": "stress"},
                                             token=tok))
            for r in res:
                k = r[0] if isinstance(r, tuple) and r[0] != "exc" else "exc"
                hist[k] = hist.get(k, 0) + 1
            busy = [r for r in res if isinstance(r, tuple) and r[0] == 503]
            ok(all(r[1].get("retry-after") for r in busy), "round %d: %d x 503, all with Retry-After" % (rnd, len(busy)))
            ids += [r[2]["id"] for r in res if isinstance(r, tuple) and r[0] == 202]
        ok(set(hist) <= {202, 503} and hist.get(503), "6 at once x 3: %s" % hist)
        # 16 at once: beyond the 6 requests the connection is reset at its first data (M1 limit)
        res = parallel(16, lambda i: call("POST", "/api/v1/sms", {"to": fake, "text": "burst16 %d" % i, "ref": "stress"},
                                          token=tok))
        h16 = {}
        for r in res:
            k = r[0] if isinstance(r, tuple) and r[0] != "exc" else "reset"
            h16[k] = h16.get(k, 0) + 1
        ok(set(h16) <= {202, 503, "reset"}, "16 at once: %s" % h16)

    if case(2):
        log("2. 30 s request lifetime: a client that reads nothing of its answer")
        # A tiny receive window set before connecting: the gateway cannot finish
        # sending and must close the request after its 30 s lifetime (patch)
        sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        sk.settimeout(5)
        sk.connect((HOST, PORT))
        sk.sendall(("GET /api/v1/inbox?limit=50 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n" % rd).encode())
        time.sleep(36)
        got = b""
        try:
            while True:
                d = sk.recv(4096)
                if not d:
                    break
                got += d
        except (ConnectionResetError, socket.timeout):
            pass
        sk.close()
        m = re.search(rb"content-length: (\d+)", got, re.I)
        body = got.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in got else b""
        total = int(m.group(1)) if m else -1
        ok(total > 0 and len(body) < total, "cut after the lifetime: %d of %d B received" % (len(body), total))

    if case(3):
        log("3. client disconnects while its write job waits / is written")
        gone = 0
        for i in range(10):
            sk = socket.create_connection((HOST, PORT), timeout=5)
            b = json.dumps({"to": fake, "text": "gone %d" % i, "ref": "stress"}).encode()
            sk.sendall(("POST /api/v1/sms HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: "
                        "application/json\r\nContent-Length: %d\r\n\r\n" % (tok, len(b))).encode() + b)
            time.sleep(0.002 * i)
            sk.close()
            gone += 1
        time.sleep(3)
        s, h, j = call("GET", "/api/v1/status", token=rd)
        ok(s == 200, "gateway answers after %d aborted POSTs" % gone)

    if case(4):
        log("4. two keys reading at once, one client slow (rate-limited reader)")
        def slow(_):
            sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            sk.settimeout(40)
            sk.connect((HOST, PORT))
            sk.sendall(("GET /api/v1/inbox?limit=50 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n" % rd).encode())
            got = b""
            t = time.time()
            while time.time() - t < 25:
                try:
                    d = sk.recv(256)
                except socket.timeout:
                    break
                if not d:
                    break
                got += d
                time.sleep(0.3)
            sk.close()
            return len(got), round(time.time() - t, 1)
        res = {}
        th = threading.Thread(target=lambda: res.setdefault("slow", slow(0)))
        th.start()
        time.sleep(0.5)
        t0 = time.time()
        # 4 at once + the slow one: within the web server's 6 requests at a time
        fast = parallel(4, lambda i: call("GET", "/api/v1/sms?limit=10", token=tok if i % 2 else rd))
        dt = time.time() - t0
        th.join()
        ok(all(isinstance(r, tuple) and r[0] == 200 for r in fast), "fast readers %s in %.1f s" %
           ([r[0] if isinstance(r, tuple) else r for r in fast], dt))
        ok(all(r[2].get("messages") is not None for r in fast if isinstance(r, tuple) and r[0] == 200),
           "every 200 page is a complete JSON page")
        log("       slow reader got (bytes, seconds) %s" % (res.get("slow"),))

    if case(5):
        log("5. reads concurrent with eviction (bench: inject records into a small quota meanwhile)")
        if a.admin_pw:
            def inject():
                op = admin_opener()
                data = urllib.parse.urlencode({"action": "quota", "in": "6", "out": "3", "segment": "4096"}).encode()
                op.open(URL + "/diag/bench/store", data, timeout=30).read()
                for _ in range(6):
                    d = urllib.parse.urlencode({"kind": "single", "count": "40", "chars": "160"}).encode()
                    op.open(URL + "/diag/bench/inject", d, timeout=60).read()
                data = urllib.parse.urlencode({"action": "quota", "in": "492", "out": "404"}).encode()
                op.open(URL + "/diag/bench/store", data, timeout=30).read()
            ti = threading.Thread(target=inject)
            ti.start()
            pages = bad = 0
            since = 0
            while ti.is_alive():
                s, h, j = call("GET", "/api/v1/inbox?limit=20&since_id=%d" % since, token=rd, timeout=30)
                if s == 200:
                    pages += 1
                    ids2 = [m["id"] for m in j["messages"]]
                    bad += ids2 != sorted(ids2) or any(i <= since for i in ids2)
                    since = j["next_since_id"] if j["has_more"] else 0
                elif s != 503:
                    bad += 1
            ti.join()
            ok(bad == 0, "%d inbox pages during eviction, %d bad" % (pages, bad))
        else:
            log("  skipped (SMSGW_ADMIN not set)")

    if case(6):
        log("6. invalid tokens burst while a valid key polls")
        stop = time.time() + 8
        def badclient(_):
            n = 0
            while time.time() < stop:
                call("GET", "/api/v1/status", token="sgw_" + "2" * 32)
                n += 1
            return n
        good = []
        def goodclient():
            while time.time() < stop:
                good.append(call("GET", "/api/v1/status", token=rd)[0])
                time.sleep(0.2)
        tg = threading.Thread(target=goodclient)
        tg.start()
        nbad = parallel(3, badclient)
        tg.join()
        ok(good and all(s == 200 for s in good), "valid key: %d x 200 during %s invalid requests" %
           (len(good), sum(x for x in nbad if isinstance(x, int))))
        time.sleep(21)

    if case(7):
        log("7. 120 mixed requests (4 threads)")
        def mixed(i):
            out = []
            for k in range(30):
                r = k % 6
                if r == 0:
                    out.append(call("POST", "/api/v1/sms", {"to": fake, "text": "mix %d %d" % (i, k), "ref": "stress"},
                                    token=tok)[0])
                elif r == 1:
                    out.append(call("GET", "/api/v1/sms/active", token=rd)[0])
                elif r == 2:
                    out.append(call("GET", "/api/v1/inbox?limit=5", token=rd)[0])
                elif r == 3:
                    out.append(call("GET", "/api/v1/status", token=tok)[0])
                elif r == 4:
                    out.append(call("GET", "/api/v1/sms?limit=5", token=rd)[0])
                else:
                    out.append(call("GET", "/api/v1/healthz")[0])
            return out
        allst = [s for r in parallel(4, mixed) if isinstance(r, list) for s in r]
        hist = {}
        for s in allst:
            hist[s] = hist.get(s, 0) + 1
        ok(len(allst) == 120 and set(hist) <= {200, 202, 503}, "statuses %s" % hist)
        sample()

    if a.admin_pw:
        op = admin_opener()

        def store_job(**kv):
            d = urllib.parse.urlencode(kv).encode()
            return op.open(URL + "/diag/bench/inject", d, timeout=120).read()

        def diag():
            return json.loads(op.open(URL + "/diag/heap", timeout=10).read())

        def by_ref(ref):
            s, h, j = call("GET", "/api/v1/sms/active", token=rd)
            ids = [m["id"] for m in (j or {}).get("outbox", [])]
            found = []
            for i in ids:
                s2, h2, m = call("GET", "/api/v1/sms/%d" % i, token=rd)
                if s2 == 200 and m.get("ref") == ref:
                    found.append(i)
            return found

        if case(8):
            log("8. a write job that cannot start within 5 s (the store busy with a long job): 503 timeout, nothing written")
            tj = threading.Thread(target=store_job, kwargs={"kind": "single", "count": "250", "chars": "160"})
            tj.start()
            time.sleep(1.0)
            t0 = time.time()
            s, h, j = call("POST", "/api/v1/sms", {"to": fake, "text": "deadline", "ref": "deadline"}, token=tok,
                           timeout=30)
            dt = time.time() - t0
            tj.join()
            ok(s == 503 and code(j) == "timeout" and h.get("retry-after"), "503 %s after %.1f s" % (code(j), dt))
            ok(not by_ref("deadline"), "the timed-out message was not written")

        if case(9):
            log("9. the client leaves while its write job waits: cancelled, nothing written")
            g0 = diag()["api"]
            tj = threading.Thread(target=store_job, kwargs={"kind": "single", "count": "120", "chars": "160"})
            tj.start()
            time.sleep(1.0)
            b = json.dumps({"to": fake, "text": "gone pending", "ref": "gone-pending"}).encode()
            sk = socket.create_connection((HOST, PORT), timeout=5)
            sk.sendall(("POST /api/v1/sms HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: "
                        "application/json\r\nContent-Length: %d\r\n\r\n" % (tok, len(b))).encode() + b)
            time.sleep(1.0)
            sk.close()
            tj.join()
            time.sleep(1.0)
            g1 = diag()["api"]
            ok(g1["goneCancelled"] == g0["goneCancelled"] + 1, "goneCancelled %d -> %d" % (g0["goneCancelled"],
                                                                                         g1["goneCancelled"]))
            ok(not by_ref("gone-pending"), "nothing written")

        if case(10):
            log("10. the client leaves right after sending (the job runs): stored, the reply dropped")
            g0 = diag()["api"]
            b = json.dumps({"to": fake, "text": "gone written", "ref": "gone-written"}).encode()
            sk = socket.create_connection((HOST, PORT), timeout=5)
            sk.sendall(("POST /api/v1/sms HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: "
                        "application/json\r\nContent-Length: %d\r\n\r\n" % (tok, len(b))).encode() + b)
            time.sleep(0.05)
            sk.close()
            time.sleep(2.0)
            g1 = diag()["api"]
            stored = by_ref("gone-written")
            log("       goneCancelled %d -> %d, goneDropped %d -> %d, stored %s" % (
                g0["goneCancelled"], g1["goneCancelled"], g0["goneDropped"], g1["goneDropped"], stored))
            # Stored once (the reply dropped, or sent into the half-closed
            # socket when the job was done before the FIN was seen), or not
            # at all (cancelled while pending) - never twice
            ok(len(stored) == 1 or (not stored and g1["goneCancelled"] == g0["goneCancelled"] + 1),
               "stored once or not at all")

        if case(11):
            log("11. low heap (bench: memory held, ~14 kB left for 15 s)")
            d = urllib.parse.urlencode({"action": "hog", "left": "14000", "s": "15"}).encode()
            log("       ", op.open(URL + "/diag/bench/store", d, timeout=10).read().decode())
            low = []
            for k in range(6):
                try:
                    low.append(call("POST", "/api/v1/sms", {"to": fake, "text": "low %d" % k, "ref": "low"},
                                    token=tok, timeout=10)[:3:2])
                except Exception as e:  # noqa: BLE001
                    low.append(("reset", type(e).__name__))
                try:
                    low.append(call("GET", "/api/v1/inbox?limit=20", token=rd, timeout=10)[0])
                except Exception as e:  # noqa: BLE001
                    low.append(("reset", type(e).__name__))
                time.sleep(0.5)
            log("       during:", [x if not isinstance(x, tuple) else (x[0], code(x[1]) if isinstance(x[1], dict)
                                                                              else x[1]) for x in low])
            time.sleep(16)
            s, h, j = call("GET", "/api/v1/status", token=rd)
            ok(s == 200, "after the memory is back: 200 (heap %s)" % (j or {}).get("heap"))
            ok(all((isinstance(x, tuple) and x[0] in (202, 503, "reset")) or x in (200, 503) for x in low),
               "only 202 / 200 / 503 / a dropped connection under low heap")
    else:
        log("8.-11. skipped (SMSGW_ADMIN not set)")

    log("cleanup: cancel the stress messages")
    s, h, j = call("GET", "/api/v1/sms/active", token=rd)
    n = 0
    for m in (j or {}).get("outbox", []):
        s2, _, _ = call("POST", "/api/v1/sms/%d/cancel" % m["id"], token=tok)
        n += s2 == 200
    log("       cancelled", n)
    time.sleep(5)
    log("heap after:", sample(), "lowest seen", min(lows) if lows else None)


# --- real SMS -------------------------------------------------------------------------------------

def cmd_send(a):
    tok = env_token("SMSGW_TOKEN")
    text = a.text or "SMS gateway M4 bench test %s" % time.strftime("%H:%M:%S")
    if a.parts > 1:
        text = (text + " ") * 40
        text = text[: 153 * a.parts - 10]
    key = "send-%d" % int(time.time())
    s, h, j = call("POST", "/api/v1/sms", {"to": a.number, "text": text, "report": True, "ref": "bench-send"},
                   token=tok, headers={"Idempotency-Key": key})
    log("POST", s, j)
    if s != 202:
        return
    mid = j["id"]
    if a.replay:
        s2, h2, j2 = call("POST", "/api/v1/sms", {"to": a.number, "text": text, "report": True, "ref": "bench-send"},
                          token=tok, headers={"Idempotency-Key": key})
        ok(s2 == 202 and j2 == j and h2.get("idempotent-replayed") == "true", "replay returns the original %s" % j2)
        s3, h3, j3 = call("GET", "/api/v1/sms/active", token=tok)
        ok(sum(1 for m in j3.get("outbox", []) if m["id"] > mid) == 0, "no second message in the outbox")
    t0 = time.time()
    last = None
    while time.time() - t0 < a.wait:
        s, h, m = call("GET", "/api/v1/sms/%d" % mid, token=tok)
        st = (m.get("status"), [p["state"] + "/" + p["report"] for p in m.get("parts", [])]) if s == 200 else s
        if st != last:
            log("  %5.1f s" % (time.time() - t0), st)
            last = st
        if s == 200 and m.get("final"):
            break
        time.sleep(1)
    s, h, m = call("GET", "/api/v1/sms/%d" % mid, token=tok)
    log(json.dumps(m, indent=1, ensure_ascii=False))


class Spec:
    """A small validator for the subset of JSON Schema docs/openapi.yaml uses."""

    def __init__(self, path):
        import yaml  # PyYAML

        with open(path) as f:
            self.doc = yaml.safe_load(f)

    def ref(self, r):
        node = self.doc
        for part in r.lstrip("#/").split("/"):
            node = node[part]
        return node

    def response(self, path, method, status):
        op = self.doc["paths"][path][method]
        r = op["responses"].get(str(status))
        if r is None:
            return None
        if "$ref" in r:
            r = self.ref(r["$ref"])
        return r["content"]["application/json"]["schema"]

    def errors(self, sch, v, where="$"):
        if "$ref" in sch:
            return self.errors(self.ref(sch["$ref"]), v, where)
        out = []
        if "oneOf" in sch:
            if sum(1 for x in sch["oneOf"] if not self.errors(x, v, where)) != 1:
                out.append("%s: matches not exactly one of oneOf (%r)" % (where, v))
            return out
        if "const" in sch and v != sch["const"]:
            return ["%s: %r is not %r" % (where, v, sch["const"])]
        if "enum" in sch and v not in sch["enum"]:
            return ["%s: %r not in %s" % (where, v, sch["enum"])]
        t = sch.get("type")
        if t:
            names = t if isinstance(t, list) else [t]
            kinds = {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list,
                     "null": type(None)}
            good = any(isinstance(v, kinds[n]) and not (n == "integer" and isinstance(v, bool)) for n in names)
            if not good:
                return ["%s: %r is not %s" % (where, v, t)]
        if isinstance(v, dict):
            for k in sch.get("required", []):
                if k not in v:
                    out.append("%s: missing %s" % (where, k))
            props = sch.get("properties", {})
            for k, x in v.items():
                if k in props:
                    out += self.errors(props[k], x, where + "." + k)
                elif props and sch.get("type") == "object" and where.count(".") < 1:
                    out.append("%s: field %s not in the spec" % (where, k))
        if isinstance(v, list) and "items" in sch:
            for i, x in enumerate(v[:20]):
                out += self.errors(sch["items"], x, "%s[%d]" % (where, i))
        return out


def cmd_openapi(a):
    tok = env_token("SMSGW_TOKEN")
    rd = env_token("SMSGW_TOKEN_READ")
    spec = Spec(a.file)
    fake = a.fake

    def check(path, method, status, j, what):
        sch = spec.response(path, method, status)
        if sch is None:
            ok(False, "%s: status %d is not in the spec" % (what, status))
            return
        e = spec.errors(sch, j)
        ok(not e, "%s %d %s" % (what, status, "; ".join(e[:4])))

    s, h, j = call("GET", "/api/v1/healthz")
    check("/healthz", "get", s, j, "GET /healthz")
    s, h, j = call("GET", "/api/v1/status", token=rd)
    check("/status", "get", s, j, "GET /status")
    held = s == 200 and j["queues"]["sending_held"]
    s, h, j = call("GET", "/api/v1/status")
    check("/status", "get", s, j, "GET /status without a token")
    s, h, j = call("GET", "/api/v1/sms?limit=50", token=rd)
    check("/sms", "get", s, j, "GET /sms")
    ids = [m["id"] for m in j.get("messages", [])] if s == 200 else []
    for mid in ids[:10]:
        s, h, j = call("GET", "/api/v1/sms/%d" % mid, token=rd)
        check("/sms/{id}", "get", s, j, "GET /sms/%d" % mid)
    s, h, j = call("GET", "/api/v1/sms/4000000000", token=rd)
    check("/sms/{id}", "get", s, j, "GET /sms/unknown")
    s, h, j = call("GET", "/api/v1/sms/active", token=rd)
    check("/sms/active", "get", s, j, "GET /sms/active")
    s, h, j = call("GET", "/api/v1/inbox?limit=50", token=rd)
    check("/inbox", "get", s, j, "GET /inbox")
    for m in (j or {}).get("messages", [])[:5]:
        for q in ("", "?raw=1"):
            s2, h2, j2 = call("GET", "/api/v1/inbox/%d%s" % (m["id"], q), token=rd)
            check("/inbox/{id}", "get", s2, j2, "GET /inbox/%d%s" % (m["id"], q))
    s, h, j = call("POST", "/api/v1/inbox/ack", {"ids": [4000000000]}, token=rd)
    check("/inbox/ack", "post", s, j, "POST /inbox/ack")
    s, h, j = call("POST", "/api/v1/sms", {"to": "+420900000001", "text": "x"}, token=tok)
    check("/sms", "post", s, j, "POST /sms premium")
    s, h, j = call("POST", "/api/v1/sms", {"to": fake}, token=tok)
    check("/sms", "post", s, j, "POST /sms no text")
    if held:
        s, h, j = call("POST", "/api/v1/sms", {"to": fake, "text": "spec"}, token=tok)
        check("/sms", "post", s, j, "POST /sms")
        if s == 202:
            s, h, j2 = call("GET", "/api/v1/sms/%d" % j["id"], token=rd)
            check("/sms/{id}", "get", s, j2, "GET /sms/{queued}")
            s, h, j2 = call("POST", "/api/v1/sms/%d/cancel" % j["id"], token=tok)
            check("/sms/{id}/cancel", "post", s, j2, "POST cancel")
            s, h, j2 = call("POST", "/api/v1/sms/%d/cancel" % j["id"], token=tok)
            check("/sms/{id}/cancel", "post", s, j2, "POST cancel again")


def cmd_hold(a):
    tok = env_token("SMSGW_TOKEN_ADMIN")
    s, h, j = call("POST", "/api/v1/bench/sending", {"held": a.state == "on"}, token=tok)
    log(s, j)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keys")
    c = sub.add_parser("check")
    c.add_argument("--fake", default="+999123456789")
    c.add_argument("--force", action="store_true", help="queue test messages although sending is not held")
    s = sub.add_parser("stress")
    s.add_argument("--fake", default="+999123456789")
    s.add_argument("--admin-pw", action="store_true", help="use SMSGW_ADMIN for the bench cases (5, 8-11)")
    s.add_argument("--only", type=int, nargs="*", help="run only these case numbers")
    t = sub.add_parser("send")
    t.add_argument("number")
    t.add_argument("--text")
    t.add_argument("--parts", type=int, default=1)
    t.add_argument("--replay", action="store_true")
    t.add_argument("--wait", type=int, default=120)
    h = sub.add_parser("hold")
    h.add_argument("state", choices=["on", "off"])
    o = sub.add_parser("openapi")
    o.add_argument("file", nargs="?", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs",
                                                            "openapi.yaml"))
    o.add_argument("--fake", default="+999123456789")
    a = p.parse_args()
    if not URL:
        sys.exit("SMSGW_URL is not set (e.g. SMSGW_URL=http://192.0.2.10; see the help)")
    {"keys": cmd_keys, "check": cmd_check, "stress": cmd_stress, "send": cmd_send, "hold": cmd_hold,
     "openapi": cmd_openapi}[a.cmd](a)
    if FAILS:
        log("\n%d FAILED:" % len(FAILS))
        for f in FAILS:
            log("  -", f)
        sys.exit(1)
    log("\nall checks passed" if a.cmd in ("check", "stress", "openapi") else "")


if __name__ == "__main__":
    main()
