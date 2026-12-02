#!/usr/bin/env python3
"""
M7 soak and crash / power-loss consistency tooling (bench builds).

Everything talks to the gateway over HTTP only, except `rts-sweep`, which
holds the serial port (opening it resets the ESP32; one process on the
port). Results, ledgers and logs go to a durable directory outside the
repository: $SOAK_DIR.

Environment (nothing secret lives here; no bench defaults):
    SMSGW_URL           the gateway, e.g. http://192.0.2.10 (required)
    SOAK_DIR            the results directory (required)
    SOAK_SERIAL         the board's serial port (rts-sweep only)
    SMSGW_ADMIN         the admin password (bench endpoints, settings)
    SMSGW_TOKEN         a send + read API token
    SMSGW_TOKEN_ADMIN   an admin API token (bench: hold / release sending)
    SOAK_NUMBERS        a KEY=value file (never committed): TEST_PHONE, the
                        allow-listed test phone (cut a only), GATEWAY_SIM,
                        the gateway's own number (shown in the operator's
                        prompts); or --numbers-file, or SMSGW_TEST_NUMBER
    SOAK_HOST           this PC's address as the gateway sees it (receivers)
    SOAK_CERTS          a tools/tls_lab.py gen directory for SOAK_HOST
    SOAK_CUT_CMD        optional: a command that power-cycles the board by
                        itself (e.g. a managed PoE switch port, board on PoE
                        only); cut a / b / d then cut at the right moment
                        without the operator's hands (c and e stay manual)
    SOAK_POWER_OFF_CMD, SOAK_POWER_ON_CMD
                        optional: commands that switch the board's power off
                        and back on (a managed PoE port); cut c then keeps
                        the board off for --off-s while the operator sends
    SOAK_LINK_OFF_CMD, SOAK_LINK_ON_CMD
                        optional: commands that take the board's switch port
                        down and up again (board on USB); cut e then needs no
                        cable pull

Commands:
    receivers           start the local HTTPS webhook receiver and the
                        STARTTLS SMTP sink in the background (pid files)
    setup               point the gateway's webhook (HTTPS, own CA) and
                        e-mail (STARTTLS, own CA) at them, enable both
    monitor             every --interval s: uptime, boot count / reason,
                        heap, stacks, store, outbox, notify, modem ->
                        monitor.jsonl; restarts -> reboots.jsonl
    traffic             background workload with a ledger: synthetic
                        received messages, keyed POST /sms to the
                        unallocated +999123456789 (real sending held) with
                        fake part results, inbox reads + acks, sent log
                        reads, hourly a short stress of pages + API
    rts-sweep --runs N  N resets of the ESP32 through the serial RTS line at
                        random moments of a write burst; after each: the
                        store's own invariant check, every acknowledged
                        message of the run present exactly once, keyed
                        sends never doubled, no part sent twice
    modem-reboot --runs N   modem reboots (AT+CFUN=1,1) during the burst,
                        and --cuts M modem supply cuts inside a held CMGS
                        to +999123456789 (cut before the PDU: nothing
                        reaches the network)
    cut a|b|c|d|e|ap    guided power-cut / cable scenarios for the operator
                        (the guided prompts are in Czech)
                        (Czech prompts, polling, PASS / FAIL at the end):
                        a = cut during CMGS (one real SMS to the test number),
                        b = cut during flash writes, c = SMS received while
                        off, d = cut right after a received SMS, e = Ethernet
                        unplugged ~2 min, ap = a phone joins the recovery
                        access point and opens the login page
    copies RUN N        record how many copies of scenario a's SMS arrived
    confirm RUN ano|ne  the operator's word on scenario ap
    verify [--since T] [--until T]
                        the invariants over all ledgers + the device: FAIL on
                        any recorded problem (unless waived with a reason),
                        INCOMPLETE while the operator's entries or the heap
                        verdict (>= 24 h boot) are missing, else PASS;
                        --since / --until (local time or epoch) judge
                        only the ledger records of that time span (one
                        device's part of a ledger that saw two boards;
                        a run that crosses an edge loses its span, so set
                        the edges outside runs)
    waive RUN REASON    a recorded run problem with its written cause
    expect-restart MIN REASON   restarts caused on purpose in the next MIN
    status              one line: what runs, last sample

Python 3.8+, standard library (pyserial for rts-sweep).
"""

import argparse
import hashlib
import http.cookiejar
import json
import os
import random
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

URL = os.environ.get("SMSGW_URL", "")
DIR = os.environ.get("SOAK_DIR", "")
FAKE = "+999123456789"
TOOLS = os.path.dirname(os.path.abspath(__file__))
WEBHOOK_PORT = 8460
SMTP_PORT = 2526
SMTP_CONTROL = 8582
LOCK = threading.Lock()
# verify --since / --until: the ledger records (t, or received for events) and mails (mtime) judged
WINDOW = {"since": None, "until": None}
# traffic: the keyed sends' outcomes for its alive line
SENDS = {"accepted": 0, "refused": 0, "no_answer": 0, "codes": {}}


def now():
    return time.time()


def stamp():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def log(*a):
    print(stamp(), *a, flush=True)


def need(var, value):
    if not value:
        sys.exit("%s is not set (see the help: no bench defaults)" % var)
    return value


def path(name):
    need("SOAK_DIR", DIR)
    os.makedirs(DIR, exist_ok=True)
    return os.path.join(DIR, name)


def append(name, rec):
    """One JSON line, flushed and synced (the ledgers survive a crash of this PC too)."""
    rec = dict(rec)
    rec.setdefault("t", round(now(), 3))
    with LOCK:
        with open(path(name), "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())


def in_window(t):
    """True when the time t is inside verify's --since / --until (always without them)."""
    lo, hi = WINDOW["since"], WINDOW["until"]
    if lo is None and hi is None:
        return True
    return t is not None and (lo is None or t >= lo) and (hi is None or t < hi)


def read_jsonl(name):
    out = []
    try:
        with open(path(name)) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue  # a line torn by a crash of this PC
                    if in_window(r.get("t", r.get("received"))):
                        out.append(r)
    except FileNotFoundError:
        pass
    return out


def paused():
    return os.path.exists(path("traffic.pause"))


def marker_live(name):
    """The pid in $SOAK_DIR/<name> when that process still runs (a stale marker of a killed run is
    removed, with a note), else None. Markers: sweep.active, cut.active, modem.active."""
    p = path(name)
    try:
        pid = int(open(p).read().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)
        return pid
    except OSError:
        log("removing the stale marker %s (pid %d no longer runs)" % (name, pid))
        try:
            os.remove(p)
        except OSError:
            pass
        return None


class Marker:
    """$SOAK_DIR/<name> with this pid while the block runs; refuses when another marker is live."""

    def __init__(self, name, refuse=()):
        self.name, self.refuse = name, refuse

    def __enter__(self):
        for r in self.refuse:
            pid = marker_live(r)
            if pid:
                sys.exit("%s runs (pid %d, %s) - wait until it ends" % (r.split(".")[0], pid, path(r)))
        marker_live(self.name)  # a stale one of a killed run goes
        try:
            fd = os.open(path(self.name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            sys.exit("%s exists (another run started just now): %s" % (self.name, path(self.name)))
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        append("markers.jsonl", {"name": self.name, "event": "start", "pid": os.getpid()})
        return self

    def __exit__(self, *exc):
        append("markers.jsonl", {"name": self.name, "event": "end", "pid": os.getpid()})
        try:
            os.remove(path(self.name))
        except OSError:
            pass
        return False


def marker_spans():
    """[(start, end)] of every sweep / modem / guided run (markers.jsonl; a run still going ends now)."""
    open_, spans = {}, []
    for r in read_jsonl("markers.jsonl"):
        k = (r["name"], r.get("pid"))
        if r["event"] == "start":
            open_[k] = r["t"]
        elif k in open_:
            spans.append((open_.pop(k), r["t"]))
    spans += [(t, now()) for t in open_.values()]
    return spans


# --- HTTP -----------------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Gw:
    """The gateway: an admin session (bench endpoints, pages) and the API."""

    def __init__(self, timeout=15):
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.logged = False

    def _open(self, req, timeout):
        try:
            with self.op.open(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def login(self):
        pw = os.environ.get("SMSGW_ADMIN")
        if pw is None:
            sys.exit("SMSGW_ADMIN (the admin password) is not set")
        data = urllib.parse.urlencode({"password": pw, "next": "/"}).encode()
        st, _, _ = self._open(urllib.request.Request(URL + "/login", data=data, method="POST"), self.timeout)
        self.logged = st == 302
        return self.logged

    def admin(self, method, p, form=None, timeout=None):
        """A page / diag / bench request in the session (logs in again on 401 / 302)."""
        for _ in range(2):
            if not self.logged and not self.login():
                return 0, b"login failed"
            data = urllib.parse.urlencode(form).encode() if form is not None else None
            st, _, body = self._open(urllib.request.Request(URL + p, data=data, method=method),
                                     timeout or self.timeout)
            if st in (401, 302):
                self.logged = False
                continue
            return st, body
        return st, body

    def adminj(self, method, p, form=None, timeout=None):
        st, body = self.admin(method, p, form, timeout)
        try:
            return st, json.loads(body.decode("utf-8", "replace") or "null")
        except ValueError:
            return st, None

    def api(self, method, p, body=None, token=None, headers=None, timeout=None):
        h = {"Authorization": "Bearer " + (token or os.environ.get("SMSGW_TOKEN", ""))}
        h.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        st, hd, raw = self._open(urllib.request.Request(URL + "/api/v1" + p, data=data, method=method, headers=h),
                                 timeout or self.timeout)
        try:
            j = json.loads(raw.decode("utf-8", "replace") or "null")
        except ValueError:
            j = None
        return st, hd, j

    # Shortcuts (each may raise OSError when the board is away)
    def heap(self):
        return self.adminj("GET", "/diag/heap")[1]

    def store(self, tries=20):
        """The store's diagnostics (a read job: 503 while starting / busy / low on memory - retried)."""
        j = None
        for _ in range(tries):
            st, j = self.adminj("GET", "/diag/store")
            if st == 200 and j and "in" in j:
                return j
            time.sleep(2)
        return j

    def modem(self):
        return self.adminj("GET", "/diag/modem")[1]

    def status(self):
        return self.api("GET", "/status")[2]

    def bench_store(self, **form):
        return self.adminj("POST", "/diag/bench/store", {k: str(v) for k, v in form.items()}, timeout=60)

    def bench_modem(self, **form):
        return self.admin("POST", "/diag/bench/modem", {k: str(v) for k, v in form.items()})[0]

    def sending(self, held):
        return self.api("POST", "/bench/sending", {"held": held}, token=os.environ.get("SMSGW_TOKEN_ADMIN"))[0]


def alive(gw, timeout=3):
    """The uptime in ms, or None when the board does not answer."""
    try:
        g = Gw(timeout)
        g.jar, g.logged = gw.jar, gw.logged
        st, j = g.adminj("GET", "/diag/heap")
        gw.logged = g.logged
        if st == 200 and j:
            return j
    except (OSError, ValueError):
        pass
    return None


def wait_down(gw, max_s, quiet=False):
    """Polls until the board stops answering (3 misses in a row); True when it did."""
    t0, miss = now(), 0
    while now() - t0 < max_s:
        if alive(gw, 2) is None:
            miss += 1
            if miss >= 3:
                return True
        else:
            miss = 0
        time.sleep(0.5)
    return False


def wait_back(gw, max_s=300, ready=True):
    """Polls until the board answers again and (ready) its store is open. Returns the heap view."""
    t0 = now()
    while now() - t0 < max_s:
        h = alive(gw, 3)
        if h:
            if not ready:
                return h
            try:
                st = gw.store(1)
                if st and st.get("ready"):
                    return gw.heap()
            except (OSError, ValueError):
                pass
        time.sleep(2)
    return None


def countdown(text, s):
    for k in range(s, 0, -1):
        print("\r  %s ... %3d s " % (text, k), end="", flush=True)
        time.sleep(1)
    print("\r" + " " * 70 + "\r", end="", flush=True)


def banner(*lines):
    print("\n" + "=" * 72, flush=True)
    for l in lines:
        print("  " + l, flush=True)
    print("=" * 72 + "\n", flush=True)


# --- the workload pieces (shared by traffic, the sweep and the scenarios) -------------------

SEQ = {"n": int(now() * 1000) % 100000000}


def token(src):
    with LOCK:
        SEQ["n"] += 1
        n = SEQ["n"]
    return "M7 %s %d %s" % (src, n, secrets.token_hex(2))


def inject(gw, src, run=""):
    """One synthetic received message with a unique text; ledger: pending, then stored / failed / lost."""
    tok = token(src)
    append("inbound.jsonl", {"token": tok, "src": src, "run": run, "state": "pending"})
    try:
        st, j = gw.adminj("POST", "/diag/bench/inject", {"kind": "text", "text": tok, "count": "1"}, timeout=20)
    except OSError as e:
        append("inbound.jsonl", {"token": tok, "src": src, "run": run, "state": "no_answer", "error": str(e)[:60]})
        return None
    if st == 200 and j and j.get("stored") == 1:
        append("inbound.jsonl", {"token": tok, "src": src, "run": run, "state": "stored",
                                 "next_in_id": j.get("nextInId")})
        return tok
    append("inbound.jsonl", {"token": tok, "src": src, "run": run, "state": "refused", "http": st,
                             "answer": (j or {}) if isinstance(j, dict) else str(j)[:80]})
    return None


def post_sms(gw, src, run="", key=None):
    """A keyed POST /sms to the unallocated number (sending held). Ledger: pending, accepted / refused."""
    key = key or ("m7-%s-%s" % (src, secrets.token_hex(6)))
    body = {"to": FAKE, "text": "M7 soak %s" % key, "ref": key, "ttl": 7200}
    append("outbound.jsonl", {"key": key, "src": src, "run": run, "state": "pending"})
    try:
        st, hd, j = gw.api("POST", "/sms", body, headers={"Idempotency-Key": key}, timeout=20)
    except OSError as e:
        append("outbound.jsonl", {"key": key, "src": src, "run": run, "state": "no_answer", "error": str(e)[:60]})
        SENDS["no_answer"] += 1
        return key, None
    if st == 202 and j:
        append("outbound.jsonl", {"key": key, "src": src, "run": run, "state": "accepted", "id": j.get("id"),
                                  "replayed": hd.get("Idempotent-Replayed") == "true"})
        SENDS["accepted"] += 1
        return key, j.get("id")
    code = ((j or {}).get("error") or {}).get("code") if isinstance(j, dict) else None
    append("outbound.jsonl", {"key": key, "src": src, "run": run, "state": "refused", "http": st, "code": code})
    SENDS["refused"] += 1
    what = "%s %s" % (st, code)
    if 400 <= st < 500 and what not in SENDS["codes"]:
        log("KEYED SEND REFUSED %s (%s) - the outbound part of the workload does not run" % (what, key))
    SENDS["codes"][what] = SENDS["codes"].get(what, 0) + 1
    return key, None


def fakesend(gw, src, run=""):
    """The next queued part 'sent' without the modem (sending held). Ledger: a pending line before the
    request (a reset may take the answer away), then the (id, part) it took, or no_answer."""
    req = secrets.token_hex(4)
    append("fakesend.jsonl", {"req": req, "state": "pending", "src": src, "run": run})
    try:
        st, j = gw.bench_store(action="fakesend", result="sent", mr=random.randint(0, 255))
    except OSError:
        append("fakesend.jsonl", {"req": req, "state": "no_answer", "src": src, "run": run})
        return None
    if st == 200 and j and "id" in j:
        append("fakesend.jsonl", {"req": req, "state": "taken", "id": j["id"], "part": j["part"], "src": src,
                                  "run": run})
        return j
    append("fakesend.jsonl", {"req": req, "state": "refused", "http": st, "src": src, "run": run})
    return None


def fakesend_taken():
    """[(t, id, part)] of every part a fakesend handed out (older ledgers: lines with an id)."""
    return [(r["t"], r["id"], r["part"]) for r in read_jsonl("fakesend.jsonl")
            if "id" in r and r.get("state", "taken") == "taken"]


def retry_unanswered(gw, run):
    """After a restart: every keyed send of the run that got no answer is sent again with the same key;
    the gateway must answer a replay (it was stored) or queue it once (it was not)."""
    led = {}
    for r in read_jsonl("outbound.jsonl"):
        if r.get("run") == run:
            led.setdefault(r["key"], []).append(r)
    for k, rs in led.items():
        if not any(r["state"] == "accepted" for r in rs) and any(r["state"] == "no_answer" for r in rs):
            post_sms(gw, rs[0]["src"], run, key=k)


def burst(gw, src, run, stop, stats):
    """The write load of a crash run: received messages, keyed sends, fake results, reads."""
    k = 0
    while not stop.is_set():
        k += 1
        try:
            if inject(gw, src, run):
                stats["stored"] += 1
            if k % 3 == 0:
                post_sms(gw, src, run)
            if k % 3 == 1:
                fakesend(gw, src, run)
            if k % 5 == 0:
                gw.api("GET", "/inbox?limit=20&unacked=1", token=os.environ.get("SMSGW_TOKEN"), timeout=10)
            if k % 7 == 0:
                gw.adminj("POST", "/diag/bench/inject", {"kind": "multi", "parts": "3", "count": "1"}, timeout=20)
        except OSError:
            stats["errors"] += 1
            time.sleep(0.5)


# --- inbox / sent log reading ---------------------------------------------------------------

def inbox_tokens(gw, since_id, pattern=r"M7 \S+ \d+ [0-9a-f]{4}"):
    """{token: [ids]} of every message with a ledger token from since_id on (and the oldest live id)."""
    found, since, oldest = {}, max(0, since_id), None
    rx = re.compile(pattern)
    for _ in range(100000):
        st, _, j = gw.api("GET", "/inbox?since_id=%d&limit=50" % since, timeout=30)
        if st == 503:
            time.sleep(2)
            continue
        if st != 200 or not j:
            raise RuntimeError("inbox read: HTTP %s" % st)
        for m in j["messages"]:
            if oldest is None:
                oldest = m["id"]
            for t in rx.findall(m.get("text") or ""):
                found.setdefault(t, []).append(m["id"])
        if not j.get("has_more"):
            break
        since = j["next_since_id"]
    return found, oldest


def oldest_in(gw):
    st, _, j = gw.api("GET", "/inbox?since_id=0&limit=1", timeout=30)
    return j["messages"][0]["id"] if st == 200 and j and j["messages"] else None


def out_refs(gw, lo, hi, run=None):
    """{ref: [ids]} of the outgoing messages lo <= id < hi (lookups by id: fast on the device). With run:
    every message's part states go to partstates.jsonl (the later checks: a part seen sent / unknown is
    never handed out again and keeps its state)."""
    refs = {}
    for i in range(max(1, lo), hi):
        for _ in range(40):  # 503: starting, busy or low memory (TLS catching up after a restart)
            st, _, j = gw.api("GET", "/sms/%d" % i, timeout=30)
            if st != 503:
                break
            time.sleep(2)
        if st == 200 and j:
            refs.setdefault(j.get("ref"), []).append(i)
            if run is not None:
                append("partstates.jsonl", {"run": run, "id": i,
                                            "states": [p.get("state") for p in j.get("parts", [])]})
    return refs


def part_problems(run=None):
    """A part read as sent / unknown is never handed out by a later fakesend and never read in another
    state later; a part handed out twice is a problem anyway. With run: only the parts the run touched
    (handed out or read after its restart), so a finding is reported once, by its run. Returns (problems,
    fakesends in flight at a reset: of the run or all)."""
    probs = []
    final = {}  # (id, part) -> (t, state) of the first final reading
    touched = set()
    for r in read_jsonl("partstates.jsonl"):
        for k, stt in enumerate(r.get("states") or []):
            key = (r["id"], k + 1)
            if r.get("run") == run:
                touched.add(key)
            if key in final:
                if stt != final[key][1] and (run is None or r.get("run") == run):
                    probs.append("PART STATE CHANGED %s: %s -> %s" % (key, final[key][1], stt))
            elif stt in ("sent", "unknown"):
                final[key] = (r["t"], stt)
    seen = {}
    for r in read_jsonl("fakesend.jsonl"):
        if "id" not in r or r.get("state", "taken") != "taken":
            continue
        key = (r["id"], r["part"])
        seen[key] = seen.get(key, 0) + 1
        if r.get("run") == run:
            touched.add(key)
        if key in final and r["t"] > final[key][0] and (run is None or r.get("run") == run):
            probs.append("PART HANDED OUT AFTER IT WAS %s %s" % (final[key][1].upper(), key))
    probs += ["PART SENT TWICE %s" % (k,) for k, v in seen.items() if v > 1 and (run is None or k in touched)]
    inflight = sum(1 for r in read_jsonl("fakesend.jsonl")
                   if r.get("state") == "no_answer" and (run is None or r.get("run") == run))
    return probs[:20], inflight


def read_outbox_parts(gw, run, skip=()):
    """After a restart: the part states of every message still in the outbox (from the lowest outbox id,
    not only the run's own) into partstates.jsonl. Returns how many parts are unknown now that were not
    read unknown before (parts the restart left unknown)."""
    before = set()
    for r in read_jsonl("partstates.jsonl"):
        for k, stt in enumerate(r.get("states") or []):
            if stt == "unknown":
                before.add((r["id"], k + 1))
    st, _, j = gw.api("GET", "/sms/active", timeout=30)
    ids = sorted(m["id"] for m in (j or {}).get("outbox", [])) if st == 200 else []
    new_unknown = 0
    for i in ids:
        if i in skip:
            continue
        for _ in range(40):
            st, _, one = gw.api("GET", "/sms/%d" % i, timeout=30)
            if st != 503:
                break
            time.sleep(2)
        if st == 200 and one:
            states = [p.get("state") for p in one.get("parts", [])]
            append("partstates.jsonl", {"run": run, "id": i, "states": states, "outbox": True})
            new_unknown += sum(1 for k, x in enumerate(states) if x == "unknown" and (i, k + 1) not in before)
    return new_unknown


def evictions_at(t):
    """The store's eviction counter (persisted) in the last monitor sample before t, or None."""
    ev = None
    for m in read_jsonl("monitor.jsonl"):
        if m.get("t", 0) > t:
            break
        v = (m.get("store") or {}).get("evictions")
        if v is not None:
            ev = v
    return ev


def sent_by_ref(gw, ref, refs):
    return refs.get(ref, [])


def check_run(gw, run, since_id, out_since, ev0=None):
    """The invariants of one crash run (after the restart): ledger vs device. A message is taken as
    evicted only when its id is below the oldest live id AND the store's eviction counter (ev0 = at the
    run's start) grew."""
    problems = []
    inb = [r for r in read_jsonl("inbound.jsonl") if r.get("run") == run]
    stored = {r["token"]: r for r in inb if r["state"] == "stored"}
    unsure = {r["token"] for r in inb if r["state"] in ("pending", "no_answer")} - set(stored)
    oldest = oldest_in(gw)
    d = gw.store() or {}
    evicted_meanwhile = ev0 is not None and (d.get("evictions") or 0) > ev0
    found, _ = inbox_tokens(gw, since_id)
    evicted = 0
    for t, r in stored.items():
        n = len(found.get(t, []))
        if n == 0:
            if oldest is not None and r.get("next_in_id") and r["next_in_id"] - 1 < oldest:
                if evicted_meanwhile:
                    evicted += 1
                    continue  # evicted by the quota meanwhile (counted by the store)
                problems.append("MISSING BELOW THE OLDEST ID WITHOUT AN EVICTION %s" % t)
                continue
            problems.append("LOST %s" % t)
        elif n > 1:
            problems.append("DUPLICATE %s ids %s" % (t, found[t]))
    unsure_present = 0
    for t in unsure:
        n = len(found.get(t, []))
        unsure_present += n == 1
        if n > 1:
            problems.append("DUPLICATE (unanswered) %s ids %s" % (t, found[t]))
    outb = [r for r in read_jsonl("outbound.jsonl") if r.get("run") == run]
    keys = {}
    for r in outb:
        keys.setdefault(r["key"], []).append(r)
    unknown_now = read_outbox_parts(gw, run)
    refs = out_refs(gw, out_since, (d.get("out") or {}).get("next_id", out_since), run) if keys else {}
    for k, rs in keys.items():
        ids = sent_by_ref(gw, k, refs)
        acc = {r.get("id") for r in rs if r["state"] == "accepted"}
        if len(ids) > 1:
            problems.append("OUTBOUND DUPLICATE key %s ids %s" % (k, ids))
        if acc and len(acc) > 1:
            problems.append("KEY ANSWERED WITH TWO IDS %s %s" % (k, sorted(acc)))
        if acc and not ids:
            problems.append("ACCEPTED SEND MISSING %s %s" % (k, sorted(acc)))
    pp, inflight = part_problems(run)
    problems += pp
    return {"stored": len(stored), "unanswered": len(unsure), "unanswered_present": unsure_present,
            "keys": len(keys), "evicted": evicted, "fakesend_inflight": inflight, "parts_unknown": unknown_now,
            "problems": problems}


def device_check(gw):
    """The store's on-device invariant check and its damage counters."""
    for _ in range(40):
        st, v = gw.bench_store(action="verify")
        if st == 200 and v and "problems" in v:
            break
        time.sleep(2)
    d = {}
    for _ in range(40):
        d = gw.store() or {}
        if d.get("ready"):
            break
        time.sleep(2)
    probs = []
    if st != 200 or not v:
        probs.append("verify: HTTP %s" % st)
    elif v.get("problems"):
        probs.append("DEVICE VERIFY %s: %s" % (v["problems"], v.get("notes")))
    for a in d.get("alarms", []):
        if a in ("storage.corrupt", "storage.state_lost", "storage.error"):
            probs.append("ALARM " + a)
    return {"verify": v, "reconciled": d.get("reconciled"), "rebuild_ms": d.get("rebuild_ms"),
            "torn_tails": d.get("torn_tails"), "log_torn": d.get("log_torn_records"),
            "corrupt_bytes": d.get("corrupt_bytes"), "next_in_id": (d.get("in") or {}).get("next_id"),
            "problems": probs}


# --- receivers and settings -----------------------------------------------------------------

def secret():
    p = path("webhook.secret")
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(secrets.token_hex(16))
        os.chmod(p, 0o600)
    return open(p).read().strip()


def certs():
    c = os.environ.get("SOAK_CERTS")
    if not c:
        sys.exit("SOAK_CERTS: a tools/tls_lab.py gen directory for this PC's address")
    return c


def spawn(name, argv):
    pidf = path(name + ".pid")
    if os.path.exists(pidf):
        try:
            os.kill(int(open(pidf).read()), 0)
            log(name, "already runs")
            return
        except (OSError, ValueError):
            pass
    out = open(path(name + ".out"), "a")
    p = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    with open(pidf, "w") as f:
        f.write(str(p.pid))
    log(name, "started, pid", p.pid)


def cmd_receivers(a):
    c = certs()
    os.makedirs(path("mails"), exist_ok=True)
    spawn("webhook", [sys.executable, os.path.join(TOOLS, "webhook_receiver.py"), "--port", str(WEBHOOK_PORT),
                      "--secret", secret(), "--log", path("events.jsonl"),
                      "--tls-cert", os.path.join(c, "rsa.pem"), "--tls-key", os.path.join(c, "rsa.key")])
    spawn("smtp", [sys.executable, os.path.join(TOOLS, "smtp_sink.py"), "serve", "--port", str(SMTP_PORT),
                   "--control", str(SMTP_CONTROL), "--dir", path("mails"),
                   "--tls-cert", os.path.join(c, "rsa.pem"), "--tls-key", os.path.join(c, "rsa.key")])


def cmd_setup(a):
    sys.path.insert(0, TOOLS)
    os.environ["SMSGW_WEBHOOK_SECRET"] = secret()
    import ui_test as U
    host = os.environ.get("SOAK_HOST")
    if not host:
        sys.exit("SOAK_HOST: this PC's address as the gateway sees it")
    pem = open(os.path.join(certs(), "ca-rsa.pem")).read()
    s = U.Session()
    for ch in (0, 1):
        if not U.saved(U.ca_form(s, ch, pem)):
            sys.exit("CA %d not saved: %s" % (ch, U.refusal(U.ca_form(s, ch, pem))))
    r = U.webhook_form(s, "https://%s:%d/hook" % (host, WEBHOOK_PORT), "ca", enabled=True, secret=secret())
    log("webhook https/ca:", "saved" if U.saved(r) else U.refusal(r))
    r = U.smtp_form(s, host, SMTP_PORT, sec="starttls", mode="ca", enabled=True)
    log("e-mail starttls/ca:", "saved" if U.saved(r) else U.refusal(r))


# --- monitor --------------------------------------------------------------------------------

def sample(gw):
    h, d, m, s = gw.heap(), gw.store(), gw.modem(), gw.status()
    rec = {"uptime_s": h["uptimeMs"] // 1000, "boot": h.get("boot"), "free": h["free8bit"],
           "largest": h["largest8bit"], "min": h["min8bit"], "stacks": h["stackFree"],
           "tls_refused": h["tls"]["allocRefused"], "loop_gap": h["web"]["loopMaxGapMs"],
           "validating": h["update"]["validating"], "eth": h["ethLink"], "ap": h["ap"]}
    if d:
        rec["store"] = {k: d.get(k) for k in ("ready", "outbox", "reasm", "pending_reports", "seq", "stored",
                                              "duplicates", "reconciled", "io_errors", "torn_tails",
                                              "log_torn_records", "corrupt_bytes", "unacked_evicted",
                                              "evictions", "alarms", "rebuild_ms")}
        rec["store"]["in_next"] = (d.get("in") or {}).get("next_id")
        rec["store"]["out_next"] = (d.get("out") or {}).get("next_id")
    if m:
        c = m["counters"]
        rec["modem"] = {"state": m["state"], "reg": m["regStat"], "csq": m["csq"], "cmgs": c.get("cmgs"),
                        "reboots": c["unexpectedReboots"], "power_cycles": c["powerCycles"],
                        "overflows": c["uartFifoOverflows"], "delivered": c["delivered"],
                        "deleted": c["deleted"], "me_used": m["meUsed"]}
    if isinstance(s, dict) and all(isinstance(s.get(ch), dict) for ch in ("webhook", "smtp")):
        rec["notify"] = {ch: {k: s[ch].get(k) for k in ("state", "backlog", "delivered", "failed", "given_up",
                                                         "dropped", "skipped", "last_error")}
                         for ch in ("webhook", "smtp")}
        rec["queues"] = s.get("queues")
        rec["alarms"] = s.get("alarms")
        rec["instance"] = s.get("instance_id")
    else:
        # /status answered with an error (e.g. 503 low_memory during a notification's TLS session): the
        # heap part of the sample is kept - such moments are the low ones
        rec["status_missing"] = (json.dumps(s)[:120] if s is not None else None)
    return rec


def cmd_monitor(a):
    gw = Gw()
    last = None
    log("monitor: every %d s into %s" % (a.interval, path("monitor.jsonl")))
    while True:
        t0 = now()
        try:
            rec = sample(gw)
            append("monitor.jsonl", rec)
            boot = (rec.get("boot") or {}).get("count")
            if last is not None:
                lb = (last.get("boot") or {}).get("count")
                if rec["uptime_s"] < last["uptime_s"] or (boot is not None and lb is not None and boot != lb):
                    r = {"uptime_s": rec["uptime_s"], "reason": (rec.get("boot") or {}).get("reason"),
                         "boots": (boot - lb) if boot is not None and lb is not None else None,
                         "count": boot, "sweep": bool(marker_live("sweep.active")),
                         "cut": bool(marker_live("cut.active")), "modem": bool(marker_live("modem.active"))}
                    append("reboots.jsonl", r)
                    log("restart seen:", json.dumps(r))
            last = rec
        except (OSError, ValueError, KeyError, TypeError) as e:
            append("monitor.jsonl", {"error": str(e)[:100]})
        time.sleep(max(1, a.interval - (now() - t0)))


# --- traffic --------------------------------------------------------------------------------

def stress(gw, seconds):
    """A short stress: 3 clients load pages and the API for `seconds`."""
    end, n, refused = now() + seconds, [0], [0]
    pages = ["/", "/msg/in", "/msg/out", "/api", "/notify", "/network", "/system", "/logs"]

    def client(i):
        g = Gw(20)
        while now() < end:
            try:
                if i == 0:
                    st, _, _ = g.api("GET", "/inbox?limit=50", timeout=20)
                elif i == 1:
                    st, _, _ = g.api("GET", "/sms?limit=50", timeout=20)
                else:
                    st, _ = g.admin("GET", random.choice(pages), timeout=20)
                n[0] += 1
                refused[0] += st == 503
            except OSError:
                time.sleep(1)

    ts = [threading.Thread(target=client, args=(i,)) for i in range(3)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return n[0], refused[0]


def cmd_traffic(a):
    gw = Gw()
    since = None
    acked = 0
    last = {"inject": 0, "send": 0, "read": 0, "stress": now(), "log": 0}
    log("traffic: inject every %d s, a keyed send every %d s, reads every 60 s, stress hourly" %
        (a.inject, a.send))
    while True:
        try:
            if paused():
                time.sleep(5)
                continue
            t = now()
            if since is None:
                st = gw.store()
                since = ((st or {}).get("in") or {}).get("next_id", 1) - 1
                append("traffic.jsonl", {"event": "start", "since": since})
            if t - last["inject"] >= a.inject:
                last["inject"] = t
                inject(gw, "traffic")
            if t - last["send"] >= a.send:
                last["send"] = t
                post_sms(gw, "traffic")
                time.sleep(1)
                if not paused():
                    fakesend(gw, "traffic")
            if t - last["read"] >= 60:
                last["read"] = t
                st, _, j = gw.api("GET", "/inbox?since_id=%d&limit=50" % since, timeout=30)
                if st == 200 and j:
                    ids = [m["id"] for m in j["messages"]]
                    if ids:
                        s2, _, _ = gw.api("POST", "/inbox/ack", {"ids": ids}, timeout=30)
                        if s2 == 200:
                            acked += len(ids)
                            since = j["next_since_id"]
                gw.api("GET", "/sms?limit=20", timeout=30)
            if t - last["stress"] >= 3600:
                last["stress"] = t
                n, r = stress(gw, 120)
                append("traffic.jsonl", {"event": "stress", "requests": n, "refused503": r})
            if t - last["log"] >= 600:
                last["log"] = t
                append("traffic.jsonl", {"event": "alive", "since": since, "acked": acked,
                                         "sends_accepted": SENDS["accepted"], "sends_refused": SENDS["refused"],
                                         "sends_no_answer": SENDS["no_answer"], "refusals": SENDS["codes"]})
        except (OSError, ValueError, KeyError, TypeError) as e:
            append("traffic.jsonl", {"event": "error", "error": str(e)[:100]})
            time.sleep(10)
        time.sleep(1)


# --- serial reset sweep ---------------------------------------------------------------------

class Serial:
    """The serial port for the whole sweep: RTS pulses and the boot log."""

    def __init__(self):
        import serial
        self.p = serial.Serial()
        self.p.port = need("SOAK_SERIAL", os.environ.get("SOAK_SERIAL", ""))
        self.p.baudrate = 115200
        self.p.timeout = 0.2
        self.p.dtr = False
        self.p.rts = False
        self.p.open()  # this resets the ESP32 once (counted as run 0)
        self.out = open(path("serial.log"), "ab")
        self.stop = threading.Event()
        self.t = threading.Thread(target=self.reader, daemon=True)
        self.t.start()

    def reader(self):
        while not self.stop.is_set():
            try:
                d = self.p.read(4096)
            except Exception:
                time.sleep(0.5)
                continue
            if d:
                self.out.write(d)
                self.out.flush()

    def reset(self):
        self.out.write(("\n=== M7 RTS reset %s ===\n" % stamp()).encode())
        self.p.rts = True  # EN low through the auto-reset transistors (DTR high)
        time.sleep(0.2)
        self.p.rts = False

    def close(self):
        self.stop.set()
        self.t.join(2)
        self.p.close()


def safe_to_reset(gw):
    h = gw.heap()
    if h["update"]["validating"] or h["update"].get("waitingConfirm"):
        return False, "a new firmware validating"
    m = gw.modem()
    if m and m["counters"].get("cmgs", {}).get("phase", "idle") != "idle":
        return False, "a real CMGS"
    st = gw.status()
    if not st or "queues" not in st:
        return False, "no status (busy)"
    if not st["queues"]["sending_held"]:
        return False, "the real sending is released"
    return True, ""


def cmd_rts_sweep(a):
    gw = Gw()
    h = wait_back(gw, 120)
    if not h:
        sys.exit("the board does not answer")
    for _ in range(12):
        try:
            ok_, why = safe_to_reset(gw)
        except (OSError, ValueError, KeyError, TypeError) as e:
            ok_, why = False, "diagnostics: %s" % e
        if ok_:
            break
        time.sleep(10)
    if not ok_:
        sys.exit("not now: " + why)
    with Marker("sweep.active", refuse=("cut.active", "modem.active")):
        sweep_runs(gw, a)


def sweep_runs(gw, a):
    ser = Serial()
    log("rts-sweep: serial port opened (one reset); waiting for the board")
    try:
        wait_back(gw, 180)
        fails = 0
        for k in range(1, a.runs + 1):
            run = "rts-%s-%d" % (time.strftime("%m%d%H%M"), k)
            try:
                st = gw.store()
                since, out_since, ev0 = st["in"]["next_id"] - 1, st["out"]["next_id"], st.get("evictions")
                boot0 = (gw.heap().get("boot") or {}).get("count")
            except (OSError, ValueError, KeyError, TypeError) as e:
                log("pause: diagnostics: %s" % e)
                time.sleep(30)
                continue
            try:
                ok_, why = safe_to_reset(gw)
            except (OSError, ValueError, KeyError, TypeError) as e:
                ok_, why = False, "diagnostics: %s" % e
            if not ok_:
                log("pause: " + why)
                time.sleep(30)
                continue
            stop, stats = threading.Event(), {"stored": 0, "errors": 0}
            ts = [threading.Thread(target=burst, args=(Gw(10), "sweep", run, stop, stats)) for _ in range(2)]
            for t in ts:
                t.start()
            delay = random.uniform(a.min_delay, a.max_delay)
            time.sleep(delay)
            ser.reset()
            t0 = now()
            stop.set()
            for t in ts:
                t.join(60)
            back = wait_back(gw, 300)
            if not back:
                rec = {"run": run, "k": k, "error": "not back within 300 s"}
                append("sweep.jsonl", rec)
                log(json.dumps(rec))
                fails += 1
                if fails >= 3:
                    break
                continue
            back_s = round(now() - t0, 1)
            retry_unanswered(gw, run)
            dev = device_check(gw)
            chk = check_run(gw, run, since, out_since, ev0)
            boot1 = (back.get("boot") or {}).get("count")
            rec = {"run": run, "k": k, "delay_s": round(delay, 1), "back_s": back_s, "stored": chk["stored"],
                   "unanswered": chk["unanswered"], "unanswered_present": chk["unanswered_present"],
                   "keys": chk["keys"], "evicted": chk["evicted"], "fakesend_inflight": chk["fakesend_inflight"],
                   "parts_unknown": chk["parts_unknown"],
                   "reconciled": dev["reconciled"], "rebuild_ms": dev["rebuild_ms"],
                   "torn_tails": dev["torn_tails"], "log_torn": dev["log_torn"],
                   "boots": (boot1 - boot0) if boot1 is not None and boot0 is not None else None,
                   "reason": (back.get("boot") or {}).get("reason"), "free": back["free8bit"],
                   "problems": dev["problems"] + chk["problems"]}
            if rec["boots"] not in (None, 1):
                rec["problems"].append("boots %s (expected 1)" % rec["boots"])
            append("sweep.jsonl", rec)
            log("run %d/%d: %s" % (k, a.runs, json.dumps({x: rec[x] for x in (
                "delay_s", "back_s", "stored", "unanswered", "fakesend_inflight", "reconciled", "rebuild_ms",
                "problems")})))
    finally:
        ser.close()
        # that close resets the ESP32 once more: keep the marker until the monitor has seen it
        log("rts-sweep: the serial port is closed (that resets the ESP32 once more)")
        time.sleep(70)


# --- modem reboots --------------------------------------------------------------------------

def wait_modem_ready(gw, max_s=240):
    t0 = now()
    while now() - t0 < max_s:
        try:
            m = gw.modem()
            if m and m["state"] == "ready" and m["sendReady"]:
                return round(now() - t0, 1)
        except OSError:
            pass
        time.sleep(2)
    return None


def queued_parts(gw):
    st = gw.status()
    return st["queues"]["queued_parts"] if st else None


def cancel_queued(gw, keep=None):
    """Cancels every queued message but `keep` (before the real sending is released)."""
    st, _, j = gw.api("GET", "/sms/active", timeout=30)
    n = 0
    for m in (j or {}).get("outbox", []) if st == 200 else []:
        if m.get("status") in ("queued", "sending") and m["id"] != keep:
            s2, _, _ = gw.api("POST", "/sms/%d/cancel" % m["id"], {}, timeout=30)
            n += s2 == 200
    return n


def cmd_modem_reboot(a):
    gw = Gw()
    if not wait_back(gw, 60):
        sys.exit("the board does not answer")
    with Marker("modem.active", refuse=("cut.active", "sweep.active")):
        modem_runs(gw, a)


def modem_runs(gw, a):
    for k in range(1, a.runs + 1):
        run = "modem-%s-%d" % (time.strftime("%m%d%H%M"), k)
        wait_modem_ready(gw, 300)  # the bench reboot runs only in the ready state
        st0 = gw.store()
        since, out_since, ev0 = st0["in"]["next_id"] - 1, st0["out"]["next_id"], st0.get("evictions")
        r0 = gw.modem()["counters"]["unexpectedReboots"]
        stop, stats = threading.Event(), {"stored": 0, "errors": 0}
        t = threading.Thread(target=burst, args=(Gw(10), "modem", run, stop, stats))
        t.start()
        time.sleep(random.uniform(2, 10))
        gw.bench_modem(action="reboot")
        t_reboot = now()
        time.sleep(random.uniform(5, 20))
        stop.set()
        t.join(60)
        t1 = now()
        while now() - t1 < 90 and gw.modem()["counters"]["unexpectedReboots"] == r0:
            time.sleep(2)
        ready = wait_modem_ready(gw)
        ready = round(now() - t_reboot, 1) if ready is not None else None
        m = gw.modem()
        chk = check_run(gw, run, since, out_since, ev0)
        dev = device_check(gw)
        rec = {"run": run, "k": k, "ready_after_reboot_s": ready, "reboots_seen": m["counters"]["unexpectedReboots"] - r0,
               "stored": chk["stored"], "problems": chk["problems"] + dev["problems"]}
        if rec["reboots_seen"] != 1:
            rec["problems"].append("modem reboot not seen once (%s)" % rec["reboots_seen"])
        if ready is None:
            rec["problems"].append("modem not ready again")
        append("modem.jsonl", rec)
        log("modem reboot %d/%d: %s" % (k, a.runs, json.dumps(rec)))
    for k in range(1, a.cuts + 1):
        rec = cmgs_supply_cut(gw, k)
        append("modem.jsonl", rec)
        log("modem cut in CMGS %d/%d: %s" % (k, a.cuts, json.dumps(rec)))


def cmgs_supply_cut(gw, k):
    """A real CMGS to the unallocated number held at the prompt; the modem's supply is cut there (before
    the PDU is written: nothing reaches the network). The part must end unknown, never sent again."""
    run = "modemcut-%s-%d" % (time.strftime("%m%d%H%M"), k)
    open(path("traffic.pause"), "w").write(run)
    try:
        time.sleep(3)
        gw.sending(True)
        cancel_queued(gw)
        if wait_modem_ready(gw) is None:
            return {"run": run, "problems": ["modem not ready"]}
        st, _ = gw.admin("POST", "/diag/bench/modem", {"action": "holdcmgs", "prompt": "15", "result": "0"})
        key, mid = post_sms(gw, "modemcut", run)
        if mid is None or queued_parts(gw) != 1:
            gw.bench_modem(action="holdcmgs", prompt=0, result=0)
            return {"run": run, "problems": ["setup: id %s, queued parts %s" % (mid, queued_parts(gw))]}
        parts0 = gw.modem()["counters"]["cmgs"]["parts"]
        gw.sending(False)
        t0, phase = now(), ""
        while now() - t0 < 60:
            phase = gw.modem()["counters"]["cmgs"]["phase"]
            if phase == "held at the prompt":
                break
            time.sleep(0.2)
        gw.sending(True)  # nothing after this part
        if phase != "held at the prompt":
            return {"run": run, "problems": ["the CMGS hold was not seen (%s)" % phase]}
        gw.bench_modem(action="cut")
        # the hold ends, the PDU goes into a dead modem: 120 s without a result, then the power cycle
        t0, final = now(), None
        while now() - t0 < 400:
            st, _, j = gw.api("GET", "/sms/%d" % mid, timeout=20)
            if st == 200 and j and j.get("final"):
                final = j
                break
            time.sleep(5)
        ready = wait_modem_ready(gw, 300)
        time.sleep(30)
        m = gw.modem()
        st, _, j = gw.api("GET", "/sms/%d" % mid, timeout=20)
        probs = []
        status = (j or {}).get("status")
        if status != "unknown":
            probs.append("status %s (expected unknown)" % status)
        attempts = [p.get("attempts") for p in (j or {}).get("parts", [])]
        if attempts != [1]:
            probs.append("attempts %s" % attempts)
        if m["counters"]["cmgs"]["parts"] - parts0 != 1:
            probs.append("CMGS started %d times" % (m["counters"]["cmgs"]["parts"] - parts0))
        if ready is None:
            probs.append("modem not ready again")
        return {"run": run, "k": k, "id": mid, "status": status, "attempts": attempts,
                "error": [(p.get("error_code"), p.get("state")) for p in (j or {}).get("parts", [])],
                "power_cycles": m["counters"]["powerCycles"], "ready_after_s": ready,
                "final_after_s": round(now() - t0) if final else None, "problems": probs}
    finally:
        gw.sending(True)
        try:
            os.remove(path("traffic.pause"))
        except OSError:
            pass


# --- guided operator scenarios -----------------------------------------------------------------

CUT = "TEĎ ODPOJTE NAPÁJENÍ: PoE kabel I USB kabel (oba, brána musí zhasnout)"
PLUG = "ZAPOJTE zpět PoE kabel I USB kabel (oba)"


def auto_cut():
    """Runs SOAK_CUT_CMD (a power cycle that restores power by itself); True when it ran and succeeded."""
    cmd = os.environ.get("SOAK_CUT_CMD")
    if not cmd:
        return False
    print("  Automatické odpojení (SOAK_CUT_CMD) ...", flush=True)
    r = subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        print("  SOAK_CUT_CMD selhal (kód %d) - odpojte ručně." % r.returncode, flush=True)
        return False
    return True


def boot_count(gw, tries=10):
    """The boot counter, read until it answers (a re-login can take over a second); None when it never does."""
    for _ in range(tries):
        h = alive(gw, 4)
        if h and (h.get("boot") or {}).get("count") is not None:
            return h["boot"]["count"]
        time.sleep(1)
    return None


def auto_cycle(gw, boot0, on_down=None):
    """After SOAK_CUT_CMD: waits for the new boot (a short power cycle can be over before three missed polls,
    and a single missed poll is no proof of a cut). boot0 = the boot counter before the cut (never None: the
    callers stop INCONCLUSIVE without it). on_down runs at the first missed poll. Returns (rebooted, heap_after)."""
    t0, called, rebooted = now(), False, False
    while now() - t0 < 90:
        h = alive(gw, 4)   # after a boot the session is gone and the re-login (PBKDF2) takes over a second
        if h is None:
            if not called and on_down:
                on_down()
                called = True
        elif (h.get("boot") or {}).get("count") not in (None, boot0) or h.get("uptimeMs", 1e12) < (now() - t0) * 1000:
            rebooted = True
            break
        time.sleep(0.3)
    if not rebooted:
        print("  Brána běží bez restartu - automatické odpojení nezabralo (je USB odpojené?).", flush=True)
        return False, None
    print("  Napájení bylo přerušeno switchem; brána startuje ...", flush=True)
    back = wait_back(gw, 300)
    if back:
        print("  Brána je zpět, úložiště otevřeno (%d s po příkazu)." % (now() - t0), flush=True)
    else:
        print("  Brána se do 5 min nevrátila!", flush=True)
    return True, back


def guided_cut(gw, off_s=10, max_wait=90):
    """Waits for the operator's (or SOAK_CUT_CMD's) cut and the power back; returns (down_seen, heap_after)."""
    if os.environ.get("SOAK_CUT_CMD"):
        boot0 = boot_count(gw)
        if boot0 is None:
            print("  Bez čítače startů nelze automatický výpadek ověřit - běh končí.", flush=True)
            return False, None
        if auto_cut():
            return auto_cycle(gw, boot0)
    down = wait_down(gw, max_wait)
    if not down:
        print("  Brána stále odpovídá - napájení nebylo odpojeno včas.", flush=True)
        return False, None
    t_down = now()
    print("  Brána neodpovídá (napájení odpojeno).", flush=True)
    countdown("nechte bránu bez napájení", off_s)
    banner(PLUG)
    back = wait_back(gw, 300)
    if back:
        print("  Brána je zpět po %d s, úložiště otevřeno." % (now() - t_down), flush=True)
    else:
        print("  Brána se do 5 min nevrátila!", flush=True)
    return True, back


def result(name, run, rec, probs, inconclusive=False):
    rec.update({"scenario": name, "run": run, "problems": probs,
                "result": "INCONCLUSIVE" if inconclusive else ("FAIL" if probs else "PASS")})
    append("cuts.jsonl", rec)
    banner("Výsledek scénáře %s (%s): %s" % (name, run, rec["result"]),
           *(["Problémy:"] + ["  - " + p for p in probs] if probs else ["Žádný problém."]))
    print(json.dumps(rec, ensure_ascii=False, indent=1), flush=True)
    return 0 if rec["result"] == "PASS" else 1


def numbers(a):
    """KEY=value lines of --numbers-file (TEST_PHONE, GATEWAY_SIM); never written into any result."""
    out = {}
    f = a.numbers_file or os.environ.get("SOAK_NUMBERS", "")
    if f and os.path.exists(f):
        for line in open(f):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                out[k.strip()] = v.strip().strip('"')
    return out


def test_number(a):
    n = os.environ.get("SMSGW_TEST_NUMBER", "") or numbers(a).get("TEST_PHONE", "")
    if not re.fullmatch(r"\+\d{8,15}", n):
        sys.exit("SMSGW_TEST_NUMBER or TEST_PHONE in --numbers-file: the allow-listed test number (+420...)")
    return n


def gateway_number(a):
    """The gateway's own number for the operator's prompts (only printed on the terminal)."""
    return numbers(a).get("GATEWAY_SIM") or "brány"


def cut_a(gw, a, run):
    """Cut during CMGS: one real SMS to the test number, held after its result (variant post: the SMS left
    the modem, the store has not learned it) or at the prompt (variant pre: nothing sent yet)."""
    number = FAKE if a.fake else test_number(a)
    hold = 45
    open(path("traffic.pause"), "w").write(run)
    try:
        time.sleep(3)
        gw.sending(True)
        n = cancel_queued(gw)
        print("  Zrušeno %d čekajících zpráv (testovacích), provoz pozastaven." % n, flush=True)
        if wait_modem_ready(gw, 120) is None:
            return result("a", run, {}, ["modem není připraven"], True)
        form = {"action": "holdcmgs", "prompt": str(hold if a.variant == "pre" else 0),
                "result": str(hold if a.variant == "post" else 0)}
        if a.variant != "natural":
            gw.admin("POST", "/diag/bench/modem", form)
        key = "m7-cut-a-" + run
        body = {"to": number, "text": "M7 test %s (%s): power cut during sending" % (run, a.variant),
                "report": True, "priority": "high", "ref": key}
        append("outbound.jsonl", {"key": key, "src": "cut-a", "run": run, "state": "pending", "real": True})
        st, hd, j = gw.api("POST", "/sms", body, headers={"Idempotency-Key": key}, timeout=20)
        if st != 202:
            gw.bench_modem(action="holdcmgs", prompt=0, result=0)
            return result("a", run, {}, ["POST /sms: HTTP %s %s" % (st, j)], True)
        mid = j["id"]
        append("outbound.jsonl", {"key": key, "src": "cut-a", "run": run, "state": "accepted", "id": mid,
                                  "real": True})
        def abandon(why):
            # nothing goes out later: the hold disarmed, the message cancelled, the sending held
            gw.sending(True)
            gw.bench_modem(action="holdcmgs", prompt=0, result=0)
            gw.api("POST", "/sms/%d/cancel" % mid, {}, timeout=20)
            st2, _, j2 = gw.api("GET", "/sms/%d" % mid, timeout=20)
            return result("a", run, {"id": mid, "variant": a.variant, "fake": a.fake,
                                     "status": (j2 or {}).get("status")}, [why], True)

        if queued_parts(gw) != 1:
            return abandon("ve frontě je víc částí než tato jedna")
        parts0 = gw.modem()["counters"]["cmgs"]["parts"]
        want = {"pre": "held at the prompt", "post": "held after the result", "natural": "pdu"}[a.variant]
        print("  Zpráva %d ve frontě, uvolňuji odesílání a čekám na CMGS ..." % mid, flush=True)
        gw.sending(False)
        t0, phase = now(), ""
        while now() - t0 < 90:
            phase = gw.modem()["counters"]["cmgs"]["phase"]
            if phase == want or (a.variant == "natural" and phase != "idle"):
                break
            time.sleep(0.1)
        gw.sending(True)
        if not (phase == want or (a.variant == "natural" and phase != "idle")):
            return abandon("okno CMGS se neotevřelo (fáze %s) - nic neodpojujte, zpráva zrušena" % phase)
        if a.variant == "natural":
            banner(CUT, "(CMGS právě běží - odpojte co nejrychleji)")
        else:
            banner(CUT, "CMGS je zadržené %d s (%s)." % (hold, "SMS už odešla z modemu, brána to ještě neuložila"
                                                       if a.variant == "post" else "SMS ještě neodešla"),
                   "Odpojte během odpočtu.")
        down, back = guided_cut(gw, 10, hold if a.variant != "natural" else 30)
        if not down:
            time.sleep(5)
            st, _, j = gw.api("GET", "/sms/%d" % mid, timeout=20)
            return result("a", run, {"id": mid, "status": (j or {}).get("status")},
                          ["střih nezasáhl okno CMGS"], True)
        if not back:
            return result("a", run, {"id": mid}, ["brána se nevrátila"])
        # After the start the bench build holds the real sending; release it (only this message in the
        # outbox, traffic paused) so a part wrongly back in the queue would really go out again
        wait_modem_ready(gw, 180)
        cancel_queued(gw, keep=mid)
        st, _, j = gw.api("GET", "/sms/%d" % mid, timeout=20)
        others = queued_parts(gw) - sum(1 for p in (j or {}).get("parts", []) if p.get("state") == "queued")
        print("  Uvolňuji odesílání na 120 s: brána nesmí část poslat znovu ...", flush=True)
        if others == 0:
            gw.sending(False)
        time.sleep(120)
        gw.sending(True)
        m = gw.modem()
        st, _, j = gw.api("GET", "/sms/%d" % mid, timeout=20)
        status = (j or {}).get("status")
        parts = (j or {}).get("parts", [])
        probs = []
        if status not in ("sent", "failed", "unknown", "delivered", "undelivered"):
            probs.append("stav %s (čekáno sent / failed / unknown)" % status)
        if others:
            probs.append("po startu čekají ve frontě jiné části (%s): odesílání neuvolněno" % others)
        if m["counters"]["cmgs"]["parts"] != 0:
            probs.append("po startu brána spustila CMGS %d× (nemá nic odesílat)" % m["counters"]["cmgs"]["parts"])
        if a.variant in ("pre", "post") and status != "unknown":
            probs.append("varianta %s: čekán stav unknown, je %s" % (a.variant, status))
        # attempts counts recorded results: a part cut while `sending` shows 0 (unknown), one whose result
        # was stored 1; never more
        if [p.get("attempts") for p in parts] not in ([0], [1]):
            probs.append("pokusy %s (čekán 0 nebo 1)" % [p.get("attempts") for p in parts])
        rec = {"id": mid, "variant": a.variant, "fake": a.fake, "status": status, "phase_seen": phase,
               "parts": [{k: p.get(k) for k in ("state", "attempts", "mr", "error_code", "report")} for p in parts],
               "boot": back.get("boot"), "expected_copies": {"pre": 0, "post": 1}.get(a.variant, "0-1"),
               "copies": None}
        banner("Kolik kopií této SMS (\"M7 test %s\") dorazilo na telefon?" % run,
               "Počkejte ~2 min a zapište: python3 tools/soak.py copies %s <počet>" % run)
        return result("a", run, rec, probs)
    finally:
        gw.sending(True)
        try:
            os.remove(path("traffic.pause"))
        except OSError:
            pass


def cut_b(gw, a, run):
    """Cut during flash writes: a synthetic write burst; every acknowledged message present exactly once."""
    st0 = gw.store()
    since, out_since = st0["in"]["next_id"] - 1, st0["out"]["next_id"]
    events0 = len(read_jsonl("events.jsonl"))
    stop, stats = threading.Event(), {"stored": 0, "errors": 0}
    ts = [threading.Thread(target=burst, args=(Gw(10), "cut-b", run, stop, stats)) for _ in range(2)]
    for t in ts:
        t.start()
    countdown("zápisy běží", 8)
    h = gw.heap()
    banner(CUT, "Probíhají zápisy do flash (otevřené zápisové sekce: %s)." % (h.get("boot") or {}).get(
        "writeSectionsOpen"))
    boot0 = (h.get("boot") or {}).get("count")
    if boot0 is None and os.environ.get("SOAK_CUT_CMD"):
        boot0 = boot_count(gw)
        if boot0 is None:
            stop.set()
            for t in ts:
                t.join(60)
            return result("b", run, {}, ["bez čítače startů nelze automatický výpadek ověřit"], True)
    t_down = now()
    if boot0 is not None and auto_cut():
        down, back = auto_cycle(gw, boot0, stop.set)
        stop.set()
        for t in ts:
            t.join(60)
        if not down:
            return result("b", run, {}, ["automatické odpojení nezabralo"], True)
    else:
        down = wait_down(gw, 60)
        stop.set()
        for t in ts:
            t.join(60)
        if not down:
            return result("b", run, {}, ["napájení nebylo odpojeno do 60 s"], True)
        t_down = now()
        countdown("nechte bránu bez napájení", 10)
        banner(PLUG)
        back = wait_back(gw, 300)
    if not back:
        return result("b", run, {}, ["brána se nevrátila"])
    print("  Zpět po %d s; kontroluji ..." % (now() - t_down), flush=True)
    retry_unanswered(gw, run)
    dev = device_check(gw)
    chk = check_run(gw, run, since, out_since)
    probs = dev["problems"] + chk["problems"]
    probs += event_id_problems()
    time.sleep(60)
    probs += received_events_missing(run, wait_s=240)
    return result("b", run, {"stored_acked": chk["stored"], "unanswered": chk["unanswered"],
                             "unanswered_present": chk["unanswered_present"], "reconciled": dev["reconciled"],
                             "rebuild_ms": dev["rebuild_ms"], "torn_tails": dev["torn_tails"],
                             "log_torn": dev["log_torn"], "boot": back.get("boot"),
                             "events_before": events0}, probs)


def phone_texts(prefix, n):
    return ["%s %d" % (prefix, k) for k in range(1, n + 1)]


def wait_phone(gw, since, texts, max_s):
    """Polls the inbox until every text arrived (or max_s); {text: [ids]}."""
    t0, found = now(), {}
    rx = "|".join(re.escape(t) + r"(?!\d)" for t in texts)
    while now() - t0 < max_s:
        try:
            got, _ = inbox_tokens(gw, since, rx)
            found = got
            if all(t in found for t in texts):
                break
        except (OSError, RuntimeError):
            pass
        time.sleep(10)
    return found


def cut_c_switched(gw, a, run, texts, off_cmd, on_cmd):
    """cut c with a switched supply: off, the operator sends while the countdown runs, on. The power always comes
    back on (also on an error or Ctrl-C). Returns the heap view after the start, False when the board did not
    come back, None when it never went down."""
    print("  Vypínám napájení (SOAK_POWER_OFF_CMD) ...", flush=True)
    try:
        if subprocess.run(off_cmd, shell=True, stdin=subprocess.DEVNULL).returncode != 0:
            return None
        if not wait_down(gw, 60):
            return None
        banner("Brána je bez napájení. TEĎ pošlete z telefonu na číslo %s %d SMS, každou zvlášť:"
               % (gateway_number(a), len(texts)), *["  \"%s\"" % t for t in texts],
               "Napájení se samo zapne za %d s - do té doby je odešlete." % a.off_s)
        countdown("brána zůstává vypnutá", a.off_s)
    finally:
        print("  Zapínám napájení (SOAK_POWER_ON_CMD) ...", flush=True)
        for _ in range(3):
            if subprocess.run(on_cmd, shell=True, stdin=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(5)
        else:
            print("  !!! SOAK_POWER_ON_CMD selhal - zapněte napájení ručně !!!", flush=True)
    return wait_back(gw, 600) or False


def cut_c(gw, a, run):
    """SMS sent from the phone while the gateway is unpowered: all present exactly once after the start."""
    n = a.count
    since = gw.store()["in"]["next_id"] - 1
    prefix = "M7C%s" % run[-4:]
    texts = phone_texts(prefix, n)
    off_cmd, on_cmd = os.environ.get("SOAK_POWER_OFF_CMD"), os.environ.get("SOAK_POWER_ON_CMD")
    if off_cmd and on_cmd:
        back = cut_c_switched(gw, a, run, texts, off_cmd, on_cmd)
        if back is None:
            return result("c", run, {}, ["automatické vypnutí nezabralo (je USB odpojené?)"], True)
    else:
        banner(CUT)
        if not wait_down(gw, 120):
            return result("c", run, {}, ["napájení nebylo odpojeno do 120 s"], True)
        banner("Brána je bez napájení. Pošlete z telefonu na číslo %s %d SMS, každou zvlášť:" % (gateway_number(a), n),
               *["  \"%s\"" % t for t in texts],
               "Až budou všechny odeslané (telefon hlásí odesláno), " + PLUG + ".")
        back = wait_back(gw, 1800)
    if not back:
        return result("c", run, {}, ["brána se do 30 min nevrátila"])
    print("  Brána je zpět; čekám až 6 min na příjem všech %d SMS ..." % n, flush=True)
    found = wait_phone(gw, since, texts, 360)
    probs = ["CHYBÍ \"%s\"" % t for t in texts if t not in found]
    probs += ["DUPLICITA \"%s\" id %s" % (t, found[t]) for t in texts if len(found.get(t, [])) > 1]
    probs += device_check(gw)["problems"]
    return result("c", run, {"sent_by_owner": n, "found": {t: found.get(t, []) for t in texts},
                             "boot": back.get("boot")}, probs)


def cut_d(gw, a, run):
    """An SMS from the phone, the cut right after the modem reported / handed it over: no loss, no duplicate."""
    since = gw.store()["in"]["next_id"] - 1
    text = "M7D%s" % run[-4:]
    m0 = gw.modem()["counters"]
    banner("Pošlete z telefonu na číslo %s jednu SMS s textem:" % gateway_number(a), "  \"%s\"" % text,
           "Napájení zatím NEODPOJUJTE - skript řekne kdy.")
    t0, how = now(), ""
    while now() - t0 < 300:
        m = gw.modem()["counters"]
        if a.variant == "urc" and m.get("smsUrcs", 0) > m0.get("smsUrcs", 0):
            how = "+CMTI / +CMT z modemu (ještě neuloženo)"
            break
        if m["delivered"] > m0["delivered"]:
            how = "předáno úložišti (modem ji ještě nesmazal)"
            break
        time.sleep(0.2)
    if not how:
        return result("d", run, {}, ["SMS nedorazila do 5 min"], True)
    banner(CUT, "SMS: " + how)
    down, back = guided_cut(gw, 10, 60)
    if not down:
        return result("d", run, {"seen": how}, ["napájení nebylo odpojeno do 60 s"], True)
    if not back:
        return result("d", run, {}, ["brána se nevrátila"])
    print("  Čekám až 4 min, než modem zprávu nabídne znovu / sken proběhne ...", flush=True)
    found = wait_phone(gw, since, [text], 240)
    time.sleep(90)  # a later scan must not store it a second time
    found, _ = inbox_tokens(gw, since, re.escape(text) + r"(?!\d)")
    probs = []
    if text not in found:
        probs.append("CHYBÍ \"%s\"" % text)
    elif len(found[text]) > 1:
        probs.append("DUPLICITA id %s" % found[text])
    probs += device_check(gw)["problems"]
    m = gw.modem()
    return result("d", run, {"seen": how, "ids": found.get(text, []), "me_used": m["meUsed"],
                             "boot": back.get("boot")}, probs)


def cut_e(gw, a, run):
    """Ethernet unplugged ~2 min: events made meanwhile (an SMS from the phone) delivered afterwards."""
    since = gw.store()["in"]["next_id"] - 1
    text = "M7E%s" % run[-4:]
    st0 = gw.status()
    up0 = gw.heap()["uptimeMs"]
    ev0 = len(read_jsonl("events.jsonl"))
    power = (gw.heap().get("boot") or {}).get("power", "")
    aps0 = ap_starts(gw)
    link_off, link_on = os.environ.get("SOAK_LINK_OFF_CMD"), os.environ.get("SOAK_LINK_ON_CMD")
    if link_off and link_on:
        return cut_e_switched(gw, a, run, text, since, up0, ev0, power, aps0, st0, link_off, link_on)
    if power == "PoE":
        # With PoE the Ethernet cable is the PoE cable: pulling it cuts PoE as well, the board stays up
        # on USB (an Ethernet outage without a restart; a restart would show as a new uptime below)
        banner("TEĎ ODPOJTE ETHERNETOVÝ (PoE) KABEL - USB nechte zapojené.",
               "Tím se odpojí i PoE napájení; brána má zůstat běžet z USB.")
    else:
        banner("TEĎ ODPOJTE ETHERNETOVÝ KABEL - USB nechte zapojené.",
               "(Je-li to zároveň PoE kabel, odpojí se i PoE; brána má zůstat běžet z USB.)")
    if not wait_down(gw, 120):
        return result("e", run, {}, ["kabel nebyl odpojen do 120 s"], True)
    banner("Síť je odpojená. Pošlete teď z telefonu na číslo %s SMS s textem:" % gateway_number(a),
           "  \"%s\"" % text, "Pak počkejte na odpočet (%d s)." % a.outage)
    countdown("výpadek sítě", a.outage)
    banner("ZAPOJTE ETHERNETOVÝ%s KABEL zpět." % (" (PoE)" if power == "PoE" else ""))
    back = wait_back(gw, 600)
    if not back:
        return result("e", run, {}, ["brána po zapojení kabelu neodpovídá"])
    return cut_e_check(gw, run, text, since, up0, ev0, power, aps0, st0, back)


def cut_e_switched(gw, a, run, text, since, up0, ev0, power, aps0, st0, link_off, link_on):
    """cut e with the switch port taken down by command (the board runs on USB meanwhile)."""
    print("  Vypínám port switche (SOAK_LINK_OFF_CMD) ...", flush=True)
    try:
        if subprocess.run(link_off, shell=True, stdin=subprocess.DEVNULL).returncode != 0:
            return result("e", run, {}, ["SOAK_LINK_OFF_CMD selhal - port se nevypnul"], True)
        if not wait_down(gw, 90):
            return result("e", run, {}, ["port switche se nevypnul do 90 s"], True)
        banner("Síť je odpojená. Pošlete teď z telefonu na číslo %s SMS s textem:" % gateway_number(a),
               "  \"%s\"" % text, "Port se sám zapne za %d s." % a.outage)
        countdown("výpadek sítě", a.outage)
    finally:
        print("  Zapínám port switche (SOAK_LINK_ON_CMD) ...", flush=True)
        for _ in range(3):
            if subprocess.run(link_on, shell=True, stdin=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(5)
        else:
            print("  !!! SOAK_LINK_ON_CMD selhal - zapněte port ručně !!!", flush=True)
    back = wait_back(gw, 600)
    if not back:
        return result("e", run, {}, ["brána po zapnutí portu neodpovídá"])
    return cut_e_check(gw, run, text, since, up0, ev0, power, aps0, st0, back)


def cut_e_check(gw, run, text, since, up0, ev0, power, aps0, st0, back):
    probs = []
    restarted = back["uptimeMs"] < up0
    if restarted:
        probs.append("brána se během výpadku restartovala (přechod PoE -> USB?)")
    aps1 = ap_starts(gw)
    if back.get("ap") or (not restarted and aps1 > aps0):
        probs.append("během výpadku linku se spustil AP (s heslem nemá): log %d -> %d, teď %s" %
                     (aps0, aps1, back.get("ap")))
    found = wait_phone(gw, since, [text], 300)
    if text not in found:
        probs.append("SMS \"%s\" není v inboxu" % text)
    elif len(found[text]) > 1:
        probs.append("DUPLICITA id %s" % found[text])
    # the webhook / e-mail: the event of that message delivered after the outage (backoff at most ~3 min)
    mid = (found.get(text) or [None])[0]
    t0, hook, mail = now(), False, False
    while mid and now() - t0 < 420 and not (hook and mail):
        for e in read_jsonl("events.jsonl")[ev0:]:
            ev = e.get("event", {})
            if ev.get("type") == "sms.received" and (ev.get("data") or {}).get("id") == mid:
                hook = True
        mail = mail or any(text in open(f, errors="replace").read() for f in mail_files_since(t0 - 900))
        time.sleep(10)
    if mid and not hook:
        probs.append("webhook sms.received pro id %s nedorazil do 7 min" % mid)
    if mid and not mail:
        probs.append("e-mail pro id %s nedorazil do 7 min" % mid)
    st1 = gw.status()
    return result("e", run, {"id": mid, "power_before": power, "restarted": restarted, "ap_log_starts": [aps0, aps1],
                             "power_after": (back.get("boot") or {}).get("power"), "webhook_delivered": hook, "mail_delivered": mail,
                             "webhook": st1["webhook"], "smtp": st1["smtp"],
                             "dropped_before": [st0["webhook"]["dropped"], st0["smtp"]["dropped"]]}, probs)


def ap_starts(gw):
    """Access point starts in the gateway's log (the Logs page; the ring covers an outage of minutes):
    the HTTP-only tool cannot see the board while the link is down, the log can afterwards."""
    st, body = gw.admin("GET", "/logs")
    text = body.decode("utf-8", "replace") if st == 200 else ""
    return len(re.findall(r"Recovery access point SMS-GW|open setup access point", text))


def mail_files_since(t):
    d = path("mails")
    out = []
    for f in os.listdir(d) if os.path.isdir(d) else []:
        p = os.path.join(d, f)
        if os.path.getmtime(p) >= t:
            out.append(p)
    return out


def system_page(gw):
    st, body = gw.admin("GET", "/system")
    return body.decode("utf-8", "replace") if st == 200 else ""


def set_recovery_ap(gw, on):
    """The System page's "Recovery access point after boot" (Save and restart): True when saved."""
    h = system_page(gw)
    m = re.search(r"<form method=post action='/system/recovery'[^>]*>(.*?)</form>", h, re.S)
    ft = re.search(r"name=ft value='?([0-9a-f]{32})", m.group(1)) if m else None
    if not ft:
        return False
    form = {"ft": ft.group(1)}
    if on:
        form["recovery"] = "1"
    st, body = gw.admin("POST", "/system/recovery", form)
    return st == 200 and b"Saved" in body


def kv(html, key):
    m = re.search(r"<tr><td>%s</td><td[^>]*>([^<]*)</td>" % re.escape(key), html)
    return m.group(1) if m else ""


def cut_ap(gw, a, run):
    """The recovery access point with a real client (after the framework trim): switched on, the operator joins
    it with the phone and opens the login page through it; the gateway side is checked over the LAN."""
    open(path("traffic.pause"), "w").write(run)
    print("  Zapínám „Recovery access point after boot“ (brána se restartuje) ...", flush=True)
    if not set_recovery_ap(gw, True):
        os.remove(path("traffic.pause"))
        return result("ap", run, {}, ["nastavení recovery AP se nepodařilo uložit"], True)
    switched = True
    try:
        wait_down(gw, 60)
        back = wait_back(gw, 300, ready=False)
        if not back:
            return result("ap", run, {}, ["brána se po restartu nevrátila"])
        up0 = back["uptimeMs"]
        t0, h = now(), back
        while now() - t0 < 90 and not h.get("ap"):
            time.sleep(2)
            h = gw.heap()
        if not h.get("ap"):
            return result("ap", run, {}, ["recovery AP se po startu nespustil"])
        page = system_page(gw)
        name, phrase = kv(page, "Network name"), kv(page, "Passphrase")
        banner("Na telefonu se připojte k WiFi síti:", "  název:  %s" % name, "  heslo:  %s" % phrase,
               "Pak v prohlížeči telefonu otevřete http://10.217.88.1/login a přihlaste se heslem admina.",
               "AP běží 5 min po startu (déle, dokud je telefon připojený, nejvýš 30 min).")
        t1, joined = now(), 0
        while now() - t1 < a.station_wait and not joined:
            h = gw.heap()
            joined = h.get("apStationsMax", 0)
            time.sleep(3)
        if not joined:
            return result("ap", run, {"ssid_shown": bool(name), "passphrase_shown": bool(phrase)},
                          ["telefon se k AP do %d s nepřipojil" % a.station_wait], True)
        free_joined = h["free8bit"]
        banner("Telefon je připojený (stanic: %d)." % h.get("apStations", 0),
               "Ověřte, že se otevřela přihlašovací stránka a přihlášení funguje.",
               "Pak telefon od WiFi odpojte; skript počká, až AP skončí, a vypne nastavení zpět.",
               "Výsledek zapište: python3 tools/soak.py confirm %s ano|ne" % run)
        t2 = now()
        while now() - t2 < 1900 and h.get("ap"):
            time.sleep(10)
            h = gw.heap()
        probs = []
        if h.get("ap"):
            probs.append("AP neskončil ani po 30 min")
        if h["uptimeMs"] < up0:
            probs.append("brána se během okna AP restartovala")
        if not h.get("ethLink"):
            probs.append("Ethernet po AP nemá link")
        rec = {"ssid_shown": bool(name), "passphrase_shown": bool(phrase), "stations_max": joined,
               "free_with_client": free_joined, "ap_ran_s": round((now() - t0)), "confirmed": None,
               "free_after": h["free8bit"]}
        return result("ap", run, rec, probs)
    finally:
        print("  Vypínám nastavení recovery AP (brána se restartuje) ...", flush=True)
        if switched and set_recovery_ap(gw, False):
            wait_down(gw, 60)
            wait_back(gw, 300)
        else:
            print("  POZOR: nastavení recovery AP se nepodařilo vypnout - vypněte ho na stránce System.", flush=True)
        try:
            os.remove(path("traffic.pause"))
        except OSError:
            pass


VARIANTS = {"a": ("post", "pre", "natural"), "d": ("stored", "urc")}


def cmd_cut(a):
    ok = VARIANTS.get(a.scenario)
    if ok:
        a.variant = a.variant or ok[0]
        if a.variant not in ok:
            sys.exit("--variant for %s: %s" % (a.scenario, " | ".join(ok)))
    elif a.variant:
        sys.exit("--variant is for a and d only")
    if a.fake and a.scenario != "a":
        sys.exit("--fake is for a only")
    gw = Gw()
    if not wait_back(gw, 60):
        sys.exit("Brána neodpovídá.")
    run = "%s-%s" % (a.scenario, time.strftime("%m%d%H%M%S"))
    names = {"a": "výpadek napájení během CMGS", "b": "výpadek napájení během zápisů do flash",
             "c": "SMS přijaté během výpadku napájení", "d": "výpadek hned po přijetí SMS",
             "e": "výpadek sítě (Ethernet)", "ap": "recovery AP s telefonem"}
    with Marker("cut.active", refuse=("sweep.active", "modem.active", "cut.active")):
        banner("Scénář %s: %s (běh %s)" % (a.scenario, names[a.scenario], run),
               "Sledujte pokyny VELKÝMI PÍSMENY. Skript nikdy neotevírá sériový port.")
        fn = {"a": cut_a, "b": cut_b, "c": cut_c, "d": cut_d, "e": cut_e, "ap": cut_ap}[a.scenario]
        boot0 = (gw.heap().get("boot") or {}).get("count")
        rc = fn(gw, a, run)
        return check_boots(gw, run, a.scenario, boot0, rc)


# Starts a guided run causes: one power cut (a-d), none (e: the link only), two settings restarts (ap)
EXPECTED_BOOTS = {"a": 1, "b": 1, "c": 1, "d": 1, "e": 0, "ap": 2}


def check_boots(gw, run, scenario, boot0, rc):
    """Exactly the starts the scenario causes (boot counter): a crash of its own during the run is a
    problem, never explained by the cut. INCONCLUSIVE runs are left as they are."""
    recs = [r for r in read_jsonl("cuts.jsonl") if r.get("run") == run]
    if not recs or recs[-1].get("result") == "INCONCLUSIVE":
        return rc
    try:
        boot1 = (gw.heap().get("boot") or {}).get("count")
    except (OSError, ValueError, KeyError, TypeError):
        boot1 = None
    want = EXPECTED_BOOTS[scenario]
    r = dict(recs[-1])
    r.pop("t", None)
    r["boots"] = (boot1 - boot0) if boot0 is not None and boot1 is not None else None
    if r["boots"] != want:
        r["problems"] = list(r.get("problems", [])) + ["počet startů %s (čekáno %d)" % (r["boots"], want)]
        r["result"] = "FAIL"
        print("  FAIL: počet startů brány %s, čekáno %d" % (r["boots"], want), flush=True)
    append("cuts.jsonl", r)
    return 0 if r["result"] == "PASS" else 1


def cmd_confirm(a):
    """The operator's word on a guided run that needs it (ap: joined and logged in through the access point)."""
    recs = [r for r in read_jsonl("cuts.jsonl") if r.get("run") == a.run]
    if not recs:
        sys.exit("unknown run " + a.run)
    r = dict(recs[-1])
    r.pop("t", None)
    yes = a.answer.lower() in ("ano", "yes", "y", "a")
    r["confirmed"] = yes
    if not yes:
        r["problems"] = list(r.get("problems", [])) + ["operátor nepotvrdil přihlášení přes AP"]
        r["result"] = "FAIL"
    append("cuts.jsonl", r)
    print("Zapsáno: %s, potvrzeno %s -> %s" % (a.run, yes, r["result"]))


def cmd_copies(a):
    recs = [r for r in read_jsonl("cuts.jsonl") if r.get("run") == a.run]
    if not recs:
        sys.exit("unknown run " + a.run)
    r = recs[-1]
    exp = r.get("expected_copies")
    probs = list(r.get("problems", []))
    if a.n > 1:
        probs.append("DUPLICITA: na telefon dorazilo %d kopií" % a.n)
    if isinstance(exp, int) and a.n != exp:
        probs.append("dorazilo %d kopií, čekáno %d" % (a.n, exp))
    if r.get("status") in ("sent", "delivered") and a.n != 1:
        probs.append("stav %s, ale dorazilo %d" % (r.get("status"), a.n))
    if r.get("status") == "failed" and a.n != 0:
        probs.append("stav failed, ale dorazilo %d" % a.n)
    r2 = dict(r, copies=a.n, problems=probs, result="FAIL" if probs else r.get("result"))
    r2.pop("t", None)
    append("cuts.jsonl", r2)
    print("Zapsáno: %s, kopií %d -> %s" % (a.run, a.n, r2["result"]))


# --- verify ---------------------------------------------------------------------------------

def event_id_problems():
    """Webhook event ids: one event id = one event (type, data id) per instance, never reused."""
    seen, probs = {}, []
    for e in read_jsonl("events.jsonl"):
        ev = e.get("event", {})
        eid = ev.get("event_id")
        if not eid:
            continue
        key = (e.get("instance"), eid)
        what = (ev.get("type"), (ev.get("data") or {}).get("id"))
        if key in seen and seen[key] != what and what[1] is not None and seen[key][1] is not None:
            probs.append("EVENT ID REUSED %s: %s / %s" % (eid, seen[key], what))
        seen.setdefault(key, what)
    return probs[:10]


def received_events_missing(run=None, wait_s=0):
    """Every stored ledger message (of the run) has its sms.received webhook event (by the text)."""
    want = {r["token"] for r in read_jsonl("inbound.jsonl") if r["state"] == "stored" and
            (run is None or r.get("run") == run)}
    t0 = now()
    while True:
        got = set()
        for e in read_jsonl("events.jsonl"):
            ev = e.get("event", {})
            if ev.get("type") == "sms.received":
                for t in re.findall(r"M7 \S+ \d+ [0-9a-f]{4}", (ev.get("data") or {}).get("text") or ""):
                    got.add(t)
        miss = want - got
        if not miss or now() - t0 >= wait_s:
            return ["WEBHOOK MISSING %d events, e.g. %s" % (len(miss), sorted(miss)[:3])] if miss else []
        time.sleep(15)


def trend(xs, ys):
    n = len(xs)
    if n < 3:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    var = sum((x - mx) ** 2 for x in xs)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / var if var else 0.0


def waivers():
    """$SOAK_DIR/waivers.json: {"runs": {run: reason}, "restarts": [{"from": t, "to": t, "reason": r}]} -
    recorded problems / restarts with their written cause (soak.py waive / expect-restart)."""
    try:
        w = json.load(open(path("waivers.json")))
    except (OSError, ValueError):
        w = {}
    w.setdefault("runs", {})
    w.setdefault("restarts", [])
    return w


def save_waivers(w):
    tmp = path("waivers.json.tmp")
    with open(tmp, "w") as f:
        json.dump(w, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path("waivers.json"))


def cmd_waive(a):
    w = waivers()
    w["runs"][a.run] = a.reason
    save_waivers(w)
    print("waived %s: %s" % (a.run, a.reason))


def cmd_expect_restart(a):
    """Announces restarts caused on purpose (an OTA install, a settings change) for the next minutes."""
    w = waivers()
    w["restarts"].append({"from": round(now() - 60), "to": round(now() + a.minutes * 60), "reason": a.reason})
    save_waivers(w)
    print("restarts expected for %d min: %s" % (a.minutes, a.reason))


HEAP_DRIFT_MAX = -2048.0 / 24   # B/h: at most 2 kB a day of downward drift of the hourly MEDIAN (free, largest)
HEAP_LOWWATER_MIN = 8192        # B: the lowest free 8-bit heap since boot
HEAP_HOURS_MIN = 24             # a drift verdict needs a boot at least this long
HEAP_FLOOR_BLOCK_H = 6          # the dip floor (information): the minimum per block of this many hours
HEAP_HOUR_FILL_MIN = 0.5        # an hour is judged only with at least this share of its expected samples


def heap_verdict(mon):
    """(report, problems, incomplete) over the longest stretch without a restart.

    Judged: the linear trend of the hourly median of free heap and of the largest free block (what a leak
    or a fragmentation drift moves: the idle level) and the device's low-water mark. Reported only: the
    trend of the hourly minimum and the dip floor (the minimum per 6 h). Those are extremes of point
    samples - they measure how often a 30 s sample lands in the second of work after an event, not memory
    (docs/testing.md, "Multi-day soak": the hourly-minimum trend failed inside a constant workload while the
    idle level stayed the same to the byte)."""
    seg, cur = [], []
    for m in mon:
        if cur and m["uptime_s"] < cur[-1]["uptime_s"]:
            cur = []
        cur.append(m)
        if len(cur) > len(seg):
            seg = cur
    if len(seg) < 3:
        return {}, [], ["heap: no monitor samples"]
    hours = (seg[-1]["t"] - seg[0]["t"]) / 3600
    t0 = seg[0]["t"]
    free_h, largest_h, blocks = {}, {}, {}
    for m in seg:
        k = int((m["t"] - t0) // 3600)
        free_h.setdefault(k, []).append(m["free"])
        largest_h.setdefault(k, []).append(m["largest"])
        b = k // HEAP_FLOOR_BLOCK_H
        blocks[b] = min(blocks.get(b, 1 << 30), m["free"])
    # Only hours with at least half their expected samples are judged: in a sparse hour (the first or
    # the last hour of the span, a gap of the monitor) one sample in a dip would be the "median" and,
    # at an end of the fit, move the trend by hundreds of B/h. The interval: the median gap of the samples
    gaps = sorted(b["t"] - a["t"] for a, b in zip(seg, seg[1:]))
    interval = max(1.0, gaps[len(gaps) // 2])
    need = max(1, int(3600 / interval * HEAP_HOUR_FILL_MIN))
    sparse = sorted(k for k in free_h if len(free_h[k]) < need)
    xs = sorted(k for k in free_h if len(free_h[k]) >= need)
    if len(xs) < 3:
        return {}, [], ["heap: fewer than 3 hours with enough monitor samples"]
    med = lambda v: sorted(v)[len(v) // 2]  # noqa: E731 - the upper median: a sample value
    free_med = [med(free_h[k]) for k in xs]
    largest_med = [med(largest_h[k]) for k in xs]
    free_min = [min(free_h[k]) for k in xs]
    drift_free = trend(xs, free_med)
    drift_largest = trend(xs, largest_med)
    low = min(m["min"] for m in seg)
    bk = sorted(blocks)
    rep = {"from": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)), "hours": round(hours, 2),
           "samples": len(seg), "status_missing": sum(1 for m in seg if "status_missing" in m),
           "hours_judged": len(xs), "hours_sparse_skipped": sparse, "samples_per_hour_needed": need,
           "free_first": seg[0]["free"], "free_last": seg[-1]["free"],
           "free_median_first_last_hour": [free_med[0], free_med[-1]],
           "largest_median_first_last_hour": [largest_med[0], largest_med[-1]],
           "hourly_median_free_trend_B_per_h": round(drift_free, 1),
           "hourly_median_largest_trend_B_per_h": round(drift_largest, 1),
           "lowwater": low,
           "info_not_judged": {
               "free_min": min(m["free"] for m in seg), "largest_min": min(m["largest"] for m in seg),
               "hourly_min_trend_B_per_h": round(trend(xs, free_min), 1),  # the judged hours
               "dip_floor_per_%dh" % HEAP_FLOOR_BLOCK_H: [blocks[b] for b in bk],
               "dip_floor_trend_B_per_h": round(trend([b * HEAP_FLOOR_BLOCK_H for b in bk],
                                                      [blocks[b] for b in bk]), 1)},
           "criterion": "hourly median of free heap and of the largest block each drift down at most 2 kB/day "
                        "over >= %d h of one boot (hours with >= half their samples), low-water >= %d B" %
                        (HEAP_HOURS_MIN, HEAP_LOWWATER_MIN)}
    probs, inc = [], []
    if low < HEAP_LOWWATER_MIN:
        probs.append("HEAP LOW-WATER %d B < %d B" % (low, HEAP_LOWWATER_MIN))
    if hours < HEAP_HOURS_MIN:
        inc.append("heap: the longest boot is %.1f h (a drift verdict needs %d h)" % (hours, HEAP_HOURS_MIN))
    else:
        if drift_free < HEAP_DRIFT_MAX:
            probs.append("HEAP DRIFT free (hourly median) %.0f B/h (limit %.0f B/h)" % (drift_free, HEAP_DRIFT_MAX))
        if drift_largest < HEAP_DRIFT_MAX:
            probs.append("HEAP DRIFT largest block (hourly median) %.0f B/h (limit %.0f B/h)" %
                         (drift_largest, HEAP_DRIFT_MAX))
    return rep, probs, inc


def oldest_out(gw):
    st, _, j = gw.api("GET", "/sms?limit=1", timeout=30)
    return j["messages"][0]["id"] if st == 200 and j and j.get("messages") else None


def when(text):
    """--since / --until: epoch seconds, or a local time 2026-01-15T08:00:00 (a space instead of the T,
    seconds or the whole time of day may be left out)."""
    try:
        return float(text)
    except ValueError:
        pass
    t = text.strip().replace(" ", "T", 1)
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return time.mktime(time.strptime(t, fmt))
        except ValueError:
            continue
    sys.exit("not a time: %r (epoch seconds, or local time YYYY-MM-DDTHH:MM[:SS])" % text)


KEYED_503_MAX = 0.02  # share of the traffic's keyed sends refused with a 503 (busy, low memory) still normal
KEYED_503_MIN = 5     # ... judged only from this many 503 refusals on (one 503 in a short window is no rate)


def outbound_acceptance(keys):
    """(report, problems) of the keyed sends' outcomes: any 4xx refusal (the workload's own sends must pass
    validation and the cost protection - a refusal means the outbound part did not run), none accepted among
    3 or more attempts, or 503 refusals of the traffic above KEYED_503_MAX (at least KEYED_503_MIN of them;
    a policy for the soak's own load - the sweeps' resets refuse many more, they are not traffic sends)."""
    acc, codes, no_answer, t503, ttotal = 0, {}, 0, 0, 0
    for k, rs in keys.items():
        done = [r for r in rs if r["state"] != "pending"]
        if not done:
            continue
        last = done[-1]
        if rs[0].get("src") == "traffic":
            ttotal += 1
        if any(r["state"] == "accepted" for r in done):
            acc += 1
        elif last["state"] == "refused":
            what = "%s %s" % (last.get("http"), last.get("code"))
            codes[what] = codes.get(what, 0) + 1
            if last.get("http") == 503 and rs[0].get("src") == "traffic":
                t503 += 1
        else:
            no_answer += 1
    rep = {"attempts": acc + sum(codes.values()) + no_answer, "accepted": acc, "refused": codes,
           "no_answer": no_answer}
    probs = []
    for what, n in sorted(codes.items()):
        if what[:1] == "4":
            probs.append("KEYED SENDS REFUSED %d x %s" % (n, what))
    if rep["attempts"] >= 3 and acc == 0:
        probs.append("NO KEYED SEND ACCEPTED in %d attempts" % rep["attempts"])
    if t503 >= KEYED_503_MIN and t503 / ttotal > KEYED_503_MAX:
        probs.append("KEYED SENDS REFUSED 503: %d of %d traffic sends (> %d %%)" % (t503, ttotal,
                                                                                     KEYED_503_MAX * 100))
    return rep, probs


def cmd_verify(a):
    """Every recorded fact must hold: FAIL on any problem, INCOMPLETE when something still needs the operator
    (a copies / confirm entry, a conclusive repeat of an INCONCLUSIVE run) or more time (the heap verdict),
    else PASS. Recorded problems and restarts count unless waived with a reason (waivers.json).
    --since / --until judge only the records of that span (the ledgers by t, events by received, mails by
    mtime; the waivers of runs and restarts inside it)."""
    WINDOW["since"] = when(a.since) if a.since else None
    WINDOW["until"] = when(a.until) if a.until else None
    gw = Gw()
    probs, inc, rep = [], [], {}
    if WINDOW["since"] is not None or WINDOW["until"] is not None:
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(t)) if t else None  # noqa: E731
        rep["window"] = {"since": fmt(WINDOW["since"]), "until": fmt(WINDOW["until"])}
    w = waivers()
    ev_now = (gw.store() or {}).get("evictions")
    inb = read_jsonl("inbound.jsonl")
    final = {}
    for r in inb:
        if r["state"] != "pending" or r["token"] not in final:
            final[r["token"]] = r
    stored = {t: r for t, r in final.items() if r["state"] == "stored"}
    unsure = {t for t, r in final.items() if r["state"] in ("pending", "no_answer")}
    floor = min([r.get("next_in_id") or 1 << 30 for r in stored.values()] + [1 << 30]) - 50
    oldest = oldest_in(gw)
    found, _ = inbox_tokens(gw, max(0, floor))
    lost, dup, evicted = [], [], 0
    for t, r in stored.items():
        n = len(found.get(t, []))
        if n == 0:
            ev_then = evictions_at(r["t"])
            if (oldest is not None and r.get("next_in_id") and r["next_in_id"] - 1 < oldest and
                    ev_now is not None and ev_then is not None and ev_now > ev_then):
                evicted += 1
            else:
                lost.append(t)
        elif n > 1:
            dup.append(t)
    dup += [t for t in unsure if len(found.get(t, [])) > 1]
    rep["inbound"] = {"stored_acked": len(stored), "evicted_since": evicted, "lost": len(lost),
                      "duplicates": len(dup), "unanswered": len(unsure),
                      "unanswered_present": sum(1 for t in unsure if found.get(t)), "oldest_live_id": oldest}
    probs += ["LOST " + t for t in lost[:20]] + ["DUPLICATE " + t for t in dup[:20]]
    # outbound: one message per key, every accepted one on the device (or evicted), no part twice
    keys = {}
    for r in read_jsonl("outbound.jsonl"):
        keys.setdefault(r["key"], []).append(r)
    multi_id = [k for k, rs in keys.items() if len({r.get("id") for r in rs if r["state"] == "accepted"}) > 1]
    probs += ["KEY WITH TWO IDS " + k for k in multi_id[:20]]
    ids = [r["id"] for rs in keys.values() for r in rs if r["state"] == "accepted" and r.get("id")]
    refs = out_refs(gw, min(ids) - 20, gw.store()["out"]["next_id"]) if ids else {}
    out_dup = [(k, refs[k]) for k in keys if len(refs.get(k, [])) > 1]
    probs += ["OUTBOUND DUPLICATE %s %s" % d for d in out_dup[:20]]
    oo = oldest_out(gw)
    missing, out_evicted = [], 0
    for k, rs in keys.items():
        acc = [r for r in rs if r["state"] == "accepted"]
        if acc and k not in refs:
            ev_then = evictions_at(acc[0]["t"])
            if (oo is not None and acc[0].get("id") and acc[0]["id"] < oo and ev_now is not None and
                    ev_then is not None and ev_now > ev_then):
                out_evicted += 1
            else:
                missing.append("%s (id %s)" % (k, acc[0].get("id")))
    probs += ["ACCEPTED SEND MISSING " + m for m in missing[:20]]
    pp, inflight = part_problems(None)
    probs += pp
    taken = fakesend_taken()
    orep, oprobs = outbound_acceptance(keys)
    probs += oprobs
    rep["outbound"] = {"keys": len(keys), "messages_read_on_device": sum(1 for k in keys if k in refs),
                       "accepted_not_found": len(missing), "evicted": out_evicted, "duplicates": len(out_dup),
                       "fake_parts": len(taken), "fakesend_in_flight_at_a_reset": inflight, "part_problems": len(pp),
                       "sends": orep}
    # webhook / e-mail
    probs += event_id_problems()
    probs += received_events_missing(None, 0) if a.events else []
    ev = read_jsonl("events.jsonl")
    md = path("mails")
    mails = sum(1 for f in os.listdir(md) if in_window(os.path.getmtime(os.path.join(md, f)))) \
        if os.path.isdir(md) else 0
    rep["notify"] = {"webhook_events": len(ev), "mails": mails}
    # the operator's runs: FAIL is a problem; a real `a` without copies, `ap` without the operator's word, and an
    # INCONCLUSIVE run without a later conclusive run of the same scenario (and variant) are incomplete
    last = {}
    for c in read_jsonl("cuts.jsonl"):
        last[c["run"]] = c
    rep["cuts"] = {r: c["result"] for r, c in sorted(last.items())}
    for r, c in sorted(last.items(), key=lambda x: x[1]["t"]):
        if c["result"] == "FAIL" and r not in w["runs"]:
            probs.append("CUT %s FAIL: %s" % (r, "; ".join(c.get("problems", []))[:200]))
        elif c["result"] == "PASS" and c["scenario"] == "a" and not c.get("fake") and c.get("copies") is None:
            inc.append("cut %s: the copies on the phone not recorded (soak.py copies %s N)" % (r, r))
        elif c["result"] == "PASS" and c["scenario"] == "ap" and c.get("confirmed") is None:
            inc.append("cut %s: the operator's login through the AP not confirmed (soak.py confirm %s ano|ne)" % (r, r))
        elif c["result"] == "INCONCLUSIVE":
            later = [d for d in last.values() if d["scenario"] == c["scenario"] and d.get("variant") == c.get("variant")
                     and d["t"] > c["t"] and d["result"] in ("PASS", "FAIL")]
            if not later:
                inc.append("cut %s INCONCLUSIVE without a conclusive repeat" % r)
    # sweep / modem runs: every recorded problem counts unless waived
    for name in ("sweep.jsonl", "modem.jsonl"):
        runs = read_jsonl(name)
        bad = [r for r in runs if r.get("problems") or isinstance(r.get("error"), str)]
        rep[name.split(".")[0]] = {"runs": len(runs), "with_problems": len(bad),
                                   "waived": sorted(r["run"] for r in bad if r["run"] in w["runs"])}
        probs += ["%s %s: %s" % (name.split(".")[0].upper(), r["run"], (r.get("problems") or [r.get("error")])[:3])
                  for r in bad if r["run"] not in w["runs"]]
    # only the waivers of runs inside the judged records (a ledger can hold an earlier board's runs)
    present = set(last)
    for name in ("sweep.jsonl", "modem.jsonl"):
        present |= {r["run"] for r in read_jsonl(name) if "run" in r}
    rep["waivers"] = {r: why for r, why in w["runs"].items() if r in present}
    # restarts: by the sweep / a guided cut, announced (expect-restart) or waived - anything else is a problem
    rb = read_jsonl("reboots.jsonl")
    spans = marker_spans()
    # the restart happened uptime_s before the monitor saw it; a run's own restarts fall inside its span
    by_run = lambda r: any(a - 5 <= r["t"] - r.get("uptime_s", 0) <= b + 5 for a, b in spans)  # noqa: E731
    unexplained = [r for r in rb if not (r.get("sweep") or r.get("cut") or r.get("modem") or by_run(r)) and
                   not any(x["from"] <= r["t"] <= x["to"] for x in w["restarts"])]
    rep["restart_waivers"] = [x for x in w["restarts"] if any(x["from"] <= r["t"] <= x["to"] for r in rb)]
    rep["restarts"] = {"seen": len(rb), "by_tools": sum(1 for r in rb if r.get("sweep") or r.get("cut")),
                       "in_a_run_span": sum(1 for r in rb if by_run(r)),
                   "announced": sum(1 for r in rb if any(x["from"] <= r["t"] <= x["to"] for x in w["restarts"])),
                       "unexplained": len(unexplained)}
    probs += ["UNEXPLAINED RESTART %s (%s)" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["t"])),
                                               r.get("reason")) for r in unexplained[:20]]
    # heap
    mon = [m for m in read_jsonl("monitor.jsonl") if "free" in m]
    hrep, hp, hi = heap_verdict(mon)
    rep["heap_longest_boot"] = hrep
    probs += hp
    inc += hi
    if mon:
        rep["heap_all"] = {"samples": len(mon), "free_min": min(m["free"] for m in mon),
                           "largest_min": min(m["largest"] for m in mon),
                           "lowwater_min": min(m["min"] for m in mon)}
    probs += device_check(gw)["problems"]
    rep["problems"] = probs
    rep["incomplete"] = inc
    rep["result"] = "FAIL" if probs else ("INCOMPLETE" if inc else "PASS")
    append("verify.jsonl", rep)
    print(json.dumps(rep, indent=1, ensure_ascii=False))
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[rep["result"]]


def cmd_status(a):
    for n in ("webhook", "smtp", "monitor", "traffic"):
        p = path(n + ".pid")
        st = "-"
        if os.path.exists(p):
            try:
                os.kill(int(open(p).read()), 0)
                st = "runs (pid %s)" % open(p).read().strip()
            except (OSError, ValueError):
                st = "stopped"
        print("%-8s %s" % (n, st))
    mon = read_jsonl("monitor.jsonl")
    if mon:
        print("last sample:", json.dumps(mon[-1])[:400])


def cmd_bg(a):
    """monitor / traffic as background processes with pid files."""
    argv = [sys.executable, os.path.abspath(__file__), a.what] + a.rest
    spawn(a.what, argv)


def cmd_stop(a):
    for n in a.names:
        p = path(n + ".pid")
        try:
            os.killpg(int(open(p).read()), signal.SIGTERM)
            os.remove(p)
            log(n, "stopped")
        except (OSError, ValueError) as e:
            log(n, "not running", e)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("receivers")
    sub.add_parser("setup")
    m = sub.add_parser("monitor")
    m.add_argument("--interval", type=int, default=30)
    t = sub.add_parser("traffic")
    t.add_argument("--inject", type=int, default=60, help="seconds between synthetic received messages")
    t.add_argument("--send", type=int, default=300, help="seconds between keyed sends (+999..., held)")
    s = sub.add_parser("rts-sweep")
    s.add_argument("--runs", type=int, default=300)
    s.add_argument("--min-delay", type=float, default=3)
    s.add_argument("--max-delay", type=float, default=30)
    r = sub.add_parser("modem-reboot")
    r.add_argument("--runs", type=int, default=10)
    r.add_argument("--cuts", type=int, default=0)
    c = sub.add_parser("cut")
    c.add_argument("scenario", choices=["a", "b", "c", "d", "e", "ap"])
    c.add_argument("--variant", default=None, help="a: post (default) | pre | natural; d: stored (default) | urc")
    c.add_argument("--count", type=int, default=3, help="c: SMS the operator sends while off")
    c.add_argument("--off-s", type=int, default=150, help="c with SOAK_POWER_OFF_CMD: seconds the board stays off")
    c.add_argument("--outage", type=int, default=120, help="e: seconds without Ethernet")
    c.add_argument("--station-wait", type=int, default=300, help="ap: seconds to wait for the phone")
    c.add_argument("--numbers-file", default="",
                   help="KEY=value file with TEST_PHONE and GATEWAY_SIM (or $SOAK_NUMBERS)")
    c.add_argument("--fake", action="store_true",
                   help="a: a dry run to the unallocated +999123456789 (no SMS; use --variant pre)")
    cp = sub.add_parser("copies")
    cp.add_argument("run")
    cp.add_argument("n", type=int)
    wv = sub.add_parser("waive")
    wv.add_argument("run")
    wv.add_argument("reason")
    er = sub.add_parser("expect-restart")
    er.add_argument("minutes", type=int)
    er.add_argument("reason")
    cf = sub.add_parser("confirm")
    cf.add_argument("run")
    cf.add_argument("answer", help="ano | ne")
    v = sub.add_parser("verify")
    v.add_argument("--events", action="store_true", help="also every stored message's webhook event")
    v.add_argument("--since", default="", help="judge only records from this time: epoch seconds or LOCAL time "
                   "2026-01-15T08:00:00 (or with a space)")
    v.add_argument("--until", default="", help="... and before this time (same forms)")
    sub.add_parser("status")
    b = sub.add_parser("bg")
    b.add_argument("what", choices=["monitor", "traffic"])
    b.add_argument("rest", nargs=argparse.REMAINDER)
    st = sub.add_parser("stop")
    st.add_argument("names", nargs="+")
    a = p.parse_args()
    need("SMSGW_URL", URL)
    need("SOAK_DIR", DIR)
    fn = {"receivers": cmd_receivers, "setup": cmd_setup, "monitor": cmd_monitor, "traffic": cmd_traffic,
          "rts-sweep": cmd_rts_sweep, "modem-reboot": cmd_modem_reboot, "cut": cmd_cut, "copies": cmd_copies,
          "confirm": cmd_confirm, "waive": cmd_waive, "expect-restart": cmd_expect_restart,
          "verify": cmd_verify, "status": cmd_status, "bg": cmd_bg, "stop": cmd_stop}[a.cmd]
    sys.exit(fn(a) or 0)


if __name__ == "__main__":
    main()
