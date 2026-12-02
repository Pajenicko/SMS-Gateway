# SMS gateway REST API v1 - integration guide

The gateway sends and receives SMS through its LTE modem and keeps every
message in its flash storage. Integrations use the REST API under
`/api/v1`; the reference of every endpoint, field and error code is
[`openapi.yaml`](openapi.yaml) (OpenAPI 3.1). This guide explains how to use
it safely.

## Deployment requirement

The API (like the admin interface) is **plain HTTP on the device**; the
gateway has no HTTPS server. Put it

- into an isolated network / VLAN that only the integrating systems reach, or
- behind a TLS reverse proxy (nginx, HAProxy, Traefik ...) that terminates
  HTTPS, with the gateway itself reachable only from the proxy.

Tokens travel in every request; on an open network anyone listening can
use them. The API is never served to clients of the gateway's WiFi access
point (403), and the access point's subnet 10.217.88.0/24 must not be used
in the LAN.

Behind a proxy all clients have the proxy's address; nothing in the API
depends on client addresses (the throttle of failed tokens is global, see
below).

Behind a reverse proxy, keep the client's `Host` header (nginx:
`proxy_set_header Host $host;`): the admin interface refuses a form whose
`Origin` names another host than `Host` (CSRF protection), so a proxy that
rewrites `Host` makes every form of the admin pages fail with 403. The
REST API itself is not affected.

The gateway limits **new TCP connections** to 40 per second in all and
30 per second from one address (bursts of 80 / 60); a connection over the
limit is reset at once, before any request is read. Every answer of the
gateway closes its connection, so this is also a request-rate limit: far
above what an integration needs (the gateway sends about one SMS part a
second), it keeps a flooding host from starving the gateway. All clients
behind one reverse proxy share the proxy's address and its 30 per second.
Two or more hosts flooding the gateway at the same time can use up the
40 per second together: while they do, other clients' connections are
mostly reset at accept as well (retry with backoff). Nothing is lost and
the gateway does not restart - it serves them again as soon as the flood
ends.

## Keys and authentication

Keys are created on the gateway's **API** page (admin login): a name, the
scopes and optional own sending limits. At most 4 keys exist at a time.

| Scope | Allows |
|---|---|
| `send` | `POST /sms`, `POST /sms/{id}/cancel` |
| `read` | `GET /status`, `/sms`, `/sms/active`, `/sms/{id}`, `/inbox`, `/inbox/{id}`, `POST /inbox/ack` |
| `admin` | everything |

The token (`sgw_` + 32 hex digits, 128 random bits) is shown **once**, when
the key is created; the gateway keeps only its SHA-256. Store it in the
client's secret store and send it with every request:

    Authorization: Bearer sgw_0123456789abcdef0123456789abcdef

- Revoking a key (API page) refuses its token at once (a request whose
  body is still arriving when the key is revoked is refused too). A lost token cannot be shown again: revoke the key
  and create a new one.
- `key_id` in the stored messages is the key's slot (0-3). A slot is reused
  after a revocation; idempotency keys are never shared between two keys.
  `key_id` is `null` for a message the gateway queued itself and for a
  message from the admin interface's **Send test SMS** page (its `ref` is
  `"web"`; it counts against the global limits only).
- "Last used" is kept in RAM and written to flash at most once an hour.
- Requests without a valid token (missing, unknown, revoked, malformed) get
  401. They share one global budget (10 in a burst, then one every 2 s);
  beyond it they get **429** with `Retry-After`. A request with a valid
  token never waits for this budget - a scanner cannot lock out real
  clients behind the same proxy.
- `GET /healthz` needs no token (for load balancers and monitoring).

## Sending

    curl -s http://GATEWAY/api/v1/sms \
      -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/json" \
      -H "Idempotency-Key: order-4711-sms" \
      -d '{"to":"+420700000001","text":"Your order 4711 is ready.","report":true,"ref":"order-4711"}'

    HTTP/1.1 202 Accepted
    {"id":1234,"status":"queued","parts":1,"encoding":"gsm7"}

(The numbers in this guide are synthetic `+420 700 000 0xx` numbers. Under
the default cost protection `+420 700` - personal numbers - is refused;
use your own destinations.)

- **202 means stored**: the message and its queue record are on flash
  before the answer; a power cut after a 202 never loses it. A 4xx / 5xx
  answer means nothing was queued.
- `to`: an international number (`+` or `00`, 8-15 digits; spaces, `-`,
  `.`, `(`, `)` are removed). National and short numbers are not sent.
- `text`: UTF-8 (write characters directly; `\u` escapes work too). It is
  sent as GSM-7 when every character is in the GSM-7 tables, else as UCS-2
  (`encoding` forces one). At most 10 parts: 1,530 GSM-7 septets (a
  character of the extension table such as `€ [ ] { } ~ ^ \ |` takes two)
  or 670 UCS-2 units (an emoji takes two). Longer: 422 `text_too_long`.
- `report`: ask the network for delivery reports.
- `validity` (seconds, 60 - 259,200, default 24 h): how long the network
  tries to deliver. `ttl` (seconds, 60 - 259,200, default 1 h): parts the
  gateway has not sent by then expire.
- `priority`: `high` goes before `normal`; otherwise oldest first. The
  modem sends about one part per second.
- `ref`: your reference (up to 64 bytes), returned with the message and
  filterable in the sent log.
- Unknown fields, a field given twice, wrong types: 400. The body is at
  most 4 kB (413 above, answered before the body is read) and must be
  `Content-Type: application/json` (415).
- The modem may be down (no network, no SIM): the message is queued all
  the same and waits; `/status` shows the modem state.

### Cost protection (deny by default)

- Destinations must start with an **allowed prefix** (default `+420`; the
  admin edits the list on the API page).
- Under +420 an **allow-list**: only ordinary numbers pass - 9 national
  digits starting 2-5 (geographic) or 6-7 (mobile). Everything else is
  refused unless the admin lists the number or its range as an explicit
  exception: 8xx (freephone, shared cost, other special rates), 9xx
  (premium rate 90x, 976, VoIP 910, private networks 95x / 97x, ...),
  700 (personal numbers: forwarded wherever the holder chooses, possibly
  at a special rate), 0xx, 1xx and short or incomplete numbers.
- **Under any other prefix the admin allows, only the length is checked:
  there is no premium protection there** (the API page says so too).
- Refused numbers: 422 `number_not_allowed` (nothing queued).
- **Sending limits** count message parts per hour and per day, globally
  and per key (0 = no limit; defaults: 200 / hour, 1,000 / day globally).
  The parts already sent in the current hour / day (a part whose outcome is
  `unknown` counts as sent: it may have been billed) plus the parts still
  queued plus the new message must fit, else 429 `limit_exceeded` with
  `Retry-After` until the next hour / day (UTC).
- **Without a valid clock** (neither NTP nor the mobile network's time) the
  hour / day counters **never roll over**: once a limit is reached, POST
  /sms answers 429 until the clock is valid (the counters are persisted, so
  a restart does not clear them). The Status page warns about it. Make sure
  the gateway reaches an NTP server.
- A key's own counters start at 0 when a key is created in a slot (and
  when it is revoked); parts a revoked key left in the queue still count
  as pending for its slot until they are sent (so a new key in that slot
  can find its limit partly used at first).

### Idempotency - retry without duplicates

Send an `Idempotency-Key` (1-64 printable ASCII characters, unique per
message, e.g. your order or event id) with every `POST /sms`. Then retry
freely after a timeout, a lost connection or a 503:

- the same key with the same request within **24 hours** answers with the
  original `202` body and the header `Idempotent-Replayed: true`; nothing
  new is queued;
- the same key with a **different** request: 422 `idempotency_conflict`;
- keys belong to the API key that used them;
- the request is compared after normalisation: `"00420 700..."` and
  `"+420700..."`, field order and whitespace do not matter, defaults count
  as given;
- the gateway remembers the last 500 keyed messages; a key older than
  24 h (or whose message the storage retention removed) starts a new
  message. Without a valid clock the age is unknown and the key still
  counts;
- keys and bodies are compared by 32-bit hashes (the fixed 12-byte entry
  of the design): two different keys of one API key collide with a
  probability of about 1 in 4 billion per pair (about 1 in 10 million per
  request against 500 remembered keys) - the result would be a false 422
  or a replay instead of a send.

A message whose state is `unknown` is **never sent again by the gateway**.
To try again, send a new request with a **new** Idempotency-Key - and only
when a duplicate is acceptable.

## Message states

`GET /sms/{id}` returns the message with every part. The state of a
message follows from its parts (the first row that matches):

| `status` | `final` | Meaning |
|---|---|---|
| `canceled` | yes | cancelled before anything was sent |
| `sending` | no | a part is being sent, or some parts are sent and others still queued |
| `queued` | no | nothing sent yet, waiting (modem down / no network: it waits, without using attempts) |
| `unknown` | yes | nothing confirmed sent, a part's outcome is unknown (modem timeout, restart during a send) - it may or may not have been sent; **never sent again** |
| `failed` / `expired` | yes | nothing sent: the network refused it permanently / the ttl passed |
| `partially_sent` | yes | some parts sent, the rest failed / expired / unknown / skipped (a part that is not sent stops the rest: no use paying for a message the phone cannot join) |
| `undelivered` | yes | all parts sent, a report said a part could not be delivered |
| `delivered` | yes | all parts sent and delivered (reports) |
| `sent` | yes / no | all parts sent; final without `report`, or once the report deadline (validity + 1 h) passed. `sent` without `delivered` is a normal final state: operators do not always send reports |

Per part: `state` (`queued`, `sending`, `sent`, `failed`, `expired`,
`unknown`, `skipped`, `canceled`), `attempts` (attempts that ended with a
recorded result: a part interrupted by a restart during its send keeps the
count it had, so an `unknown` part with 0 attempts was cut during its only
attempt), `mr` (the network's message
reference), `sent_at`, `report` (`none`, `awaiting`, `delivered`,
`pending`, `failed`, `dropped` = the gateway stopped waiting for it) with
`report_status` (TP-Status) and `error_code` (the modem's +CMS error).

**After a storage damage alarm** (`storage.corrupt` / `storage.state_lost`
in `/status`) the gateway marks every part that was not final as
`unknown`, including parts still waiting in the queue - so `unknown` can
then also mean "never sent". It never means "sent twice".

- `POST /sms/{id}/cancel` cancels the parts still queued: the message
  becomes `canceled`, or `partially_sent` when parts were sent already
  (409 while a part is being sent or when nothing is queued any more).
- `GET /sms/active`: the queue and the parts waiting for reports (RAM).
- `GET /sms?cursor=&limit=&ref=&from=&to=`: the **sent log** in archive
  order (a message enters it when it leaves the queue: final, or sent and
  waiting for reports). Page with `next_cursor` (opaque; its check value only
  detects a changed or foreign cursor - it is no secret and grants
  nothing); `has_more: false` means the
  end for now - keep the cursor and ask again later for messages archived
  since. A message is listed once; later changes (a report) are read with
  `GET /sms/{id}`.

## Receiving: poll the inbox, then acknowledge

Received messages are stored (multi-part messages joined) and deleted from
the modem only after that. Ids grow monotonically.

    since = <last id you processed, 0 at the start>
    loop:
        page = GET /api/v1/inbox?since_id={since}&limit=50
        for m in page.messages:        # oldest first
            process(m)                 # idempotently: delivery is at-least-once
            ack.append(m.id)
        POST /api/v1/inbox/ack {"ids": ack}   # at most 50 per call
        since = page.next_since_id
        if not page.has_more: sleep(poll interval)

- Persist `since` only after the ack succeeded; after a crash you may see
  a message again - deduplicate by `id` together with the gateway's
  `instance_id`, which changes when the storage is reset and ids start
  again.
- Ids (message ids and webhook `event_id`s) never go back while the
  storage keeps its `meta` file. In the rare case that `meta` is damaged
  **and** the state checkpoint / log is lost too **and** the gateway has
  no valid clock at that start, the storage starts as new: a new
  `instance_id` (`GET /status`), ids from 1 again. Key every
  deduplication on `instance_id` + `id` (messages) and `instance_id` +
  `event_id` (webhook), never on the id alone.
- `GET /inbox?unacked=1` lists only the messages not acknowledged yet - a
  simple alternative to keeping `since`.
- Acknowledging an id that no longer exists is ignored.
- **Acknowledge**: the storage keeps messages by age (90 days) and quota;
  when it must remove messages that were never acknowledged, `/status`
  raises `inbox.evicted` and counts them (`storage.unacked_evicted`).
- A message: `from`, `received_at` (the gateway's clock, UTC), `scts` (the
  network's time stamp with the sender's offset), `time_valid` (false: the
  gateway had neither NTP nor network time - `received_at` is then not a
  real time), `encoding`, `parts`, `complete` (false: not every part arrived
  within 1 h - the parts that did are joined), `text` (or `data`, hex, for
  binary messages). `GET /inbox/{id}?raw=1` returns the stored TPDUs (hex)
  instead of the text.

## Errors

Every error is `{"error":{"code":"...","message":"..."}}`. Program against
`code` (stable); `message` is for people.

| HTTP | `code` | When / what to do |
|---|---|---|
| 400 | `invalid_json` | not strict JSON (also invalid UTF-8, a lone `\u` surrogate, a key given twice) |
| 400 | `invalid_request` | a field missing, unknown, of the wrong type or out of range |
| 400 | `invalid_parameter` / `invalid_cursor` / `invalid_idempotency_key` | a query parameter / a cursor not from this gateway / the header |
| 401 | `unauthorized` | no / unknown / revoked token (with `WWW-Authenticate: Bearer`) |
| 403 | `forbidden` | the key lacks the scope; or the client is on the gateway's access point |
| 404 | `not_found` | no such message (never existed, or removed by retention) / endpoint |
| 405 | `method_not_allowed` | see the `Allow` header |
| 409 | `conflict` | cancel: a part is being sent, or nothing is queued any more |
| 413 | `payload_too_large` | body > 4,096 bytes |
| 415 | `unsupported_media_type` | a body that is not `application/json` |
| 422 | `invalid_number`, `number_not_allowed`, `invalid_text`, `text_too_long`, `not_gsm7`, `idempotency_conflict` | the request is well-formed but cannot be sent |
| 429 | `rate_limited` | too many failed tokens (global) - wait `Retry-After` |
| 429 | `limit_exceeded` | a sending limit - wait `Retry-After` or raise the limit |
| 503 | `busy` | the 2 write / 4 read jobs are in use - retry after `Retry-After` (1 s) |
| 503 | `timeout` | the store did not start the job within 5 s; nothing was written - retry |
| 503 | `queue_full` | 150 messages queued (they leave at ~1 part per second) |
| 503 | `not_ready` | the store is being rebuilt after a restart (seconds) |
| 503 | `maintenance` | a firmware upload is running |
| 503 | `storage_error`, `low_memory` | retry later; see `/status` |

Every 429 and 503 carries `Retry-After` (seconds). Retry `POST /sms` only
with the same Idempotency-Key.

## Capacities

| | |
|---|---|
| queue | 150 messages, 10 parts each |
| throughput | ~1 part per second (the modem) |
| request body | 4,096 bytes |
| page | `limit` 1-50 (default 20), at most 8 kB per page (a page can end earlier with `has_more`) |
| parallel work | 4 read and 2 write jobs; the web server receives at most 6 requests at a time (a 7th connection is reset) and closes any request after 30 s |
| idempotency | the last 500 keyed messages, 24 h |
| keys | 4 |

## Status and health

- `GET /healthz` (no token): `200 {"status":"ok"}` while the message store
  works; 503 while it is rebuilt after a restart, did not open or has a
  storage error. The modem is not part of it.
- `GET /status` (read): firmware, `api_version`, `instance_id`, the clock,
  the modem (state, `can_send`, SIM, operator, registration, signal), the
  queues, the storage use, alarms (`modem.down`, `storage.error`,
  `inbox.evicted`, `queue.full` ...), the heap and the API counters.

## Webhook

The gateway POSTs events to one URL (the **Notifications** page of the
admin interface): new messages, status changes of sent messages and
system alarms. It is a push channel next to the API, not a replacement:
the inbox ack stays explicit, and the full data is always in the API.

### Transport: HTTPS (verified) or HTTP

The URL may be `https://` or `http://`.

- **HTTPS** (TLS 1.2, SNI, RSA or ECDSA certificates). The verification is
  chosen on the Notifications page:
  - **Certificate bundle** (default): the server's chain must end at one of
    the ~200 public CAs built into the firmware (the ESP-IDF bundle), and
    the certificate must name the URL's host (DNS name, or the IP address
    for an IP URL).
  - **Own CA**: an uploaded CA certificate (PEM, a root and at most one
    intermediate, at most 4096 bytes; checked and parsed when it is
    uploaded); the host name is checked.
  - **Fingerprint**: the SHA-256 of the server's own certificate, computed
    over the certificate's whole DER encoding - what
    `openssl x509 -in server.pem -noout -fingerprint -sha256` prints
    (`AB:CD:...`; with or without colons). The chain, the host name and
    the dates are not checked: the fingerprint names exactly one
    certificate, and it must be updated when the certificate is renewed.
  - **Insecure**: no verification at all - only when chosen explicitly;
    the Notifications page shows it in red, `/status` reports
    `tls_verify: "insecure"` and the alarm `notify.tls_insecure`.
  With an IP address URL no SNI is sent; in the bundle and own-CA modes
  the certificate must carry the address as an iPAddress subjectAltName.
  The dates of the trust anchor itself (a CA of the bundle, the uploaded
  CA) are not checked during the handshake (the uploaded CA is checked
  when it is uploaded).
  A failed verification is a failed delivery (retried with backoff, the
  reason in `last_error`); the gateway never falls back from a verified
  mode to insecure, nor to HTTP.
- **Clock rule**: the bundle and own-CA modes check the certificates'
  validity dates, so they wait for a valid clock (NTP after boot): until
  then the webhook is *held* ("held: waiting for a valid clock"), nothing
  is counted as failed and the events wait. The fingerprint and insecure
  modes do not need the clock.
- **HTTP**: the body is signed (below), so a receiver can tell the
  gateway's requests from forged ones, but it is not encrypted - only in
  the same isolated network / VLAN, or to a reverse proxy there.
- Redirects are not followed (a 3xx counts as a failed delivery); only
  `POST`.
- One TLS session at a time (the webhook and the e-mail share it), and
  only when the heap can hold it (~46 kB): otherwise the delivery waits
  ("held: low memory for TLS"). While the recovery access point runs, the
  notifications wait.

### Settings

- URL `https://host[:port]/path` or `http://...` (host name or IPv4), at
  most 160 characters; the TLS verification (above).
- Secret: 16-64 printable characters. "Generate a new secret" makes one
  (`whsec_` + 40 hex digits) and shows it once; it can also be typed in.
- Events: `sms.received`, `sms.status`, system (`modem.down`, `modem.up`,
  `sim.error`, `storage.full`, `storage.modem_full`, `queue.full`).
- Heartbeat every N minutes (optional): sent while nothing else was
  delivered for that long.
- Extra request headers (optional), e.g. `Authorization: Bearer ...` for
  a receiver that wants its own credential: at most 4, a name of RFC 9110
  token characters (at most 32), a value of printable ASCII without
  leading / trailing spaces (at most 128), all together at most 256 bytes.
  Refused: the headers the gateway sets or that change the framing (`Host`,
  `Content-Length`, `Content-Type`, `Connection`, `Transfer-Encoding`,
  `TE`, `Trailer`, `Upgrade`, `Keep-Alive`, `Expect`, `User-Agent`,
  `X-Signature`, `X-Timestamp`, `X-Time-Valid`, `Proxy-Connection`), a name
  twice. The values are never shown again on the page (leave one empty to
  keep it - only for the same header name and the same receiver: after a
  change of the name or of the URL's scheme, host or port the value must
  be entered again) and never logged; they are not part of the signature.
  A credential header (`Authorization`, `Cookie`, ...) with an `http://`
  URL is allowed but warned about on the page.
- "Send a test event": an event of type `test` (shows the result on the page).

### Request

    POST /path HTTP/1.1
    Host: receiver.lan:8080
    Content-Type: application/json
    X-Timestamp: 1795521660
    X-Signature: 3f0c...e9 (64 hex digits)
    Connection: close

    {"gateway":{"instance_id":"0123456789abcdef","firmware":"1.0.0"},
     "sent_at":"2026-11-24T12:01:00Z","time_valid":true,
     "events":[
      {"event_id":57,"type":"sms.received","occurred_at":"2026-11-24T12:00:58Z",
       "data":{"id":1201,"from":"+420700000001","received_at":"2026-11-24T12:00:58Z",
               "time_valid":true,"scts":"2026-11-24T13:00:55+01:00","encoding":"ucs2",
               "parts":1,"complete":true,"acked":false,"text":"Dobrý den"}},
      {"event_id":58,"type":"sms.status","occurred_at":"2026-11-24T12:00:59Z",
       "data":{"id":877,"to":"+420700000002","status":"delivered","final":true, ... ,
               "parts":[{"state":"sent","attempts":1,"mr":21,"sent_at":"...",
                         "report":"delivered","report_status":0,"error_code":null}]}},
      {"event_id":59,"type":"modem.down","occurred_at":"2026-11-24T12:01:00Z",
       "data":{"modem":{"state":"registering","can_send":false,"sim":"ready","operator":""}}}
     ]}

- At most **20 events and 4 kB** per request. A single event larger than
  4 kB (a long message full of characters that need JSON escapes) comes
  alone with its text cut and `"truncated": true` in its data - read the
  full message with `GET /inbox/{id}`.
- `sms.received` data = the object of `GET /inbox/{id}`; `sms.status`
  data = `GET /sms/{id}` without the text. A message the storage no longer
  holds comes as `{"id": n, "evicted": true}`.
- **The payload is rendered when it is sent**: `sms.status` carries the
  state at the moment of the delivery, not at the moment of the change
  (treat it as "the status is now X"). Two changes of one message close
  together may arrive as one event.
- System events carry the current state of what they are about:
  `modem.down` / `modem.up` / `sim.error`: `modem` (state, can_send, SIM,
  operator); `storage.full`: `reason` (`partition` = the storage partition
  is at least 90 % used, `write_error` = a storage write failed),
  `partition_used_pct`; `storage.modem_full`: `modem_storage` used / total;
  `queue.full`: `outbox`, `capacity`. `modem.down` is sent when the modem
  cannot send for 60 s (5 min after a start).
- `heartbeat` and `test` have `event_id` 0 and are never retried.

### Verifying the signature

`X-Signature` is the lower-case hex HMAC-SHA256 of `X-Timestamp` + `"."` +
the raw body, keyed with the secret. Compare in constant time, and reject
old timestamps against replays. Without a valid clock the gateway sends
`X-Timestamp: 0` and `X-Time-Valid: false`; then only `event_id` protects
against a replay.

```python
import hashlib, hmac, time

def verify(secret: bytes, headers, body: bytes, max_age=300) -> bool:
    ts = headers.get("X-Timestamp", "")
    sig = headers.get("X-Signature", "")
    want = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, sig):
        return False
    if headers.get("X-Time-Valid") == "false":
        return True                      # no clock on the gateway: rely on event_id
    return abs(time.time() - int(ts)) <= max_age
```

A complete test receiver (signature check, duplicate counting, failure
modes): `tools/webhook_receiver.py`.

### Delivery: at least once

- Any **2xx** answer means delivered; anything else (another status, no
  answer within 10 s, a refused connection) is retried with exponential
  backoff (10 s, 20 s, ... at most 15 min between attempts). A batch that
  keeps failing for **24 hours** is given up (counted as `given_up`).
- **Deduplicate by `gateway.instance_id` + `event_id`** (see "Receiving"
  for when the instance id changes): a delivery
  whose answer was lost, or a restart right after a delivery, sends the
  same events again. Events may arrive out of order relative to the API.
- The webhook **never acknowledges the inbox**: keep using
  `POST /inbox/ack` (or poll) - the inbox is the record, the webhook a
  notification.
- The queue holds 256 events and survives restarts (it is part of the
  state log). When it is full the oldest events are dropped - also
  `sms.received`: the messages stay in the inbox, poll it after an outage
  (`dropped` in `/status`).
- A message stored right before a power cut may miss its `sms.received`
  (the event is written right after the message); the gateway queues it
  at the next start. An `sms.status` lost the same way is not repeated
  (the state itself is stored: `GET /sms/{id}`).
- After a storage damage alarm (`storage.state_lost`) the queue may be
  lost; event ids then continue above every id ever handed out (the
  gateway reserves ids in blocks of 1,024 outside the state log) - never
  reused, so deduplication by `event_id` stays safe. The queued events
  lost that way count as `dropped`.
- Name resolution: a host name in the URL is resolved by the gateway's
  DNS client, which can wait tens of seconds when the DNS server does not
  answer (only the notifications wait, nothing else). Prefer an IP address.
- While the gateway's access point runs (setup / recovery, it takes about
  30 kB of memory) and while the memory is low (under ~20 kB free), the
  notifications wait (`state` "held: ..."); nothing is lost or counted as
  failed, they go out afterwards.

### `/status`

`GET /status` has `webhook` and `smtp` objects: `enabled`, `state` (idle,
sending, retrying in N s, no network, disabled), `backlog` (events not
delivered yet), `delivered` / `failed` (attempts) / `given_up` since boot,
`dropped` (queue full, persisted), `skipped` (e-mail: the hourly limit),
`last_status` (HTTP status / SMTP reply code), `last_error`,
`last_success`, `retry_in_s`, `transport` (webhook `http` / `https`,
e-mail `plain` / `starttls` / `smtps`) and `tls_verify` (`bundle`, `ca`,
`pin`, `insecure`, or null without TLS). `state` can also be "held: ..."
(waiting for memory for TLS, for a valid clock, or for the access point to
stop - not failures). An enabled channel with `tls_verify: "insecure"`
raises the alarm `notify.tls_insecure`.

## E-mail notifications

The same events can go by e-mail (Notifications page): plain SMTP to an
internal relay, one mail per event.

- Server: host name or IP address, the port and the **security**:
  - **STARTTLS** (default, usually port 587): EHLO, `STARTTLS`, the TLS
    handshake on the same connection, EHLO again. If the server does not
    offer STARTTLS (or refuses it), the attempt fails ("the server does
    not offer STARTTLS") and is retried - it is never continued without
    TLS;
  - **SMTPS** (usually port 465): TLS from the first byte;
  - **Plain SMTP** to an internal relay (shown as a warning).
  The TLS verification is chosen as for the webhook (bundle, own CA,
  fingerprint, insecure) with the same clock rule; with a host name the
  certificate must name it.
- Optional AUTH (PLAIN or LOGIN, whatever the server offers after TLS).
  Over plain SMTP **the password would travel readable**: it needs the
  setting "Allow AUTH without TLS" (off by default; the page warns when it
  is on). The password is write-only on the page.
- EHLO name, From address, up to 4 recipients, the events (received
  messages, status changes, system alarms), a subject template with
  `{event}`, `{from}`, `{id}`, `{gateway}` (default
  `[SMS gateway] {event} {from}`; `{from}` is the other party's number,
  for a status change the recipient), **at most N mails per hour**
  (default 30). The limit is a rate limit, not a delay: events of the rest
  of the window are **not mailed** (counted as `skipped`); the next mail
  says how many were skipped, and when the window reopens with nothing
  else to send, one summary mail ("N notifications were not mailed in the
  last hour") goes out. The webhook is not affected.
- The mail: UTF-8 text (quoted-printable or base64), the subject RFC 2047
  encoded when needed, headers `X-SMS-Gateway-Event` and
  `-Event-Id`, `Auto-Submitted: auto-generated`. It shows the event, the
  time (UTC, or "unknown" without a valid clock), for a received message
  the sender (the full number by default - the recipients are the
  company's own staff; a setting masks it), the message id, the parts and
  the text (a setting leaves it out); for a status change the recipient,
  the status and the parts. No links.
- 4xx replies and connection errors are retried with backoff (as the
  webhook, given up after 24 h). A 5xx before the recipients (greeting,
  EHLO, AUTH - e.g. a wrong password -, MAIL FROM) is a problem of the
  channel, not of the mail: retried with backoff as well, the events wait
  (`last_error` says why). A 5xx for the mail itself (every recipient
  refused, DATA or the message refused) gives that mail up at once
  (`given_up`). A recipient refused with 5xx is skipped (the others get the
  mail).
- Settings with CR, LF or other control characters are refused; nothing
  from an SMS text reaches a header.
- Test sink: `tools/smtp_sink.py` (records the dialogue, stores the mails,
  checks them with Python's `email` package).
