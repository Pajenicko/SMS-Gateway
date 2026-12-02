# Testing and verification

What was verified before release 1.0.0, and how to repeat it. The design
reference is `docs/design.md`; the API contract is `docs/api.md` and
`docs/openapi.yaml`.

## Unit tests (host)

    pio test -e native

The pure parts of the firmware (PDU codec, AT parser, message store and
its crash consistency, API validation and cost protection, idempotency,
cursors, webhook / e-mail rendering and queue, TLS policy, signature
verification and the install rules, login throttle, link-log and
Ethernet-recovery policies, access-point policy, HTML escaping, form
checks, ...) are Arduino-free headers tested on the host: 38 suites, 394
test cases at 1.0.0. They run under AddressSanitizer and
UndefinedBehaviorSanitizer when the host compiler supports them
(`scripts/native_sanitize.py`); the signature tests link the host's
mbedTLS 3.6 (`scripts/native_mbedtls.py`). `test_pdu_fuzz` feeds random
and mutated PDUs and AT lines to the parsers.

The release tools have their own tests:
`python3 -m unittest tools/release/test_release_tools.py`.

### Store crash consistency (native)

`test_store_crash` runs a scenario (single and multi-part received
messages with a duplicate, queued and sent messages with delivery
reports, acknowledgements, a checkpoint, segment rotation, eviction) and
cuts it by a simulated power loss before every single file operation in
turn, also with the interrupted append torn in half; a second sweep makes
each operation fail with an I/O error instead. After every cut a new store
opens the same files, the "modem" offers again what it still holds, the
queue is sent to the end and the invariants are checked:

- every acknowledged received record is stored exactly once;
- every accepted outgoing message is archived exactly once;
- no part is transmitted twice; a part cut during its send ends `unknown`;
- the report sidecars are complete, ids never go back;
- a second open changes nothing.

Several thousand cut / error runs per test pass. `test_store_damage`
flips a bit at every byte of the state log and of the segments and
injects read errors at every read of an open: damage is skipped and
alarmed, never sent twice, and ids never go back.

## Test tools (against a gateway on the network)

All tools are Python 3. The tools that talk to the gateway take its
address and credentials from the environment (nothing secret in the
repository), e.g. `SMSGW_URL=http://192.0.2.10`, `SMSGW_ADMIN`,
`SMSGW_TOKEN`. Run any of them with `-h` for the commands. Python packages
beyond the standard library: `cryptography` (`tls_lab.py`, the release
tools), `pyserial` (`soak.py rts-sweep`, `at-bridge/atd.py`), `PyYAML`
(`api_test.py openapi`).

| Tool | What it does |
|---|---|
| `tools/api_test.py` | REST API checks without SMS cost (auth, throttle, scopes, validation, cost protection, idempotency, cancel, inbox, cursors, errors), the stress cases, the live answers against `docs/openapi.yaml`, and `send NUMBER`: one real send to the number given, with a delivery report |
| `tools/ui_test.py` | admin interface: every page, form-token (CSRF) refusals, hostile received content rendered inert, paging, admin actions, strict parsing of chunked answers, the heap while pages load next to the API stress |
| `tools/soak.py` | long-run monitor and traffic with ledgers, the serial reset sweep, modem reboots, guided power-cut scenarios, and `verify` (all ledgers against the device) |
| `tools/tls_lab.py` | throwaway test CAs / certificates and HTTPS servers with failure cases (wrong host, expired, unknown CA, mid-handshake close, oversized chains) |
| `tools/webhook_receiver.py` | webhook receiver: verifies every signature, records events, counts duplicates; switchable failure modes (500, slow, timeout, close, redirect) |
| `tools/smtp_sink.py` | SMTP sink (plain, STARTTLS, SMTPS, AUTH) that stores and checks every mail; switchable failures per SMTP phase |

The power-loss tools (`soak.py rts-sweep`, `cut`), the synthetic message
injection and the fault injection need a **bench build**
(`-DSMSGW_BENCH_TESTS`, see the README); a bench build starts with the
real sending held, so no test sends an SMS by itself (a real SMS goes out
only through an explicit command with a number, after the sending is
released).

## Power loss and reset consistency (on the board)

- **Restart at every named point** of the store's multi-file sequences
  (snapshot, part delete, enqueue, sending, archive, sidecar, report,
  checkpoint, rotation, eviction, ...), with small quotas so that rotation
  and eviction happen constantly: every restart was rebuilt cleanly and
  the device's own invariant check reported no problem.
- **Serial reset sweep**: 299 resets of the ESP32 (the modem loses its
  supply with it) at a random moment 3-30 s into a write burst of two
  clients, the store at its quotas and evicting. After each reset: the
  unanswered keyed sends repeated with the same Idempotency-Key, the
  device's invariant check, and the ledgers against the device. Result:
  every acknowledged received message present exactly once (about 9,400),
  an unanswered one at most once, never two messages or two ids for an
  idempotency key, no part handed out twice, no damage alarm, rebuild
  under 2 s, no panic, watchdog or brownout.
- **Modem reboots** (`AT+CFUN=1,1`) during the burst: every reboot seen
  once, ready again in 12-20 s, nothing lost or duplicated. **Supply cut
  inside `AT+CMGS`** (to the unallocated `+999123456789`, held at the
  prompt): the part ends `unknown` with one attempt and `AT+CMGS` never
  starts again for it.
- **Guided power cuts** of both supplies (`soak.py cut`):
  - a: during a real send, after the result / at the prompt;
  - b: during flash writes under a write burst;
  - c: messages received while the gateway is off;
  - d: right after a message was received;
  - e: Ethernet out for two minutes.

  These are few runs - a sample, not a proof: b 12 (11 PASS, 1
  inconclusive: the power was not removed in time, repeated), a after the
  send result 3 (2 PASS with exactly one copy on the phone; 1 FAIL from a
  fault of the test tool - the cut happened and the part ended `unknown`
  with one copy -, fixed in the tool and waived), a at the prompt 2 PASS
  (no copy), c 2 PASS, d 2 PASS. Scenario e failed twice before the
  Ethernet recovery existed (the PHY lockup described below) and passed
  after it. In every conclusive run: 0 lost received messages, 0
  duplicated sends, every cut inside `AT+CMGS` ended `unknown` and was
  never sent again.

## Multi-day soak

`soak.py monitor` and `soak.py traffic` (a synthetic received message
every minute, a keyed send every 5 minutes with a simulated part result,
inbox and sent-log reads with acknowledgements, HTTPS webhook and
STARTTLS e-mail for every event) on a **bench build** of the release
source (`-DSMSGW_BENCH_TESTS`: the test hooks on, the real sending held),
one boot of more than 80 hours without a restart. `soak.py verify`
judges:

- messages: no received message lost or duplicated, every keyed send
  accepted and read back once, every stored message's webhook event
  delivered;
- memory: the linear trend of the hourly median of the free heap and of
  the largest free block, each at most 2 kB/day down over at least 24 h
  of one boot, and the heap low-water mark at least 8 kB.

The first memory criterion, the trend of the hourly *minimum* of the free
heap, failed (-240 B/h over 57 h) although the idle level stayed the same
to the byte the whole time: the minimum is a single 30 s sample that
lands inside the second of a TLS exchange after an event, so it measured
how often the sampling hit that second, not memory. The rule was replaced
by the median rule above and the verdict was then taken on fresh data:
24.1 h of the same boot after the change, PASS - both trends 0.0 B/h
(bench build: idle free heap about 68 kB, largest block about 39 kB in
every hour), low-water 16.2 kB, no restart, no lost or duplicated message.
The hourly minimum is still reported, not judged.

The release build idles higher (no test hooks): 1.0.0 measured 74,852 B
free and a 69,620 B largest block after 10 minutes idle.

## Ethernet recovery after a link loss

The LAN8720A can report an established link after a link loss through
which nothing passes (it negotiates against its own echo) and does not
negotiate again. The recovery (`src/Network/EthRecovery.h`, native
`test_eth_recovery`) decides on reception from other stations and resets
the PHY; the thresholds are in `docs/design.md` (section 2). Verified on
the board: the switch port disabled and the cable pulled (Ethernet out
for two minutes with a message received meanwhile): no restart, no
access point, the link and the address back, the message and its
notifications delivered. The error path of the reset (one or both driver
starts failing) was forced by fault injection: the retry, or the next
reset 30 s later, brought the link back. Link-line logging is covered by
`test_link_log`, including a replay of a recorded failure.

## TLS memory budget

The webhook (HTTPS) and the e-mail (STARTTLS / SMTPS) share one TLS
session at a time. The framework libraries are rebuilt with a smaller
mbedTLS profile (`custom_sdkconfig` in `platformio.ini`); a session takes
about 46 kB at its peak and starts only with about 54 kB free (design 7,
`HeapGuard`). Measured:

- 1,000 consecutive HTTPS webhook deliveries and 220 STARTTLS mails: no
  drift of the free heap or the largest block;
- 150-160 HTTPS deliveries back to back next to the page and API stress
  (three page clients, the API stress cases), several runs: heap
  low-water 12.6-14.6 kB, no reset (criterion: at least 8 kB). In the
  heaviest runs part of the deliveries waited for memory and went out
  later (e.g. 55 of 150 held by the admission), none failed; while a
  session holds its memory reservation, most admin pages answer 503 with
  `Retry-After` (the Status and login pages keep answering);
- every verification mode and failure case (bundle, own CA, fingerprint,
  wrong host, expired, unknown CA, handshake timeout, oversized chain) for
  the webhook, STARTTLS / SMTPS / plain for the e-mail.

## Reproducible builds and signing

- Two fresh clones of the same commit in **different directories**,
  each with an empty `.pio-core`, built with the same
  `SOURCE_DATE_EPOCH`: byte-identical `firmware.bin` (the debug
  information carries no absolute path, the IDF project name is fixed).
  The procedure, including the offline rebuild from the archived tree, is
  in the README.
- Release images are signed with `tools/release/sms_sign.py`; the
  signature block, the install rules (verified, unsigned, unknown key,
  older version, foreign image) and the validation / rollback rules are
  covered by `test_sigblock`, `test_sigverify`, `test_gateway_image` and
  `test_ota_record`. On the board: signed installs, refused foreign images
  (another product, a changed version marker, another product's signature
  block), unsigned images refused under "Signed images only", uploads
  refused while a new firmware is being validated.
