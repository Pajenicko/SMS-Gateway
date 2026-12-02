# SMS Gateway firmware for the expLORA Gateway Pro

Open-source firmware that turns the expLORA Gateway Pro board into a
company SMS gateway: it receives and stores SMS, sends SMS from a
persistent queue, and offers a REST API, a signed webhook and e-mail
notifications to business systems.

**Status: 1.0.0.** License: GPL-3.0-or-later (derived from the expLORA
Gateway firmware).

## Features

- Receiving: multi-part messages joined, GSM-7 / UCS-2 / binary, stored
  durably in flash before the modem's copy is deleted; inbox with
  acknowledgements, retention by age and quota.
- Sending: a persistent queue (150 messages, up to 10 parts each), per-part
  state, delivery reports, priorities, time to live; a part whose outcome
  is unknown is never sent again (no duplicates after a power cut).
- REST API `/api/v1` with keys and scopes (send / read / admin),
  idempotent sending (`Idempotency-Key`), OpenAPI 3.1 description.
- Cost protection, deny by default: allowed prefixes, an allow-list of
  ordinary Czech numbers under +420, explicit exceptions, hourly / daily
  part limits globally and per key.
- Webhook (HTTPS verified against the CA bundle, your own CA or a
  certificate fingerprint; or HTTP in an isolated network), HMAC-SHA256
  signed, at-least-once delivery from a queue that survives restarts.
- E-mail notifications (STARTTLS, SMTPS or plain SMTP to an internal relay).
- Admin web interface: status and alarms, messages, test SMS, keys, cost
  protection, notifications, network, system, firmware update, logs.
- Signed firmware updates over the web interface with automatic rollback.

## Hardware

expLORA Gateway Pro: ESP32-WROOM-32E (16 MB flash, no PSRAM), SIMCom
A7682E LTE Cat-1 modem (SMS only, no LTE data), LAN8720A 10/100 Ethernet,
PoE or USB power. The on-board LoRa radio is not used (put to sleep at
boot).

## Documentation

| Document | For |
|---|---|
| [User guide online](https://pajenicko.github.io/SMS-Gateway/html/) ([`docs/html/index.html`](docs/html/index.html)) | the user guide (Czech + English, one offline file): installation, the admin interface, API, notifications, updates, troubleshooting |
| [`docs/api.md`](docs/api.md) | the REST API and webhook integration guide |
| [`docs/openapi.yaml`](docs/openapi.yaml) | the API reference (OpenAPI 3.1) |
| [`docs/design.md`](docs/design.md) | the design reference for contributors (Czech) |
| [`docs/testing.md`](docs/testing.md) | what was verified and how; the test tools |
| [`SECURITY.md`](SECURITY.md) | reporting a vulnerability |

## Installing

The source and the releases are at
<https://github.com/Pajenicko/SMS-Gateway> (Releases page). A release
carries the signed image for the web upload (`sms-gateway-pro-<version>.bin`,
e.g. `sms-gateway-pro-1.0.0.bin`), the files for a first flash
(`bootloader.bin`, `partitions.bin`, `boot_app0.bin` and the unsigned
`firmware.bin`) and `SHA256SUMS`.

### Updating a gateway that runs this firmware

Upload the signed image (`sms-gateway-pro-<version>.bin`) on the
**Firmware** page of the admin interface. A verified image is installed at
once; the new firmware is kept after 120 s of normal operation, a reset
before that returns to the previous one (details: the user guide,
chapter 7).

### First flash (serial, esptool)

Flash the board with esptool at explicit offsets only, never
`pio run -t upload` (the build refuses the upload targets,
`scripts/no_upload.py`). The CH340C serial adapter is not reliable above
460800 Bd. The files come from the release, or from a source build:
`.pio/build/pro/bootloader.bin`, `.pio/build/pro/partitions.bin`,
`.pio/build/pro/firmware.bin`, and `boot_app0.bin` from the framework
package of the project's core,
`.pio-core/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin`.
The signed release image can be written at 0x10000 in place of
`firmware.bin` as it is (the bootloader ignores the signature block after
the image).

**A Gateway Pro that already carries a bootloader and this partition
layout** (as delivered with the expLORA firmware, or running this
firmware): write only the OTA data and the application -

    esptool.py --chip esp32 -p PORT -b 460800 write_flash \
        0xE000 boot_app0.bin 0x10000 firmware.bin

**A blank or erased board** (a new or replaced module): write the
bootloader and the partition table too -

    esptool.py --chip esp32 -p PORT -b 460800 write_flash \
        --flash_mode dio --flash_freq 40m --flash_size 16MB \
        0x1000 bootloader.bin 0x8000 partitions.bin \
        0xE000 boot_app0.bin 0x10000 firmware.bin

This procedure is derived from the build configuration: the ESP32 offsets
of the bootloader (0x1000) and the partition table (0x8000),
`partitions/pro_16MB.csv` (otadata 0xE000, app0 0x10000), and the flash
mode, frequency and size the build writes into `bootloader.bin` and
PlatformIO's own upload command passes. The bootloader of this build has
the rollback the firmware's update validation relies on
(`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`) - use this one, not another.
(esptool 5 spells the command `esptool write-flash --flash-mode ...`; the
old spelling still works.)

Data on a used board: writing these files erases nothing else - the
settings (NVS) and the message storage (LittleFS) stay. A partition table
with other offsets than `partitions/pro_16MB.csv` would lose them; do not
erase the whole flash as a routine step.

Then follow the quick start of the user guide (on a blank board the
storage is formatted from the web interface, then the admin password is
set).

## Building from source

The firmware is built with PlatformIO and the pioarduino platform
55.03.312-1 (Arduino core 3.3.12 / ESP-IDF 5.5.5). The framework libraries
are **rebuilt** from ESP-IDF with this project's mbedTLS profile
(`custom_sdkconfig` in `platformio.ini`, pioarduino's hybrid compile: the
memory the HTTPS webhook and SMTP TLS need, design 5.9; without PPP, IPv4
NAPT and Bluetooth, which the firmware never uses). Everything the build
would otherwise take from the network at build time is pinned:

- the PlatformIO core is the project's own: `core_dir = .pio-core`
  (git-ignored). The library build rewrites the framework library package
  of the core it runs in, so it must never share one with other projects;
- `scripts/pin_build.py` (a pre-script) pins the platform's Python
  environment to `pioarduino==6.2.0` (PyPI serves 6.2.0.post1, which the
  platform's own version check rejects) and copies
  `scripts/idf/dependencies.lock` (the exact ESP-IDF component versions of
  the official 3.3.12 libraries) into place for the component manager;
- `scripts/check_wraps.py` fails the build unless joltwallet/littlefs is
  1.22.3 (the LittleFS wrap in `src/Network/DriverConfig.cpp` mirrors that
  version's configuration) and every linker wrap is linked.

Prerequisites (Linux): Python 3, git, and the **pioarduino** fork of
PlatformIO Core 6.2.0 (the platform requires PlatformIO 6.2.0 or newer;
stock PlatformIO Core 6.1 refuses it), e.g. in its own virtual environment:

    python3 -m venv ~/.pioarduino
    ~/.pioarduino/bin/pip install pioarduino==6.2.0
    export PATH="$HOME/.pioarduino/bin:$PATH"     # provides `pio`

The tools in `tools/` need `cryptography` (release tools, `tls_lab.py`),
`pyserial` (`soak.py rts-sweep`, `at-bridge/atd.py`) and `PyYAML`
(`api_test.py openapi`): `pip install cryptography pyserial pyyaml`.

Steps:

    git clone https://github.com/Pajenicko/SMS-Gateway.git && cd SMS-Gateway
    pio run -e pro          # first run: downloads + library build, see below
    pio test -e native      # host unit tests (ASan / UBSan when available)

Build from a git clone: the build takes its time stamp from the checked-out
commit (or `SOURCE_DATE_EPOCH`), and the ESP-IDF build reads the commit
for the version descriptor; a source tree without `.git` (or a repository
without a commit) is not supported.

The firmware is `.pio/build/pro/firmware.bin`. Cost of the first build
from an empty `.pio-core` (a 4-core PC): about 800 MB downloaded (the
platform, the Arduino core and its libraries, ESP-IDF 5.5.5, the
toolchain, cmake / ninja, the IDF Python packages and components), 7.0 GB
on disk, 9-11 minutes. Later builds reuse the libraries (~1 min); a
changed `custom_sdkconfig` line rebuilds them (~7 min).

### Reproducible builds and the release archive

The image does not depend on the build path or time: the debug
information carries no absolute path (`-ffile-prefix-map`,
`CONFIG_APP_REPRODUCIBLE_BUILD`), the IDF project name is fixed and the
build time is `SOURCE_DATE_EPOCH` (the commit time; outside a git checkout
the build refuses to guess it). Two clean clones in different directories
give a byte-identical image (`docs/testing.md`).

For a release, archive the whole built tree, so the same toolchain, IDF,
components and libraries rebuild the image without the network: after
`pio run -e pro` in the release checkout,

    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
    tar -C .. --exclude=SMS-Gateway/.pio/build --exclude=SMS-Gateway/.git \
        -czf sms-gateway-build-<version>.tar.gz SMS-Gateway

(the sources, `.pio-core` with the rebuilt libraries, `.pio/libdeps`,
`managed_components/`, the generated `sdkconfig.defaults` / `sdkconfig.pro`
/ `CMakeLists.txt` and the component lock). Record `SOURCE_DATE_EPOCH` and
the image's SHA-256 next to it (the archive is ~2.5 GB). To rebuild
offline: unpack it **at the same path** (the platform's Python environment
in `.pio-core/penv` is bound to its path; elsewhere it is set up again,
which needs the network), then `SOURCE_DATE_EPOCH=<recorded> pio run -e
pro`.

Other checks: `python3 -m unittest tools/release/test_release_tools.py`
(the signing tools).

## Firmware signing

Release images carry a signature block (`src/Security/SigBlock.h`, ECDSA
P-256) made by `tools/release/sms_sign.py` with the maintainers' release
key; the firmware holds the public key in `src/Security/ReleaseKeys.h`
(key id `4eba3cf7`; the private key never enters a repository). The
running firmware decides what it installs:

- an image signed with a key of its `ReleaseKeys.h` table installs at once
  (an older version only with the admin's confirmation);
- an unsigned image of this firmware, or one signed with a key the running
  firmware does not know, installs only after the admin confirms it on the
  Firmware page (within 10 minutes, in the session that uploaded it) -
  and is refused while **Signed images only** is on;
- anything else (another product's image, a damaged signature block, a bad
  signature) is refused.

**Your own builds.** An image you build yourself is unsigned: install it
with the admin's confirmation ("Signed images only" off). To sign your
builds, create your own key with `tools/release/sms_keygen.py`, put the
printed slot into `src/Security/ReleaseKeys.h` and sign with
`sms_sign.py sign` - the tool signs only with a key of that table (and
`--test-image` only with a key that is not in it). The table has two
slots, and the firmware accepts an image signed with the key of either
filled slot: slot 0 is the official release key, slot 1 its rotation slot
(empty in 1.0.0). Put your key into slot 1 and keep slot 0 if your builds
should still accept the official releases (an official release signed
with a later, rotated key then arrives as "unknown key" and needs the
confirmation); replace slot 0 if they should not. The first image
carrying your key still installs as "unknown key" (the running firmware
does not know it yet) and needs the confirmation; later images signed
with your key install as verified.

## Development builds

The `SMSGW_BENCH_*` build flags are for development and testing only -
never release such a build (it says "BENCH BUILD" in its log and pages):

- `-DSMSGW_BENCH_KEY` trusts one extra throwaway signing key from the
  git-ignored `src/Update/BenchKey.local.h`
  (`static constexpr ReleaseKeys::Key BENCH_KEY = {...};`, slot text from
  `sms_keygen.py`); images for it are signed with
  `sms_sign.py sign --test-image`.
- `-DSMSGW_BENCH_TESTS` adds the test endpoints the tools in `tools/` use
  (login required): synthetic received messages (`POST /diag/bench/inject`),
  store control and fault injection (`POST /diag/bench/store`: hold /
  release the sending, low-memory hog, restart at a named point of a
  multi-file sequence, simulated part results, small quotas, the store's
  own invariant check, ...), modem control (`POST /diag/bench/modem`:
  supply cut, reboot, scans, one raw AT command, a held `AT+CMGS` window),
  an Ethernet PHY reset with optional driver start failures
  (`POST /diag/bench/eth`), the LittleFS write cost test (`/diag/fstest`)
  and `POST /api/v1/bench/sending` (admin scope: hold / release the real
  sending). A bench build starts with the real sending held, and sends
  only to the numbers of `SMSGW_BENCH_ALLOW` (comma separated, in the
  git-ignored `src/Web/BenchAllow.local.h`) and to the unallocated
  `+999123456789`; without that file it sends nothing at all.

Build one with e.g. `PLATFORMIO_BUILD_FLAGS="-DSMSGW_BENCH_TESTS" pio run -e pro`.

## Modem and message store

The modem task (`src/Modem/ModemTask.h`) powers the A7682E on 20 s after
boot ("Modem enabled" on the Network page, on by default), reads the
modem's message storage (ME every 60 s and on +CMTI / +CDSI, the SIM every
10 min) and decodes every PDU (`src/Sms/Pdu.h`). Every record goes to the
StoreTask (`src/Store/StoreTask.h`), which stores it durably in LittleFS
(`src/Store/MessageStore.h`, design section 4) and acknowledges it; the
modem task deletes it from the modem only after a later complete list
showed it unchanged. Status reports update the sent message they belong
to. Outgoing messages wait in the outbox (`ob/<id>` + the state log) and
are sent one part at a time; "sending" is written down before AT+CMGS, so
a restart during a send makes the part "unknown", never a duplicate.
State and counters: Status page, `GET /diag/modem`, `GET /diag/store`
(admin session).

## REST API

`/api/v1` (`docs/api.md`, `docs/openapi.yaml`): send (`POST /sms`, 202
only after the message is stored, idempotent with `Idempotency-Key`),
cancel, the sent log, one message with its parts, the queue, the inbox
with acknowledgements, status and health. Keys (at most 4, scopes send /
read / admin, the token shown once) and the cost protection (allowed
prefixes, premium / short number exceptions, hourly / daily part limits,
global and per key) are set in the admin interface and kept in `/api.bin`
on the LittleFS partition. HTTP only: run it in an isolated network or
behind a TLS reverse proxy. The API is never served on the WiFi access
point.

## Webhook and e-mail notifications

The **Notifications** page sets a webhook (`https://` verified against the
certificate bundle, an uploaded CA or a certificate fingerprint - or
explicitly insecure; or plain `http://` in an isolated network; optional
extra headers such as `Authorization`) and e-mail notifications (STARTTLS,
SMTPS or plain SMTP to an internal relay, optional AUTH - over plain SMTP
only with an explicit setting). The verified TLS modes wait for a valid
clock (NTP). Events: received messages, status changes of sent messages,
system alarms; signed with HMAC-SHA256, delivered at least once from a
queue that survives restarts (`docs/api.md`, "Webhook", "E-mail
notifications"). The settings are kept in `/notify.bin` on the LittleFS
partition.

## Admin web interface

HTTP on port 80 (same deployment rule as the API: an isolated network or a
TLS reverse proxy), one admin password, sessions in an HttpOnly,
SameSite=Strict cookie. Pages: **Status** (alarms first, with what they
mean and where they are dealt with), **Messages**, **Send test SMS**
(through the API's own path), **API keys**, **Cost protection**,
**Notifications**, **Network** (Ethernet, WiFi, LTE), **System**,
**Firmware**, **Logs**. Every text that comes from a message is escaped
(bidi controls shown as `[U+202E]`, not applied). Every form that changes
something carries the session's form token (CSRF); a request from another
site's page is refused. Behind a reverse proxy keep the `Host` header (the
forms are refused when `Origin` and `Host` differ). New connections are
limited to 40 a second (30 from one address; the excess is reset at once).

## Serial console (115200 Bd)

- `reset-password` - clears the web admin password (log in with an empty
  password and set a new one)
- `reset-network` - Ethernet back to DHCP, WiFi off, restart

## Access point

- No admin password yet: an open setup access point `SMS-GW-XXXXXX` after
  about 10 s without an Ethernet link and without a connected WiFi
  station.
- Admin password set: no access point, unless "Recovery access point after
  boot" is switched on (System page, default off): then a WPA2 network for
  5 minutes after every start (longer while a device is connected, at most
  30 minutes) with a random passphrase shown on the System page.
- Address 10.217.88.1/24. The REST API is never served to access point
  clients; the captive DNS answers access point clients only.
- The LAN must not use 10.217.88.0/24: it is reserved for the access point,
  and the API refuses every client from it.

## Reporting a security issue

Please do not open a public issue for a vulnerability; see
[`SECURITY.md`](SECURITY.md).
