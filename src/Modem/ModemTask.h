/**
 * SMS Gateway Pro
 *
 * ModemTask - the A7682E on UART2 (design 2 and 3, measured in M0): one
 * FreeRTOS task (core 1) owns the UART and runs everything the modem does.
 * Fixed buffers only, no String building in the task.
 *
 * UART: the ESP-IDF driver on UART2 (115200 8N1, no flow control, RX 17 /
 * TX 5) with a 2 kB RX ring buffer and its event queue read by this task
 * (FIFO overflow / ring buffer full / frame errors are seen in the stream
 * where they happened; no extra event task as Arduino's onReceiveError()
 * would create). The RX FIFO interrupt fires at 32 bytes instead of the
 * core's 120 (at 115200 Bd 96 bytes = 8.3 ms of headroom for interrupt
 * latency instead of 0.7 ms).
 *
 * AT engine: one command at a time; nothing is sent while a command waits
 * for its final result or the CMGS prompt (M0: early text becomes PDU
 * content). Lines are classified by Modem/AtParse.h: URCs are handled at
 * any time (M0: +CDSI between "> " and the CMGS result), final results are
 * OK / ERROR / +CME ERROR / +CMS ERROR (AT+CMEE=1, numeric).
 *
 * States (design 3.1 + M0):
 * - Disabled (setting "Modem enabled" off), Blocked (SIM PIN refused /
 *   needed without a PIN / PUK: until the settings change);
 * - Off: powered down; power-on not before 20 s after the supply was cut
 *   (M0: a power-on within ~8 s of GPIO2 LOW does not boot; an ESP32 reset
 *   also cuts it - GPIO2 has a pull-down - so the first power-on waits 20 s
 *   from boot) and the backoff after repeated failures;
 * - Booting: GPIO2 HIGH, wait for *ATREADY (M0: ~4 s) or an answer to AT;
 * - Init: ATE0, CMEE=1 (again after SMS DONE), SIM / PIN (the reference's logic: the PIN is sent
 *   once, a refusal is kept in NVS and the PIN is never sent again until it
 *   is changed), SMS DONE (max 30 s), CMGF=0, CSMS=0, CPMS ME x3,
 *   CNMI=2,1,0,2,0, CSCA? (must not be empty), CTZU=1, the APN when set,
 *   COPS=3,0, ATI;
 * - Registering: CEREG? / CREG? until 1 or 5;
 * - Ready: first the SIM scan and the ME scan (design: a full drain before
 *   sending), then: AT+CMEE=1 every 30 s as the health probe (3 failures
 *   -> power cycle; it also keeps the numeric error format, which the
 *   modem's start-up reverts once), CSQ / CEREG /
 *   CREG every 60 s, CPMS? + CMGL=4 in ME every 60 s and on +CMTI / +CDSI
 *   (hints; debounced), the SIM every 10 min, COPS? every 10 min, CCLK
 *   until the clock is set (when NTP has not set it);
 * - power cycle: AT+CPOF, POWERD DOWN (M0 ~2.5 s, max 5 s), UART closed,
 *   GPIO2 LOW, pins 17 / 5 inputs, 20 s off, then the backoff.
 * - *ATREADY in Ready = an unexpected modem reboot: init again. RING /
 *   +CLIP: AT+CHUP, the caller logged masked. AT+CNUM is never used (M0:
 *   blocks the UART for 60 s).
 *
 * Scans: CMGL=4 (all records) finds the records; nothing is handed over
 * from the list itself. A record not seen before (or whose PDU did not
 * validate: hex, the announced length, every length field) is read again
 * with CMGR and handed to the sink only when that answer ended with OK on
 * a clean stream (no UART error); a PDU bad in both is counted and
 * skipped. Each record goes to the sink once (Modem/InboundSink.h,
 * Modem/SeenTable.h, delivered outside the flash permit); nothing is
 * deleted in M2. Before every list the storage is checked with CPMS?. The
 * SIM is scanned by switching all three CPMS storages to SM and back (M0:
 * mixed CPMS is not supported); a record is deleted only after an ack AND
 * a later complete list of its storage that showed it unchanged.
 *
 * Flash permit (Hardware/FlashPermit.h): the task holds it only around the
 * commands with long answers (CMGL, CMGR, CPMS?, COPS?, CSCA?, ATI), never
 * while it waits for CMGS or for the sink. After any write section of
 * another task it resynchronises: drains the UART events, drops a partial
 * line when an overflow happened, counts it. In quiesce mode (firmware
 * upload) no CMGS and no scans start; they continue afterwards.
 *
 * Sending (internal API for M3 / M4, plus a bench trigger): one part at a
 * time: AT+CMGS=<len>, the prompt within 5 s (else ESC), PDU + Ctrl-Z, the
 * final result within 120 s. Only the final OK means sent (M0: +CMGS: <mr>
 * also comes before an error); errors are classified by Sms/CmsClass.h. A
 * timeout: ESC (never Ctrl-Z), an AT probe, a power cycle when the modem is
 * dead, the part is ambiguous. The decision is Sms/CmgsResult.h: sent only
 * with +CMGS: <mr> and OK; no prompt -> ESC, drain, AT probe, not sent only
 * when the modem surely left the prompt. After any command timeout the
 * task resynchronises (drain until the line is quiet, AT until OK) before
 * the next command, so a late answer is never taken for the next one's.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>
#include <atomic>
#include <memory>

#include "../Data/Logging.h"
#include "../Sms/CmsClass.h"
#include "../Sms/PduSubmit.h"
#include "../Storage/ConfigManager.h"
#include "InboundSink.h"

namespace Modem
{
enum class State : uint8_t
{
    Disabled,
    Blocked,
    Off,
    Booting,
    Init,
    Registering,
    Ready,
    PowerCycle,
};

const char *stateName(State s);

enum class TimeSource : uint8_t
{
    None,
    Ntp,
    Network, // set from AT+CCLK (NITZ)
};

struct Status
{
    State state = State::Off;
    uint32_t stateSinceMs = 0;
    char lastError[72] = "";
    char sim[24] = "";       // "ready", "PIN required", ...
    int regStat = -1;        // CEREG / CREG stat (-1 = unknown)
    char op[24] = "";        // operator name
    int csq = 99;            // 0..31, 99 unknown
    int dbm = 0;             // 0 = unknown
    int meUsed = -1, meTotal = -1, smUsed = -1, smTotal = -1;
    bool smscOk = false;     // AT+CSCA? answered with a number
    bool smscKnown = false;  // ... and it was read at all (an unreadable one raises no alarm)
    char model[32] = "";
    char revision[48] = "";
    char damaged[48] = "";   // a record the modem keeps listing malformed ("ME 5"), "" = none
    TimeSource timeSource = TimeSource::None;
    bool sendReady = false;  // registered, initial drain done, not quiesced
    bool quiesced = false;
};

struct Counters
{
    uint32_t commands = 0;
    uint32_t timeouts = 0;
    uint32_t urcs = 0;
    uint32_t smsUrcs = 0;       // +CMTI / +CMT (a received message announced; M7 guided cuts)
    uint32_t parseErrors = 0;   // lines too long / unexpected answers
    uint32_t uartFifoOverflows = 0;
    uint32_t uartBufferFull = 0;
    uint32_t uartFrameErrors = 0;
    uint32_t resyncs = 0;       // writer sections closed since the last check
    uint32_t resyncDrops = 0;   // partial lines dropped after a UART error
    uint32_t uartEventQueueFull = 0; // the driver's event queue was full (an error event may be lost: dirty)
    uint32_t timeoutResyncs = 0; // resynchronisations after a command timeout
    uint32_t storageMismatch = 0; // CPMS? named another storage than expected (scan skipped)
    uint32_t powerCycles = 0;
    uint32_t unexpectedReboots = 0;
    uint32_t permitWaits = 0;   // the modem task had to wait for the permit
    uint32_t permitTimeouts = 0; // ... and gave up (command postponed)
    uint32_t permitLongestHoldMs = 0;
    uint32_t scansMe = 0, scansSm = 0;
    uint32_t lastScanMs = 0;    // duration of the last CMGL
    uint32_t longestScanMs = 0;
    uint32_t lastScanRecords = 0;
    uint32_t pdusDecoded = 0;
    uint32_t malformedRecords = 0; // entries listed malformed in 3 clean lists (excluded, kept)
    uint32_t pdusFailed = 0;    // still bad after the re-read
    uint32_t pdusReread = 0;    // CMGR reads (every new record is read again before it is handed over)
    uint32_t sinkRefused = 0;
    uint32_t delivered = 0;     // records handed to the sink
    uint32_t deleted = 0;
    uint32_t seenEvicted = 0;
    uint32_t callsRejected = 0;
    uint32_t cmgsSent = 0, cmgsNotSent = 0, cmgsAmbiguous = 0;
    int lastCmsError = -1;
    uint32_t lastCmsAtMs = 0;
    uint32_t rxHighWater = 0;   // most bytes waiting in the RX ring buffer
    uint32_t stackFree = 0;     // the task's stack never used (bytes)
};

// One message to send: the parts in order, stopped at the first part that
// is not sent. The StoreTask hands one part at a time (design 3.5: the
// part's "sending" is persisted before it)
struct SendJob
{
    size_t count = 0;
    PduSubmit::Part parts[PduSubmit::MAX_PARTS];
    struct Outcome
    {
        bool attempted = false;
        CmsClass::Result result = CmsClass::Result::NotSentRetry;
        int mr = -1;
        int cms = -1;           // +CMS ERROR code (-1 none / not numeric)
        int cme = -1;           // +CME ERROR code (-1 none)
        bool beforePrompt = false; // refused before the PDU went out
        uint32_t promptMs = 0;  // AT+CMGS -> "> "
        uint32_t resultMs = 0;  // Ctrl-Z -> final result
        char note[40] = "";
    } outcome[PduSubmit::MAX_PARTS];
    std::atomic<bool> done{false};
    char error[64] = ""; // the job did not run (not ready, ...)
    TaskHandle_t notify = nullptr; // notified (xTaskNotifyGive) when done
};

// setup(): creates the task (it powers the modem on when enabled)
void begin(ConfigManager &config, Logger &logger);

// Any task: copies
Status status();
Counters counters();

// The LTE settings were saved (loop task): applied by the task
void settingsChanged();

// The admin saved a SIM PIN (even the same one): a PIN refused before, or
// whose answer was lost, may be tried once more (loop task)
void pinSaved();

// The sink for inbound records (set before begin(); nullptr = records are
// decoded and counted only)
void setSink(InboundSink *sink);

// The sink stored a record durably: the modem task may delete it.
// false = the ack queue is full (try again shortly)
bool ack(Storage storage, uint16_t index, uint32_t hash);

// Queue a send job (any task). false = another job runs (error says why);
// the job's done flag is set when it finished or was refused by the task
bool send(const std::shared_ptr<SendJob> &job, const char **error);

// A planned restart (loop task: web UI, OTA, heap watch): no new modem
// work, wait for the operation in progress (at least the worst CMGS path,
// ~2.5 min), then power the modem down cleanly (AT+CPOF). Feeds the task
// watchdog while it waits. true = the modem is idle / off
bool prepareRestart(uint32_t timeoutMs);

// The task's stack never used (bytes), for /diag/heap
uint32_t stackFree();

// The system clock was set from the network time (AT+CCLK)
bool networkTimeSet();

// Where the current AT+CMGS is (M7 soak: the guided power cuts wait for
// it): Idle, Prompt (AT+CMGS sent, waiting for "> "), Pdu (the PDU and
// Ctrl-Z written, waiting for the result), and on the bench the two held
// windows (HoldPrompt: at the prompt, nothing written yet; HoldResult: the
// result is in, not yet handed to the store). sinceMs = millis() of entry
enum class CmgsPhase : uint8_t
{
    Idle,
    Prompt,
    HoldPrompt,
    Pdu,
    HoldResult,
};
CmgsPhase cmgsPhase(uint32_t &sinceMs, uint32_t &partsStarted);
const char *cmgsPhaseName(CmgsPhase p);

#if defined(SMSGW_BENCH_TESTS)
// Bench only: cut the modem supply without AT+CPOF (a dead modem), or ask
// the modem to reboot itself (AT+CFUN=1,1: an unexpected reboot)
void benchCutPower();
void benchRebootModem();
// Scan ME and the SIM now; the next `unpermitted` lists run without the
// flash permit (a negative control for the UART overflow detection)
void benchScan(int unpermitted);
// Run one raw AT command (answers go to the log). Never AT+CNUM (M0)
void benchCommand(const char *cmd);
// M7 soak: hold the NEXT part's AT+CMGS for promptS seconds at the prompt
// (nothing written yet) and / or resultS seconds after its result (before
// the store learns it), so a power cut by hand lands inside the send. One
// shot; a supply cut (benchCutPower) during the prompt hold happens at once
void benchHoldCmgs(uint32_t promptS, uint32_t resultS);
#endif
} // namespace Modem
