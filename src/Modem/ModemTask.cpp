/**
 * SMS Gateway Pro
 *
 * ModemTask - see ModemTask.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "ModemTask.h"

#include <driver/gpio.h>
#include <driver/uart.h>
#include <esp_heap_caps.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <mutex>
#include <strings.h>
#include <sys/time.h>

#include "../Hardware/FlashPermit.h"
#include "../Hardware/Hold.h"
#include "../Network/Uplink.h"
#include "../Sms/Numbers.h"
#include "../Sms/StatusReport.h"
#include "../config.h"
#include "../Sms/CmgsResult.h"
#include "AtParse.h"
#include "LineAssembler.h"
#include "ListPairer.h"
#include "MalformedTracker.h"
#include "PinPolicy.h"
#include "SeenTable.h"

namespace Modem
{
namespace
{
// --- UART -----------------------------------------------------------------------------------
constexpr uart_port_t PORT = UART_NUM_2;
constexpr int BAUD = 115200;
// RX ring buffer: ~175 ms of a CMGL burst at 115200 Bd (11.5 kB/s) while
// the task is held up by higher-priority tasks. The task reads as the
// bytes come: M2 bench, 4 kB ring, the most bytes ever waiting were 191
// (scans, sends), 39 during scans with 40 parallel page requests; the
// high-water mark is in /diag/modem (rxHighWater)
constexpr int RX_RING = 2048;
constexpr int RX_FULL_THRESHOLD = 32;
// The driver queues a data event per FIFO interrupt besides the errors; a
// full queue drops events (an overflow event could be lost): 64 entries,
// and a full queue counts as an error (pollEvents)
constexpr int EVENT_QUEUE = 64;

// --- task -----------------------------------------------------------------------------------
// Measured (M2): at most 2,932 B used of 4 kB (start-up
// drain with 12 records, forced reboot, dead modem, flash-window tests;
// the send path used 2,580 B earlier) - >= 768 B headroom kept. The
// candidate list of a scan is static: a temporary of it on the stack cost
// 400 B (measured with -fstack-usage)
constexpr uint32_t TASK_STACK = 4096;
constexpr UBaseType_t TASK_PRIORITY = 5; // above loop (1), below async_tcp (10) and lwIP
constexpr BaseType_t TASK_CORE = 1;

// --- timing (modem measurements, docs/design.md 3) -----------------------------------------
constexpr uint32_t OFF_MIN_MS = 20000;        // supply off at least this long (M0: < 8 s does not boot)
constexpr uint32_t BOOT_PROBE_AFTER_MS = 6000; // *ATREADY came after ~4 s; probe AT after 6 s
constexpr uint32_t BOOT_TIMEOUT_MS = 30000;
constexpr uint32_t SMS_DONE_MAX_MS = 30000;   // M0: SMS DONE ~7 s after power-on
constexpr uint32_t POWER_DOWN_MAX_MS = 5000;  // M0: POWERD DOWN ~2.5 s after AT+CPOF
constexpr uint32_t HEALTH_MS = 30000;
constexpr uint32_t HEALTH_RETRY_MS = 5000;    // after a failed probe
constexpr uint8_t HEALTH_FAILS = 3;
constexpr uint32_t SIGNAL_MS = 60000;
constexpr uint32_t ME_SCAN_MS = 60000;
constexpr uint32_t SM_SCAN_MS = 600000;
constexpr uint32_t COPS_MS = 600000;
constexpr uint32_t CCLK_MS = 30000;
constexpr uint32_t HINT_SETTLE_MS = 1500;     // M0: 6 x +CMTI within 6 s: scan once the burst settles
constexpr uint32_t HINT_MAX_DELAY_MS = 6000;
constexpr uint32_t REG_POLL_MS = 5000;
constexpr uint32_t REG_GIVE_UP_MS = 15 * 60000;
constexpr uint32_t PERMIT_WAIT_MS = 5000;     // a writer holds it at most ~2.4 s (M1 measurement)
constexpr uint32_t CMD_MS = 5000;
constexpr uint32_t LIST_MS = 30000;           // a full ME: 180 x ~360 B = ~65 kB = ~6 s
constexpr uint32_t PROMPT_MS = 5000;
constexpr uint32_t CMGS_MS = 120000;
constexpr uint32_t BACKOFF_BASE_MS = 30000;   // extra off time after repeated failures: 30 s, 60 s, ...
constexpr uint32_t BACKOFF_MAX_MS = 600000;
constexpr uint32_t QUIET_MS = 300;            // resync: the line is quiet this long
constexpr uint32_t RESYNC_MAX_MS = 3000;      // ... at most (after an ESC of the send path)
// A resync after a command timeout drains until the line is really quiet:
// a timed-out CMGL of a full ME streams for ~6 s, a late answer to it must
// never be taken for the OK of the AT probe. The cap is above the longest
// list (LIST_MS 30 s); without silence there is no probe (the command fails,
// the health check takes over)
constexpr uint32_t RESYNC_DRAIN_MAX_MS = 35000;
constexpr uint32_t RESTORE_RETRY_MS = 5000;   // CPMS back to ME failed: retry this often
constexpr uint8_t RESTORE_FAILS = 5;          // ... then power cycle
constexpr uint32_t DRAIN_RETRY_MS = 10000;    // the first drain failed: retry this often
// The longest operation a planned restart may wait for, the CMGS path:
// a resync before it (drain up to 35 s, then 3 probes of 1 s, each followed
// by a drain that ends after 0.3 s of silence or at 35 s: up to ~143 s
// when the modem keeps streaming), prompt 5 s, ESC drain 3 s, result
// 120 s, ESC drain 3 s, 3 probes of 2 s with drains of up to 3 s (15 s):
// ~290 s, plus a margin. Normally a part takes ~1 s (M0)
constexpr uint32_t WORST_OP_MS = 300000;
constexpr uint32_t RESCAN_HOLD_MS = 10000;    // records still wait after a scan: next list not before this
// Records read with CMGR after one list: all of a full storage (ME 180 +
// SM 15), so a backlog is read without listing again; each read takes and
// releases the permit (writers wait ~60 ms at most per read)
constexpr size_t CANDIDATES_MAX = SeenTable::CAPACITY;
// Country code for normalising national numbers in status reports (CZ)
constexpr const char *COUNTRY_CODE = "420";
constexpr size_t NATIONAL_DIGITS = 9;

Logger *log_ = nullptr;
ConfigManager *cfg_ = nullptr;
InboundSink *sink_ = nullptr;
TaskHandle_t task_ = nullptr;
QueueHandle_t uartQueue_ = nullptr;
QueueHandle_t ackQueue_ = nullptr;
bool uartOpen_ = false;

portMUX_TYPE mux_ = portMUX_INITIALIZER_UNLOCKED; // st_ (strings) and the counters copy
Status st_;
Counters ct_;
State state_ = State::Off; // task only (st_.state is the copy)

std::atomic<bool> settingsDirty_{false};
std::atomic<bool> stopping_{false};
std::atomic<bool> stopped_{false};
std::atomic<bool> networkTime_{false};
#if defined(SMSGW_BENCH_TESTS)
std::atomic<bool> benchCut_{false};
std::atomic<bool> benchReboot_{false};
std::atomic<bool> benchScan_{false};
std::mutex benchAtMtx_;
char benchAt_[64] = ""; // a raw command to run (benchAtMtx_)
std::atomic<int> benchUnpermitted_{0}; // scans left that run without the permit (negative control)
std::atomic<uint32_t> benchHoldPromptS_{0}, benchHoldResultS_{0}; // the next CMGS only (M7)
#endif
std::atomic<uint8_t> cmgsPhase_{0};      // CmgsPhase (M7 soak diagnostics)
std::atomic<uint32_t> cmgsPhaseSince_{0};
std::atomic<uint32_t> cmgsParts_{0};     // parts that reached AT+CMGS since boot

std::mutex jobMtx_;
std::shared_ptr<SendJob> job_; // waiting to run (jobMtx_)
std::atomic<bool> jobRunning_{false};

struct AckItem
{
    uint8_t storage;
    uint16_t index;
    uint32_t hash;
};

// Settings copies (task)
bool enabled_ = true;
char pin_[ConfigCodec::PIN_LEN] = "";
char apn_[ConfigCodec::APN_LEN] = "";

// --- line reader (task) ---------------------------------------------------------------------
LineAssembler asm_;
bool dirty_ = false;       // a UART error since the command started
bool needResync_ = false;  // a command timed out: resynchronise before the next one
char finalText_[72] = "";  // the last error result line (verbose texts kept for decisions)
uint8_t chunk_[128];
size_t chunkPos_ = 0, chunkLen_ = 0;
uint32_t lastClosed_ = 0;  // FlashPermit::writeSectionsClosed() seen last

// --- modem state (task) ---------------------------------------------------------------------
uint32_t poweredAt_ = 0;   // power-on / reboot seen
uint32_t offSince_ = 0;
Hold offHold_; // the supply stays off (started in begin(): 20 s after boot, a reset cut it)
uint32_t failStreak_ = 0;
bool atReady_ = false, smsDone_ = false, powerDownSeen_ = false;
bool rebootSeen_ = false;  // *ATREADY while initialised
bool callPending_ = false;
uint32_t lastChup_ = 0;
bool smsFullLogged_ = false;
bool expectDirect_ = false; // +CMT / +CDS: the next line is its PDU
int directLen_ = -1;
bool pinSent_ = false;
bool pinRefused_ = false;  // the SIM refused the PIN or its answer was lost (also when NVS could not keep it)
bool pinLostPending_ = false; // the answer to the PIN was lost in a modem reboot (this boot): READY clears the flags
Hold rescanHold_[2]; // ME / SM: not listed again before (records still waited)
std::atomic<bool> pinSaved_{false}; // the admin saved a PIN (even the same): it may be tried again
MalformedTracker malformed_;
// +CMT / +CDS routed to the terminal: kept until no command (and no
// permit) is in progress, then handed over (the sink is never called under
// the permit, decoded_ / pduBuf_ of a running CMGR are not touched)
struct DirectPdu
{
    uint8_t pdu[Pdu::MAX_PDU];
    uint8_t len;
    int16_t announced;
};
DirectPdu direct_[2];
uint8_t directN_ = 0;
bool drained_ = false;     // the first SM + ME scan after init is done
bool inSm_ = false;        // CPMS may point to SM (set before the switch; cleared when ME is verified)
uint8_t restoreFails_ = 0;
uint32_t lastRestore_ = 0, lastDrainTry_ = 0;
bool identified_ = false;  // ATI read this power-on
uint32_t stateSince_ = 0;
uint32_t lastProbe_ = 0;
uint32_t lastHealth_ = 0, lastSignal_ = 0, lastMeScan_ = 0, lastSmScan_ = 0, lastCops_ = 0, lastCclk_ = 0,
         lastRegPoll_ = 0;
uint8_t healthFails_ = 0;
uint8_t timeoutsInRow_ = 0;
bool probeSoon_ = false; // a command timed out: probe with AT now, not in up to 30 s
bool hintMe_ = false, hintSm_ = false;
uint32_t hintFirst_ = 0, hintLast_ = 0;
uint32_t permitSince_ = 0;
uint32_t lastStackCheck_ = 0;

SeenTable seen_;
// Decoding buffers (task; static: not on the 4 kB stack)
uint8_t pduBuf_[Pdu::MAX_PDU];
Pdu::Decoded decoded_;
char cmd_[96]; // AT+CGDCONT=1,"IPV4V6","<63-char APN>" fits
char hex_[PduSubmit::MAX_HEX];

// --- status helpers -------------------------------------------------------------------------

template <class F> void withStatus(F f)
{
    portENTER_CRITICAL(&mux_);
    f(st_);
    portEXIT_CRITICAL(&mux_);
}

void copyText(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
    {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void setError(const char *text)
{
    withStatus([text](Status &s) { copyText(s.lastError, sizeof(s.lastError), text); });
}

void setSim(const char *text)
{
    withStatus([text](Status &s) { copyText(s.sim, sizeof(s.sim), text); });
}

void setState(State s)
{
    if (s == state_)
    {
        return;
    }
    state_ = s;
    stateSince_ = millis();
    const uint32_t since = stateSince_;
    withStatus([s, since](Status &x) {
        x.state = s;
        x.stateSinceMs = since;
        if (s != State::Ready)
        {
            x.sendReady = false;
        }
    });
    log_->logf(LogLevel::INFO, "Modem: %s", stateName(s));
}

// --- UART -----------------------------------------------------------------------------------

const char *curLine()
{
    return asm_.line();
}

// A UART error: the command in progress is not trusted, the partial line
// is dropped at once (Modem/LineAssembler.h)
void uartError()
{
    dirty_ = true;
    asm_.dropPartial();
}

void pollEvents()
{
    if (!uartQueue_)
    {
        return;
    }
    if (uxQueueSpacesAvailable(uartQueue_) == 0)
    {
        // The ISR drops events while the queue is full: an overflow may have gone unseen
        ct_.uartEventQueueFull++;
        uartError();
    }
    uart_event_t ev;
    while (xQueueReceive(uartQueue_, &ev, 0) == pdTRUE)
    {
        switch (ev.type)
        {
        case UART_FIFO_OVF:
            ct_.uartFifoOverflows++;
            uartError();
            break;
        case UART_BUFFER_FULL:
            ct_.uartBufferFull++;
            uartError();
            break;
        case UART_FRAME_ERR:
        case UART_PARITY_ERR:
            ct_.uartFrameErrors++;
            uartError();
            break;
        default:
            break;
        }
    }
}

bool nextByte(uint8_t &b, uint32_t waitMs)
{
    if (chunkPos_ < chunkLen_)
    {
        b = chunk_[chunkPos_++];
        return true;
    }
    if (!uartOpen_)
    {
        vTaskDelay(pdMS_TO_TICKS(waitMs ? waitMs : 1));
        return false;
    }
    pollEvents();
    size_t avail = 0;
    uart_get_buffered_data_len(PORT, &avail);
    if (avail > ct_.rxHighWater)
    {
        ct_.rxHighWater = avail;
    }
    const size_t want = avail ? (avail < sizeof(chunk_) ? avail : sizeof(chunk_)) : 1;
    const TickType_t ticks = avail ? 0 : pdMS_TO_TICKS(waitMs ? waitMs : 1);
    const int n = uart_read_bytes(PORT, chunk_, want, ticks ? ticks : (avail ? 0 : 1));
    pollEvents();
    if (n <= 0)
    {
        return false;
    }
    chunkLen_ = (size_t)n;
    chunkPos_ = 0;
    b = chunk_[chunkPos_++];
    return true;
}

enum class Ev : uint8_t
{
    None,
    Line,
    Prompt,
};

// The next complete line (curLine(), no CR LF) or the prompt "> " (only
// reported when promptWanted: it has no line end), within timeoutMs
Ev readLine(uint32_t timeoutMs, bool promptWanted)
{
    const uint32_t start = millis();
    const uint32_t dropsBefore = asm_.dropped();
    while (true)
    {
        const uint32_t el = millis() - start;
        if (el >= timeoutMs)
        {
            ct_.resyncDrops += asm_.dropped() - dropsBefore;
            return Ev::None;
        }
        const uint32_t left = timeoutMs - el;
        uint8_t b;
        if (!nextByte(b, left < 20 ? left : 20))
        {
            continue;
        }
        const LineAssembler::Out o = asm_.feed(b, promptWanted);
        if (o != LineAssembler::Out::None)
        {
            ct_.resyncDrops += asm_.dropped() - dropsBefore;
            return o == LineAssembler::Out::Line ? Ev::Line : Ev::Prompt;
        }
    }
}

void writeText(const char *s)
{
    if (uartOpen_)
    {
        uart_write_bytes(PORT, s, strlen(s));
    }
}

void writeByte(uint8_t b)
{
    if (uartOpen_)
    {
        uart_write_bytes(PORT, (const char *)&b, 1);
    }
}

// --- URCs -----------------------------------------------------------------------------------

void hint(bool sm)
{
    const uint32_t now = millis();
    bool &h = sm ? hintSm_ : hintMe_;
    if (!hintMe_ && !hintSm_)
    {
        hintFirst_ = now;
    }
    h = true;
    hintLast_ = now;
}

void deliverRecord(Storage st, uint16_t index, uint8_t stat, const uint8_t *tpdu, size_t n, uint32_t hash);

// +CMT / +CDS routed to the terminal (class 0; not stored, cannot be read
// again): kept as octets, decoded and handed over by flushDirect() when no
// command runs
void handleDirectPdu(const char *hex, size_t len)
{
    size_t n = 0;
    if (dirty_ || directN_ >= sizeof(direct_) / sizeof(direct_[0]) ||
        !Pdu::fromHex(hex, len, direct_[directN_].pdu, Pdu::MAX_PDU, n))
    {
        ct_.pdusFailed++;
        log_->logf(LogLevel::WARNING, "Modem: routed PDU %s - lost",
                   dirty_                                                    ? "with a UART error"
                   : directN_ >= sizeof(direct_) / sizeof(direct_[0])         ? "while two others wait"
                                                                             : "not hex");
        return;
    }
    direct_[directN_].len = (uint8_t)n;
    direct_[directN_].announced = (int16_t)directLen_;
    directN_++;
}

// Task loop, no command and no permit in progress
__attribute__((noinline)) void flushDirect()
{
    for (uint8_t i = 0; i < directN_; i++)
    {
        const DirectPdu &d = direct_[i];
        Pdu::Address smsc;
        size_t off = 0;
        Pdu::Error e = Pdu::splitSmsc(d.pdu, d.len, d.announced, smsc, off);
        if (e == Pdu::Error::None)
        {
            memcpy(pduBuf_, d.pdu, d.len);
            decoded_.smsc = smsc;
            e = Pdu::decodeTpdu(pduBuf_ + off, d.len - off, decoded_, nullptr, 0);
        }
        if (e != Pdu::Error::None)
        {
            ct_.pdusFailed++;
            log_->logf(LogLevel::WARNING, "Modem: routed PDU not decodable (%s) - lost", Pdu::errorText(e));
            continue;
        }
        ct_.pdusDecoded++;
        deliverRecord(Storage::Direct, 0, 0, pduBuf_ + off, d.len - off, SeenTable::hashOf(pduBuf_ + off, d.len - off));
    }
    directN_ = 0;
}

void handleUrc(AtParse::Urc u)
{
    ct_.urcs++;
    const char *line = curLine();
    switch (u)
    {
    case AtParse::Urc::Cmti:
    case AtParse::Urc::Cdsi:
    {
        ct_.smsUrcs += u == AtParse::Urc::Cmti;
        char storage[4];
        int idx;
        if (AtParse::storedIndication(line, storage, idx))
        {
            hint(strcmp(storage, "SM") == 0);
        }
        else
        {
            ct_.parseErrors++;
        }
        break;
    }
    case AtParse::Urc::Cmt:
    case AtParse::Urc::Cds:
    {
        ct_.smsUrcs += u == AtParse::Urc::Cmt;
        const char *comma = strrchr(line, ',');
        const char *p = comma ? comma + 1 : strchr(line, ':') + 1;
        long v = strtol(p, nullptr, 10);
        directLen_ = v > 0 && v < 256 ? (int)v : -1;
        expectDirect_ = true;
        break;
    }
    case AtParse::Urc::Ring:
        callPending_ = true;
        break;
    case AtParse::Urc::Clip:
    {
        char number[32], masked[Numbers::MAX_TEXT];
        if (AtParse::clip(line, number, sizeof(number)) && millis() - lastChup_ > 10000)
        {
            Numbers::mask(number, masked, sizeof(masked));
            log_->logf(LogLevel::INFO, "Modem: incoming call from %s - rejected", number[0] ? masked : "(withheld)");
        }
        callPending_ = true;
        break;
    }
    case AtParse::Urc::AtReady:
        atReady_ = true;
        if (state_ == State::Init || state_ == State::Registering || state_ == State::Ready)
        {
            rebootSeen_ = true;
        }
        break;
    case AtParse::Urc::Cpin:
    {
        const AtParse::Sim s = AtParse::cpin(line);
        const char *text = line + 6; // after "+CPIN:"
        while (*text == ' ')
        {
            text++;
        }
        setSim(s == AtParse::Sim::Ready ? "ready" : s == AtParse::Sim::Pin ? "PIN required"
                                                 : s == AtParse::Sim::Puk ? "PUK required" : text);
        break;
    }
    case AtParse::Urc::SmsDone:
        smsDone_ = true;
        break;
    case AtParse::Urc::PowerDown:
        powerDownSeen_ = true;
        break;
    case AtParse::Urc::SmsFull:
        if (!smsFullLogged_)
        {
            smsFullLogged_ = true;
            log_->warning("Modem: message storage full (+SMS FULL)");
        }
        hint(false);
        break;
    default:
        break;
    }
}

// --- commands -------------------------------------------------------------------------------

enum class Fin : uint8_t
{
    Ok,
    Error,
    Cme,
    Cms,
    Timeout,
    Prompt,
    Reboot, // *ATREADY while waiting: the modem restarted, the command is lost
};

struct Res
{
    Fin fin;
    int code;
    bool dirty; // a UART error happened while it ran
};

using InfoFn = void (*)(const char *line, size_t len, void *ctx);

// Handles a line outside a command (URCs, a routed PDU); other lines are
// late or stray answers and are dropped
void handleStray()
{
    if (expectDirect_)
    {
        expectDirect_ = false;
        if (AtParse::isHexLine(curLine(), asm_.length()))
        {
            handleDirectPdu(curLine(), asm_.length());
            return;
        }
    }
    int code;
    AtParse::Urc u;
    if (AtParse::classify(curLine(), nullptr, code, u) == AtParse::Line::Urc)
    {
        handleUrc(u);
    }
}

// Waits for the final result (or the prompt), handling URCs on the way
Res waitFinal(uint32_t timeoutMs, const char *prefix, InfoFn fn, void *ctx, bool promptWanted)
{
    const uint32_t start = millis();
    while (true)
    {
        const uint32_t el = millis() - start;
        if (el >= timeoutMs)
        {
            ct_.timeouts++;
            if (timeoutsInRow_ < 255)
            {
                timeoutsInRow_++;
            }
            probeSoon_ = true;
            needResync_ = true; // a late answer must not end the next command
            return {Fin::Timeout, -1, dirty_};
        }
        const Ev e = readLine(timeoutMs - el, promptWanted);
        if (e == Ev::None)
        {
            continue;
        }
        timeoutsInRow_ = 0;
        if (e == Ev::Prompt)
        {
            return {Fin::Prompt, -1, dirty_};
        }
        if (expectDirect_)
        {
            expectDirect_ = false;
            if (AtParse::isHexLine(curLine(), asm_.length()))
            {
                handleDirectPdu(curLine(), asm_.length());
                continue;
            }
        }
        int code;
        AtParse::Urc u;
        const AtParse::Line kind = AtParse::classify(curLine(), prefix, code, u);
        if (kind == AtParse::Line::Error || kind == AtParse::Line::CmeError || kind == AtParse::Line::CmsError)
        {
            copyText(finalText_, sizeof(finalText_), curLine());
        }
        switch (kind)
        {
        case AtParse::Line::Ok:
            return {Fin::Ok, -1, dirty_};
        case AtParse::Line::Error:
            return {Fin::Error, -1, dirty_};
        case AtParse::Line::CmeError:
            return {Fin::Cme, code, dirty_};
        case AtParse::Line::CmsError:
            return {Fin::Cms, code, dirty_};
        case AtParse::Line::Prompt:
            if (promptWanted)
            {
                return {Fin::Prompt, -1, dirty_};
            }
            break;
        case AtParse::Line::Urc:
            handleUrc(u);
            if (rebootSeen_)
            {
                return {Fin::Reboot, -1, dirty_}; // the command died with the modem
            }
            break;
        case AtParse::Line::Info:
            if (fn)
            {
                fn(curLine(), asm_.length(), ctx);
            }
            break;
        default:
            break;
        }
    }
}

// Reads and handles lines until the line was quiet for quietMs (at most
// maxMs); never counts as a timeout. true = it went quiet
bool drainQuiet(uint32_t quietMs, uint32_t maxMs)
{
    const uint32_t start = millis();
    while (millis() - start < maxMs)
    {
        if (readLine(quietMs, false) != Ev::Line)
        {
            return true;
        }
        handleStray();
    }
    return false;
}

// After a command timeout: a late answer may still come. Drain until the
// line is quiet, then AT until OK, so the next command gets its own answer
bool resync()
{
    needResync_ = false;
    ct_.timeoutResyncs++;
    if (!drainQuiet(QUIET_MS, RESYNC_DRAIN_MAX_MS))
    {
        needResync_ = true; // still streaming: no probe into a late answer
        return false;
    }
    for (int i = 0; i < 3; i++)
    {
        dirty_ = false;
        writeText("AT\r");
        const Res r = waitFinal(1000, nullptr, nullptr, nullptr, false);
        needResync_ = false;
        if (r.fin == Fin::Ok)
        {
            return true;
        }
        if (r.fin == Fin::Reboot)
        {
            return false;
        }
        if (!drainQuiet(QUIET_MS, RESYNC_DRAIN_MAX_MS))
        {
            break;
        }
    }
    needResync_ = true;
    return false;
}

// One command; resynchronises first after a timeout of the previous one
Res command(const char *cmd, uint32_t timeoutMs = CMD_MS, const char *prefix = nullptr, InfoFn fn = nullptr,
            void *ctx = nullptr)
{
    if (needResync_ && !resync())
    {
        return {Fin::Timeout, -1, dirty_};
    }
    ct_.commands++;
    dirty_ = false;
    finalText_[0] = '\0';
    writeText(cmd);
    writeByte('\r');
    return waitFinal(timeoutMs, prefix, fn, ctx, false);
}

// Collects the first info line with the prefix into a buffer
struct Collect
{
    char *buf;
    size_t cap;
    const char *prefix;
    bool got;
};

void collectLine(const char *line, size_t, void *ctx)
{
    Collect &c = *(Collect *)ctx;
    if (!c.got && AtParse::startsWith(line, c.prefix))
    {
        copyText(c.buf, c.cap, line);
        c.got = true;
    }
}

Res query(const char *cmd, const char *prefix, char *out, size_t cap, uint32_t timeoutMs = CMD_MS)
{
    out[0] = '\0';
    Collect c{out, cap, prefix, false};
    Res r = command(cmd, timeoutMs, prefix, collectLine, &c);
    if (r.fin == Fin::Ok && !c.got)
    {
        r.fin = Fin::Error; // OK without the answer line
        ct_.parseErrors++;
    }
    return r;
}

bool takePermit()
{
    bool waited = false;
    if (!FlashPermit::acquireForModem(PERMIT_WAIT_MS, waited))
    {
        ct_.permitTimeouts++;
        return false;
    }
    if (waited)
    {
        ct_.permitWaits++;
    }
    permitSince_ = millis();
    return true;
}

void releasePermit()
{
    const uint32_t held = millis() - permitSince_;
    if (held > ct_.permitLongestHoldMs)
    {
        ct_.permitLongestHoldMs = held;
    }
    FlashPermit::releaseForModem();
}

// Waits up to ms for lines (URCs) when no command is pending
void idle(uint32_t ms)
{
    dirty_ = false; // errors from here on belong to the URCs read now
    const uint32_t start = millis();
    while (millis() - start < ms)
    {
        const uint32_t left = ms - (millis() - start);
        if (readLine(left, false) == Ev::Line)
        {
            handleStray();
        }
    }
}

// A writer section closed since the last look: drain the UART events (an
// error drops the partial line at once), count it
void resyncAfterWriters()
{
    const uint32_t closed = FlashPermit::writeSectionsClosed();
    if (closed == lastClosed_)
    {
        return;
    }
    lastClosed_ = closed;
    ct_.resyncs++;
    pollEvents();
}

// --- power ----------------------------------------------------------------------------------

void powerOn()
{
    uart_config_t c = {};
    c.baud_rate = BAUD;
    c.data_bits = UART_DATA_8_BITS;
    c.parity = UART_PARITY_DISABLE;
    c.stop_bits = UART_STOP_BITS_1;
    c.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
    c.source_clk = UART_SCLK_DEFAULT;
    // Order (hardware brief 4.3): supply off and pins inputs while off, the
    // UART up, then the supply on
    const size_t heapBefore = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    esp_err_t err = uart_driver_install(PORT, RX_RING, 0, EVENT_QUEUE, &uartQueue_, 0);
    if (err == ESP_OK)
    {
        err = uart_param_config(PORT, &c);
    }
    if (err == ESP_OK)
    {
        err = uart_set_pin(PORT, LTE_TX_PIN, LTE_RX_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    }
    if (err == ESP_OK)
    {
        uart_set_rx_full_threshold(PORT, RX_FULL_THRESHOLD);
        gpio_set_pull_mode((gpio_num_t)LTE_RX_PIN, GPIO_PULLUP_ONLY); // no noise before the modem drives it
    }
    if (err != ESP_OK)
    {
        if (uartQueue_)
        {
            uart_driver_delete(PORT);
            uartQueue_ = nullptr;
        }
        log_->logf(LogLevel::ERROR, "Modem: UART start failed (%s)", esp_err_to_name(err));
        setError("UART start failed");
        offHold_.start(millis(), 60000);
        return;
    }
    uartOpen_ = true;
    static bool heapLogged = false;
    if (!heapLogged)
    {
        heapLogged = true;
        log_->logf(LogLevel::INFO, "Modem: UART driver up - 8-bit heap %u B free (the driver took %d B)",
                   (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
                   (int)(heapBefore - heap_caps_get_free_size(MALLOC_CAP_8BIT)));
    }
    asm_.reset();
    chunkPos_ = chunkLen_ = 0;
    atReady_ = smsDone_ = powerDownSeen_ = rebootSeen_ = false;
    expectDirect_ = false;
    needResync_ = false;
    pinSent_ = false;
    drained_ = false;
    identified_ = false;
    inSm_ = false;
    restoreFails_ = 0;
    healthFails_ = timeoutsInRow_ = 0;
    digitalWrite(LTE_PWR_PIN, HIGH);
    poweredAt_ = millis();
    lastProbe_ = 0;
    setState(State::Booting);
}

// clean: AT+CPOF first (waits for POWERD DOWN, max 5 s)
void powerOff(bool clean)
{
    if (clean && uartOpen_)
    {
        powerDownSeen_ = false;
        ct_.commands++;
        writeText("AT+CPOF\r");
        const uint32_t start = millis();
        while (!powerDownSeen_ && millis() - start < POWER_DOWN_MAX_MS)
        {
            idle(100);
        }
        if (!powerDownSeen_)
        {
            log_->warning("Modem: no POWERD DOWN within 5 s of AT+CPOF - supply cut anyway");
        }
    }
    if (uartOpen_)
    {
        uart_driver_delete(PORT);
        uartQueue_ = nullptr;
        uartOpen_ = false;
    }
    digitalWrite(LTE_PWR_PIN, LOW);
    pinMode(LTE_RX_PIN, INPUT); // an output into an unpowered modem back-feeds it
    pinMode(LTE_TX_PIN, INPUT);
    offSince_ = millis();
    needResync_ = false;
    withStatus([](Status &s) {
        s.regStat = -1;
        s.csq = 99;
        s.dbm = 0;
        s.op[0] = '\0';
        s.sendReady = false;
    });
}

// A failure: power cycle with the backoff (never in the middle of CMGS:
// the send path finishes its part first)
void fail(const char *reason)
{
    log_->logf(LogLevel::ERROR, "Modem: %s - power cycle", reason);
    setError(reason);
    setState(State::PowerCycle);
    ct_.powerCycles++;
    powerOff(true);
    failStreak_++;
    uint32_t extra = 0;
    if (failStreak_ > 1)
    {
        extra = BACKOFF_BASE_MS << (failStreak_ - 2 < 5 ? failStreak_ - 2 : 5);
        if (extra > BACKOFF_MAX_MS)
        {
            extra = BACKOFF_MAX_MS;
        }
    }
    offHold_.start(offSince_, OFF_MIN_MS + extra);
    if (extra)
    {
        log_->logf(LogLevel::WARNING, "Modem: %lu failures in a row - off for %lu s", (unsigned long)failStreak_,
                   (unsigned long)((OFF_MIN_MS + extra) / 1000));
    }
    setState(State::Off);
}

// Blocked until the settings change (PIN refused / required, PUK)
void block(const char *reason)
{
    log_->logf(LogLevel::ERROR, "Modem: %s - stays off until the LTE settings change", reason);
    setError(reason);
    powerOff(true);
    setState(State::Blocked);
}

// --- inbound records ------------------------------------------------------------------------

// Acknowledged records (from the StoreTask): deleted after the next
// complete list of their storage shows them unchanged
void drainAcks()
{
    AckItem a;
    while (ackQueue_ && xQueueReceive(ackQueue_, &a, 0) == pdTRUE)
    {
        seen_.ack(a.storage, a.index, a.hash);
    }
}

// Hands decoded_ / the TPDU to the sink (outside the flash permit)
__attribute__((noinline)) void deliverRecord(Storage st, uint16_t index, uint8_t stat, const uint8_t *tpdu, size_t n, uint32_t hash)
{
    InboundRecord r{st, index, stat, hash, tpdu, n, &decoded_, millis()};
    if (sink_ && !sink_->deliver(r))
    {
        ct_.sinkRefused++;
        return; // offered again at the next scan
    }
    if (st != Storage::Direct)
    {
        const uint32_t before = seen_.evicted();
        seen_.set((uint8_t)st, index, hash, SeenTable::State::Delivered);
        ct_.seenEvicted += seen_.evicted() - before;
    }
    ct_.delivered++;
    char masked[Numbers::MAX_TEXT];
    Numbers::mask(decoded_.address.text, masked, sizeof(masked), decoded_.address.alphanumeric);
    if (decoded_.kind == Pdu::Kind::StatusReport)
    {
        log_->logf(LogLevel::INFO, "Modem: status report (%s %u): MR %u to %s, status 0x%02X (%s)",
                   storageName(st), index, decoded_.mr, masked, decoded_.status,
                   StatusReport::outcomeName(StatusReport::outcome(decoded_.status)));
        return;
    }
    char part[16] = "";
    if (decoded_.concat.present)
    {
        snprintf(part, sizeof(part), ", part %u/%u", decoded_.concat.seq, decoded_.concat.total);
    }
    log_->logf(LogLevel::INFO, "Modem: SMS (%s %u) from %s%s, %s, %u octets", storageName(st), index, masked, part,
               decoded_.alphabet == Pdu::Alphabet::Ucs2   ? "UCS-2"
               : decoded_.alphabet == Pdu::Alphabet::Bit8 ? "8-bit"
                                                          : "GSM-7",
               (unsigned)decoded_.udLen);
}

// CMGL=4: finds the records; nothing is handed over from the list
struct ListCtx
{
    Storage st;
    ListPairer pairer;
    uint16_t cand[CANDIDATES_MAX]; // read with CMGR (new, changed or not valid)
    size_t candN;
    bool candOverflow; // more than a full storage: listed again later
};

void addCandidate(ListCtx &c, int idx)
{
    if (idx < 0 || idx > 65535)
    {
        return;
    }
    for (size_t i = 0; i < c.candN; i++)
    {
        if (c.cand[i] == idx)
        {
            return;
        }
    }
    if (c.candN < CANDIDATES_MAX)
    {
        c.cand[c.candN++] = (uint16_t)idx;
    }
    else
    {
        c.candOverflow = true;
    }
}

void onListLine(const char *line, size_t len, void *ctx)
{
    ListCtx &c = *(ListCtx *)ctx;
    switch (c.pairer.line(line, len))
    {
    case ListPairer::Ev::Record:
        break;
    case ListPairer::Ev::BadRecord:
        ct_.parseErrors++;
        if (!malformed_.failed((uint8_t)c.st, (uint16_t)c.pairer.idx))
        {
            addCandidate(c, c.pairer.idx); // CMGR may still read it
        }
        return;
    case ListPairer::Ev::Error:
        ct_.parseErrors++;
        return;
    default:
        return;
    }
    if (c.pairer.stat >= 2)
    {
        return; // a stored outgoing message (SUBMIT): not read by this firmware
    }
    const uint16_t idx = (uint16_t)c.pairer.idx;
    size_t off = 0, n = 0;
    const Pdu::Error e = Pdu::decodeHex(line, len, c.pairer.len, decoded_, nullptr, 0, pduBuf_, off, n);
    const uint32_t hash = e == Pdu::Error::None ? SeenTable::hashOf(pduBuf_ + off, n - off)
                                                : SeenTable::hashOf((const uint8_t *)line, len);
    const SeenTable::State known = seen_.seen((uint8_t)c.st, idx, hash); // marks it listed when it matches
    if (known == SeenTable::State::Free)
    {
        addCandidate(c, idx); // new, changed, or a garbled read of a known one: CMGR decides
    }
}

// CMGR=<idx>: the record is decoded in the callback and handed over only
// after the final OK on a clean stream
struct ReadCtx
{
    ListPairer pairer;
    bool got;
    Pdu::Error error;
    size_t off, n;
    uint32_t hash;
};

void onReadLine(const char *line, size_t len, void *ctx)
{
    ReadCtx &c = *(ReadCtx *)ctx;
    if (c.pairer.line(line, len) != ListPairer::Ev::Record || c.got)
    {
        return;
    }
    c.got = true;
    c.error = Pdu::decodeHex(line, len, c.pairer.len, decoded_, nullptr, 0, pduBuf_, c.off, c.n);
    c.hash = c.error == Pdu::Error::None ? SeenTable::hashOf(pduBuf_ + c.off, c.n - c.off)
                                         : SeenTable::hashOf((const uint8_t *)line, len);
}

// true = the answer was trusted and handled (handed over, known, or failed
// for good); false = not read now (permit, timeout, UART error): it is
// still pending
__attribute__((noinline)) bool readRecord(Storage st, uint16_t idx)
{
    ReadCtx c{ListPairer(true, idx), false, Pdu::Error::None, 0, 0, 0};
    snprintf(cmd_, sizeof(cmd_), "AT+CMGR=%u", idx);
    if (!takePermit())
    {
        return false;
    }
    ct_.pdusReread++;
    const Res r = command(cmd_, CMD_MS, "+CMGR:", onReadLine, &c);
    releasePermit();
    c.pairer.finish();
    if (r.fin == Fin::Ok && !r.dirty && !c.got && c.pairer.badCount() == 0)
    {
        return true; // OK without a record: the index is empty now
    }
    if (r.fin != Fin::Ok || r.dirty || !c.got)
    {
        return false; // not trusted: tried again
    }
    if (c.pairer.stat >= 2)
    {
        return true;
    }
    if (c.error != Pdu::Error::None)
    {
        if (seen_.known((uint8_t)st, idx, c.hash) != SeenTable::State::Failed)
        {
            ct_.pdusFailed++;
            seen_.set((uint8_t)st, idx, c.hash, SeenTable::State::Failed);
            log_->logf(LogLevel::WARNING, "Modem: record %s %u not decodable (%s) - skipped", storageName(st), idx,
                       Pdu::errorText(c.error));
        }
        return true;
    }
    ct_.pdusDecoded++;
    if (seen_.known((uint8_t)st, idx, c.hash) != SeenTable::State::Free)
    {
        return true; // the list read was garbled; this record was handed over before
    }
    deliverRecord(st, idx, (uint8_t)c.pairer.stat, pduBuf_ + c.off, c.n - c.off, c.hash);
    return sink_ == nullptr || seen_.known((uint8_t)st, idx, c.hash) != SeenTable::State::Free;
}

// Deletes the records of the storage CPMS points to now that were acked
// and confirmed by the complete list just made (SeenTable: Deletable)
__attribute__((noinline)) void deleteConfirmed(Storage st)
{
    const uint8_t s = (uint8_t)st;
    uint16_t idx;
    uint32_t hash;
    for (int guard = 0; guard < 32 && seen_.nextDeletable(s, idx, hash); guard++)
    {
        snprintf(cmd_, sizeof(cmd_), "AT+CMGD=%u", idx);
        const Res r = command(cmd_, CMD_MS);
        if (r.fin != Fin::Ok)
        {
            log_->logf(LogLevel::WARNING, "Modem: deleting %s %u failed", storageName(st), idx);
            return;
        }
        seen_.remove(s, idx);
        ct_.deleted++;
    }
}

// Entries the modem keeps listing malformed (MalformedTracker): counted,
// logged once, shown on the status page (storage and index only)
__attribute__((noinline)) void noteMalformed()
{
    const uint32_t fresh = malformed_.takeNewlyFailed();
    uint8_t st = 0;
    uint16_t idx = 0;
    const size_t n = malformed_.failedCount(&st, &idx);
    char text[48] = "";
    if (n)
    {
        if (idx == MalformedTracker::UNATTRIBUTED)
        {
            snprintf(text, sizeof(text), "malformed lines in the %s list%s", storageName((Storage)st),
                     n > 1 ? " (and more)" : "");
        }
        else
        {
            snprintf(text, sizeof(text), "%s %u%s", storageName((Storage)st), idx, n > 1 ? " (and more)" : "");
        }
    }
    if (malformed_.overflowing())
    {
        snprintf(text, sizeof(text), "more than %u malformed entries", (unsigned)MalformedTracker::CAPACITY);
    }
    ct_.malformedRecords = n;
    withStatus([&text](Status &s) { copyText(s.damaged, sizeof(s.damaged), text); });
    static bool overflowLogged = false;
    if (malformed_.overflowing() != overflowLogged)
    {
        overflowLogged = !overflowLogged;
        if (overflowLogged)
        {
            log_->error("Modem: more malformed entries in the modem storage than tracked - sending goes on, nothing "
                        "is deleted automatically");
        }
    }
    if (fresh)
    {
        log_->logf(LogLevel::ERROR,
                   "Modem: a damaged record in the modem (%s) listed malformed 3 times - ignored, never deleted "
                   "automatically",
                   text);
    }
}

// CMGL=4 of the storage CPMS points to now (verified by the caller), then
// the CMGR reads. true = the list was complete (clean, every malformed
// entry excluded by MalformedTracker) and every new record was read
bool listStorage(Storage st)
{
    static ListCtx c; // ~420 B, static: off the task stack (reset in place, no temporary on it)
    c.st = st;
    c.pairer = ListPairer();
    c.candN = 0;
    c.candOverflow = false;
    bool permit = true;
#if defined(SMSGW_BENCH_TESTS)
    if (benchUnpermitted_ > 0)
    {
        benchUnpermitted_--;
        permit = false; // bench: shows what the permit prevents
        log_->warning("BENCH: CMGL without the flash permit");
    }
#endif
    if (permit && !takePermit())
    {
        return false;
    }
    seen_.beginScan((uint8_t)st);
    const uint32_t t0 = millis();
    const Res r = command("AT+CMGL=4", LIST_MS, "+CMGL:", onListLine, &c);
    if (permit)
    {
        releasePermit();
    }
    const uint32_t ms = millis() - t0;
    ct_.lastScanMs = ms;
    ct_.lastScanRecords = c.pairer.records();
    if (ms > ct_.longestScanMs)
    {
        ct_.longestScanMs = ms;
    }
    (st == Storage::SM ? ct_.scansSm : ct_.scansMe)++;
    c.pairer.finish();
    const bool clean = r.fin == Fin::Ok && !r.dirty;
    // A persistently malformed entry must not block the storage for ever
    const MalformedTracker::Result mr = malformed_.endList((uint8_t)st, clean, c.pairer.bad(), c.pairer.badCount());
    noteMalformed();
    const bool complete = clean && (c.pairer.complete() || mr == MalformedTracker::Result::Complete);
    // Too many malformed entries to track: sending is not blocked (alarm),
    // but such a list never confirms a deletion
    const bool sendable = complete || (clean && mr == MalformedTracker::Result::Overflow);
    if (complete)
    {
        seen_.endScan((uint8_t)st); // records gone from the modem; acks confirmed
    }
    else if (r.fin != Fin::Timeout && r.fin != Fin::Reboot)
    {
        log_->logf(LogLevel::WARNING, "Modem: %s list %s (%lu records) - the next scan reads it again", storageName(st),
                   r.dirty ? "had a UART error" : r.fin == Fin::Ok ? "had malformed lines" : "failed",
                   (unsigned long)c.pairer.records());
    }
    if (r.fin == Fin::Reboot)
    {
        return false;
    }
    // Malformed entries with a known index are read with CMGR too, until
    // MalformedTracker excludes them
    for (size_t i = 0; i < c.pairer.badCount(); i++)
    {
        const uint16_t b = c.pairer.bad()[i];
        if (b != ListPairer::UNATTRIBUTED && !malformed_.failed((uint8_t)st, b))
        {
            addCandidate(c, b);
        }
    }
    // The new records, one CMGR each (the permit is released in between)
    bool allRead = !c.candOverflow;
    for (size_t i = 0; i < c.candN; i++)
    {
        if (rebootSeen_ || stopping_ || FlashPermit::quiesced())
        {
            allRead = false; // a restart / firmware upload: the rest waits
            break;
        }
        if (!readRecord(st, c.cand[i]))
        {
            allRead = false;
        }
        drainAcks(); // a backlog: the StoreTask's acks keep up with the reads
    }
    if (!allRead)
    {
        // Records still wait (sink full, permit, upload): again, but not
        // back to back - a full ME list takes ~6 s under the permit
        rescanHold_[st == Storage::SM ? 1 : 0].start(millis(), RESCAN_HOLD_MS);
        hint(st == Storage::SM);
    }
    if (complete)
    {
        deleteConfirmed(st);
    }
    return sendable && allRead;
}

struct CpmsCtx
{
    bool sm;      // the counts are of the SIM
    char mem[4];  // the first storage's name (AT+CPMS? only)
    bool named;
};

void onCpms(const char *line, size_t, void *ctx)
{
    CpmsCtx &c = *(CpmsCtx *)ctx;
    int used, total;
    if (!AtParse::cpms(line, used, total))
    {
        return;
    }
    c.named = AtParse::cpmsStorage(line, c.mem);
    const bool sm = c.named ? strcmp(c.mem, "SM") == 0 : c.sm;
    withStatus([sm, used, total](Status &s) {
        (sm ? s.smUsed : s.meUsed) = used;
        (sm ? s.smTotal : s.meTotal) = total;
    });
    if (!sm && total > 0)
    {
        if (used >= total && !smsFullLogged_)
        {
            smsFullLogged_ = true;
            log_->logf(LogLevel::WARNING, "Modem: ME storage full (%d/%d)", used, total);
        }
        else if (used < total)
        {
            smsFullLogged_ = false;
        }
    }
}

bool setStorage(bool sm)
{
    CpmsCtx c{sm, "", false};
    const Res r = command(sm ? "AT+CPMS=\"SM\",\"SM\",\"SM\"" : "AT+CPMS=\"ME\",\"ME\",\"ME\"", CMD_MS, "+CPMS:", onCpms,
                          &c);
    return r.fin == Fin::Ok;
}

// AT+CPMS?: is the modem reading the expected storage?
bool verifyStorage(bool sm)
{
    CpmsCtx c{sm, "", false};
    if (!takePermit())
    {
        return false;
    }
    const Res r = command("AT+CPMS?", CMD_MS, "+CPMS:", onCpms, &c);
    releasePermit();
    if (r.fin != Fin::Ok || !c.named)
    {
        return false;
    }
    if (strcmp(c.mem, sm ? "SM" : "ME") != 0)
    {
        ct_.storageMismatch++;
        log_->logf(LogLevel::WARNING, "Modem: storage is %s, expected %s", c.mem, sm ? "SM" : "ME");
        return false;
    }
    return true;
}

// CPMS back to ME, verified
bool restoreMe()
{
    lastRestore_ = millis();
    if (setStorage(false) && verifyStorage(false))
    {
        inSm_ = false;
        restoreFails_ = 0;
        return true;
    }
    restoreFails_++;
    log_->logf(LogLevel::ERROR, "Modem: switching back to the ME storage failed (%u)", restoreFails_);
    return false;
}

// true = the SIM list was complete and the storage is back on ME
bool scanSm()
{
    lastSmScan_ = millis();
    hintSm_ = false;
    inSm_ = true; // before the switch: a timed-out switch may still have happened
    if (!setStorage(true) || !verifyStorage(true))
    {
        log_->warning("Modem: switching to the SIM storage failed - SIM not scanned");
        restoreMe();
        return false;
    }
    const bool ok = listStorage(Storage::SM);
    restoreMe();
    return ok && !inSm_;
}

// true = the ME list was complete
bool scanMe()
{
    lastMeScan_ = millis();
    hintMe_ = false;
    if (!verifyStorage(false))
    {
        inSm_ = true; // not verified on ME: restore before anything else
        return false;
    }
    return listStorage(Storage::ME);
}

// --- status queries -------------------------------------------------------------------------

void querySignal()
{
    char a[48];
    int rssi, dbm;
    if (query("AT+CSQ", "+CSQ:", a, sizeof(a)).fin == Fin::Ok && AtParse::csq(a, rssi, dbm))
    {
        withStatus([rssi, dbm](Status &s) {
            s.csq = rssi;
            s.dbm = dbm;
        });
    }
}

// Registered on LTE (CEREG) or on 2G/3G (CREG): stat 1 / 5
int queryRegistration()
{
    char a[64];
    int eps = -1, cs = -1;
    if (query("AT+CEREG?", "+CEREG:", a, sizeof(a)).fin == Fin::Ok)
    {
        AtParse::regStat(a, true, eps);
    }
    if (!AtParse::registered(eps) && query("AT+CREG?", "+CREG:", a, sizeof(a)).fin == Fin::Ok)
    {
        AtParse::regStat(a, true, cs);
    }
    const int stat = AtParse::registered(eps) ? eps : (cs >= 0 ? cs : eps);
    withStatus([stat](Status &s) { s.regStat = stat; });
    return stat;
}

void queryOperator()
{
    lastCops_ = millis();
    char a[96];
    if (!takePermit())
    {
        return;
    }
    const Res r = query("AT+COPS?", "+COPS:", a, sizeof(a));
    releasePermit();
    char name[24];
    int act;
    if (r.fin == Fin::Ok && AtParse::cops(a, name, sizeof(name), act))
    {
        withStatus([&name](Status &s) { copyText(s.op, sizeof(s.op), name); });
    }
}

void onIdentity(const char *line, size_t, void *)
{
    if (AtParse::startsWith(line, "Model:"))
    {
        withStatus([line](Status &s) { copyText(s.model, sizeof(s.model), line + 6 + (line[6] == ' ')); });
    }
    else if (AtParse::startsWith(line, "Revision:"))
    {
        withStatus([line](Status &s) { copyText(s.revision, sizeof(s.revision), line + 9 + (line[9] == ' ')); });
    }
}

// Network time (M0: valid after NITZ, "yy/MM/dd,hh:mm:ss±zz"; 70/01/01
// before the attach): sets the clock once when NTP has not set it
void networkClock()
{
    lastCclk_ = millis();
    if (networkTime_ || Uplink::ntpSynced())
    {
        return;
    }
    char a[48];
    int64_t epoch;
    int tz;
    if (query("AT+CCLK?", "+CCLK:", a, sizeof(a)).fin != Fin::Ok || !AtParse::cclk(a, epoch, tz))
    {
        return;
    }
    if (Uplink::ntpSynced())
    {
        return;
    }
    struct timeval tv = {(time_t)epoch, 0};
    settimeofday(&tv, nullptr);
    networkTime_ = true;
    Uplink::noteNetworkTime();
    Logger::setTimeInitialized(true);
    log_->logf(LogLevel::INFO, "Clock set from the mobile network time (zone %+d min)", tz * 15);
}

void refreshTimeSource()
{
    const TimeSource t = Uplink::ntpSynced() ? TimeSource::Ntp : networkTime_ ? TimeSource::Network : TimeSource::None;
    withStatus([t](Status &s) { s.timeSource = t; });
}

// --- init -----------------------------------------------------------------------------------

bool containsNoCase(const char *s, const char *word)
{
    const size_t n = strlen(word);
    for (; *s; s++)
    {
        if (strncasecmp(s, word, n) == 0)
        {
            return true;
        }
    }
    return false;
}

// An error answer to AT+CPIN=<pin> that did not check the PIN: SIM not
// inserted (10), SIM failure (13), SIM busy (14), also as verbose text
// (the modem's start-up sets CMEE back to 2, M2 bench; the reference's
// texts)
bool pinTransient(const Res &p)
{
    if (p.fin != Fin::Cme && p.fin != Fin::Error)
    {
        return false;
    }
    if (p.code == 10 || p.code == 13 || p.code == 14)
    {
        return true;
    }
    return p.code < 0 && (containsNoCase(finalText_, "busy") || containsNoCase(finalText_, "not inserted") ||
                          containsNoCase(finalText_, "failure"));
}

// The PIN refusal (or a lost answer) is kept: RAM always, NVS if it can
void keepPinRefusal()
{
    pinRefused_ = true; // RAM: never again this boot, even if NVS fails
    if (!cfg_->setPinRejected(true))
    {
        log_->error("Modem: the refused PIN could not be stored in NVS - it is not sent again until the PIN is "
                    "saved again or the gateway restarts");
    }
}

// The PIN was accepted after all (a lost answer, then READY)
void clearPinFlags()
{
    pinRefused_ = false;
    pinLostPending_ = false;
    if (cfg_->pinRejected() && !cfg_->setPinRejected(false))
    {
        log_->error("Modem: the PIN flag could not be cleared in NVS - save the PIN again in the LTE settings");
    }
    log_->info("Modem: the SIM accepted the PIN after all (its answer had been lost)");
}

// SIM and PIN (the reference's logic: the PIN is sent once per power-on; a
// refusal is stored in NVS and the PIN is never sent again until it is
// changed - protection against a PUK lock). false = the state changed
bool simReady()
{
    for (int attempt = 0; attempt < 15; attempt++)
    {
        char a[48];
        const Res r = query("AT+CPIN?", "+CPIN:", a, sizeof(a));
        if (r.fin == Fin::Reboot)
        {
            return false;
        }
        if (r.fin == Fin::Cme)
        {
            // 10 not inserted, 13 failure, 14 busy (right after boot)
            if (r.code == 10 || (r.code < 0 && containsNoCase(finalText_, "not inserted")))
            {
                setSim("not inserted");
                fail("no SIM card");
                return false;
            }
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        if (r.fin != Fin::Ok)
        {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }
        switch (AtParse::cpin(a))
        {
        case AtParse::Sim::Ready:
            setSim("ready");
            if (PinPolicy::clearOnReady(pinLostPending_))
            {
                clearPinFlags(); // the PIN lost in a modem reboot was accepted after all
            }
            return true;
        case AtParse::Sim::Puk:
            setSim("PUK required");
            block("the SIM is locked (PUK required)");
            return false;
        case AtParse::Sim::Pin:
        {
            setSim("PIN required");
            if (pin_[0] == '\0')
            {
                block("the SIM needs a PIN - set it in the LTE settings");
                return false;
            }
            if (pinRefused_ || cfg_->pinRejected())
            {
                block("the SIM refused the stored PIN before - enter the correct one");
                return false;
            }
            if (pinSent_)
            {
                vTaskDelay(pdMS_TO_TICKS(3000)); // the SIM unlocks
                continue;
            }
            // Numeric codes for the answer (the start-up may have reverted CMEE)
            if (command("AT+CMEE=1").fin != Fin::Ok)
            {
                fail("no answer before the PIN entry");
                return false;
            }
            log_->info("Modem: entering the SIM PIN");
            snprintf(cmd_, sizeof(cmd_), "AT+CPIN=\"%s\"", pin_);
            pinSent_ = true;
            const Res p = command(cmd_, 10000);
            memset(cmd_, 0, sizeof(cmd_));
            if (p.fin == Fin::Ok)
            {
                vTaskDelay(pdMS_TO_TICKS(3000));
                continue;
            }
            // Modem/PinPolicy.h
            PinPolicy::Outcome outcome;
            bool readyAfter = false;
            if (p.fin == Fin::Reboot)
            {
                outcome = PinPolicy::Outcome::LostReboot;
            }
            else if (p.fin == Fin::Timeout)
            {
                // The answer was lost: was the PIN accepted? The SIM may be
                // busy unlocking: ask up to 3 times over ~5 s while it is
                // busy / NOT READY / silent; a PIN request ends the asking
                for (int ask = 0; ask < 3 && !readyAfter; ask++)
                {
                    if (ask)
                    {
                        vTaskDelay(pdMS_TO_TICKS(2500));
                    }
                    char b[48];
                    const Res q = query("AT+CPIN?", "+CPIN:", b, sizeof(b));
                    if (q.fin == Fin::Reboot)
                    {
                        break;
                    }
                    if (q.fin == Fin::Ok)
                    {
                        const AtParse::Sim sim = AtParse::cpin(b);
                        readyAfter = sim == AtParse::Sim::Ready;
                        if (sim == AtParse::Sim::Pin || sim == AtParse::Sim::Puk)
                        {
                            break; // decided: not accepted
                        }
                    }
                }
                outcome = PinPolicy::Outcome::Lost;
            }
            else if (pinTransient(p))
            {
                outcome = PinPolicy::Outcome::Transient;
            }
            else
            {
                // 16 incorrect password, or a bare ERROR: assume a wrong PIN
                // rather than risk the remaining attempts
                outcome = PinPolicy::Outcome::Refused;
            }
            const PinPolicy::Action act = PinPolicy::decide(outcome, readyAfter);
            if (act.clearFlags)
            {
                clearPinFlags();
                setSim("ready");
                return true;
            }
            if (act.keepRefusal)
            {
                keepPinRefusal();
            }
            if (outcome == PinPolicy::Outcome::LostReboot)
            {
                // The next start asks AT+CPIN? first: READY clears the
                // flags, a PIN request stays blocked (nothing sent)
                pinLostPending_ = true;
                fail("the modem restarted during the PIN entry - the PIN is not sent again until it is saved again");
                return false;
            }
            if (act.next == PinPolicy::Next::PowerCycle)
            {
                // The PIN was not checked; tried again after the power cycle
                fail("the SIM was not ready for the PIN");
                return false;
            }
            block(outcome == PinPolicy::Outcome::Lost
                      ? "the SIM's answer to the PIN was lost - the PIN is not sent again until it is saved again in "
                        "the LTE settings"
                      : "the SIM refused the PIN (attempts are limited - check it)");
            return false;
        }
        default:
            vTaskDelay(pdMS_TO_TICKS(2000)); // NOT READY, ...
            continue;
        }
    }
    fail("the SIM did not become ready");
    return false;
}

// The APN of context 1 when one is configured (empty = the network's)
void applyApn()
{
    if (apn_[0] == '\0')
    {
        return;
    }
    char a[128];
    bool same = false;
    if (takePermit())
    {
        const Res r = query("AT+CGDCONT?", "+CGDCONT: 1,", a, sizeof(a));
        releasePermit();
        if (r.fin == Fin::Ok)
        {
            char want[ConfigCodec::APN_LEN + 4];
            snprintf(want, sizeof(want), "\"%s\"", apn_);
            same = strstr(a, want) != nullptr;
        }
    }
    if (!same)
    {
        snprintf(cmd_, sizeof(cmd_), "AT+CGDCONT=1,\"IPV4V6\",\"%s\"", apn_);
        const Res r = command(cmd_);
        log_->logf(r.fin == Fin::Ok ? LogLevel::INFO : LogLevel::WARNING, "Modem: APN of context 1 set to %s%s", apn_,
                   r.fin == Fin::Ok ? "" : " - FAILED");
    }
}

bool must(const char *cmd, const char *prefix = nullptr)
{
    const Res r = command(cmd, CMD_MS, prefix);
    if (r.fin == Fin::Ok)
    {
        return true;
    }
    log_->logf(LogLevel::ERROR, "Modem: %s failed (%s %d)", cmd,
               r.fin == Fin::Timeout  ? "timeout"
               : r.fin == Fin::Reboot ? "modem rebooted"
               : r.fin == Fin::Cms    ? "CMS"
               : r.fin == Fin::Cme    ? "CME"
                                      : "ERROR",
               r.code);
    return false;
}

// The SMS centre: an alarm only when the SIM answered with an empty one
void checkSmsc()
{
    char a[64] = "";
    char smsc[32] = "";
    Res r{Fin::Timeout, -1, false};
    if (takePermit())
    {
        r = query("AT+CSCA?", "+CSCA:", a, sizeof(a));
        releasePermit();
    }
    const bool known = r.fin == Fin::Ok && !r.dirty && AtParse::csca(a, smsc, sizeof(smsc));
    const bool ok = known && smsc[0] != '\0';
    withStatus([known, ok](Status &s) {
        s.smscKnown = known;
        s.smscOk = ok;
    });
    if (!known)
    {
        log_->warning("Modem: the SMS service centre could not be read (AT+CSCA?)");
    }
    else if (!ok)
    {
        log_->error("Modem: no SMS service centre on the SIM (AT+CSCA? empty) - sending will fail");
        setError("no SMS service centre (CSCA) on the SIM");
    }
}

void runInit()
{
    if (!must("ATE0") || !must("AT+CMEE=1"))
    {
        if (!rebootSeen_)
        {
            fail("init failed (ATE0 / CMEE)");
        }
        return;
    }
    if (!simReady())
    {
        return;
    }
    // SMS ready (M0: SMS DONE ~7 s after power-on)
    while (!smsDone_ && millis() - poweredAt_ < SMS_DONE_MAX_MS)
    {
        idle(200);
    }
    if (!smsDone_)
    {
        log_->warning("Modem: no SMS DONE within 30 s - going on");
    }
    // Again: the modem's own start-up (by SMS DONE) set CMEE back to 2,
    // verbose texts (M2 bench: +CMEE: 2 after an AT+CMEE=1 4 s after
    // power-on); the CMGS classification needs the numeric codes
    if (!must("AT+CMGF=0") || !must("AT+CMEE=1") || !must("AT+CSMS=0", "+CSMS:") || !setStorage(false) ||
        !must("AT+CNMI=2,1,0,2,0"))
    {
        if (!rebootSeen_)
        {
            fail("SMS init failed");
        }
        return;
    }
    checkSmsc();
    char cmee[24];
    if (query("AT+CMEE?", "+CMEE:", cmee, sizeof(cmee)).fin != Fin::Ok || strcmp(cmee, "+CMEE: 1") != 0)
    {
        log_->logf(LogLevel::WARNING, "Modem: error format is \"%s\", not numeric", cmee);
    }
    must("AT+CTZU=1");
    applyApn();
    must("AT+COPS=3,0"); // operator as a long name
    if (!identified_ && takePermit())
    {
        command("ATI", CMD_MS, nullptr, onIdentity, nullptr);
        releasePermit();
        identified_ = true;
    }
    if (rebootSeen_)
    {
        return;
    }
    lastRegPoll_ = 0;
    lastHealth_ = millis();
    setState(State::Registering);
}

// --- send -----------------------------------------------------------------------------------

bool canSend()
{
    return state_ == State::Ready && drained_ && !inSm_ && !rebootSeen_ && !FlashPermit::quiesced() && !stopping_;
}

CmgsResult::Final finalOf(Fin f)
{
    switch (f)
    {
    case Fin::Ok:
        return CmgsResult::Final::Ok;
    case Fin::Error:
        return CmgsResult::Final::Error;
    case Fin::Cme:
        return CmgsResult::Final::Cme;
    case Fin::Cms:
        return CmgsResult::Final::Cms;
    case Fin::Reboot:
        return CmgsResult::Final::Reboot;
    default:
        return CmgsResult::Final::Timeout;
    }
}

// AT until OK, up to tries (after an ESC)
bool probe(int tries)
{
    for (int i = 0; i < tries; i++)
    {
        writeText("AT\r");
        const Res r = waitFinal(2000, nullptr, nullptr, nullptr, false);
        if (r.fin == Fin::Ok)
        {
            needResync_ = false;
            return true;
        }
        if (r.fin == Fin::Reboot)
        {
            return false;
        }
        drainQuiet(QUIET_MS, RESYNC_MAX_MS);
    }
    return false;
}

void noteError(SendJob::Outcome &out, Fin fin, int code)
{
    if (fin == Fin::Cms)
    {
        out.cms = code;
        if (code >= 0)
        {
            ct_.lastCmsError = code;
            ct_.lastCmsAtMs = millis();
        }
        else
        {
            copyText(out.note, sizeof(out.note), finalText_); // not numeric: kept for the diagnosis
        }
    }
    else if (fin == Fin::Cme)
    {
        out.cme = code;
    }
}

struct MrCtx
{
    int mr;
};

void onCmgsLine(const char *line, size_t, void *ctx)
{
    if (AtParse::startsWith(line, "+CMGS:"))
    {
        ((MrCtx *)ctx)->mr = AtParse::codeAfter(line, 6);
    }
}

void setCmgsPhase(CmgsPhase p)
{
    cmgsPhaseSince_ = millis();
    cmgsPhase_ = (uint8_t)p;
}

#if defined(SMSGW_BENCH_TESTS)
// M7 bench: a held window of the send (the task waits, the UART untouched;
// a supply cut asked for meanwhile is done at once when `cutAllowed`)
void benchHold(CmgsPhase p, uint32_t s, bool cutAllowed)
{
    if (!s)
    {
        return;
    }
    setCmgsPhase(p);
    log_->logf(LogLevel::WARNING, "BENCH: CMGS held %lu s (%s)", (unsigned long)s, cmgsPhaseName(p));
    const uint32_t t0 = millis();
    while (millis() - t0 < s * 1000)
    {
        if (cutAllowed && benchCut_.exchange(false) && uartOpen_)
        {
            log_->warning("BENCH: modem supply cut without AT+CPOF (inside the CMGS)");
            digitalWrite(LTE_PWR_PIN, LOW);
            gpio_set_direction((gpio_num_t)LTE_TX_PIN, GPIO_MODE_INPUT);
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}
#endif

// One part. Never the permit here: a writer may write while CMGS waits
// (short answers fit the FIFO); a UART error makes a refusal ambiguous
void sendPart(const PduSubmit::Part &part, SendJob::Outcome &out)
{
    out.attempted = true;
    CmgsResult::Observed obs;
    if (needResync_ && !resync())
    {
        // Nothing written yet; the modem does not answer
        out.beforePrompt = true;
        out.result = CmsClass::Result::NotSentRetry;
        copyText(out.note, sizeof(out.note), "no answer before the send");
        ct_.cmgsNotSent++;
        return;
    }
    snprintf(cmd_, sizeof(cmd_), "AT+CMGS=%u", part.len);
    cmgsParts_++;
    setCmgsPhase(CmgsPhase::Prompt);
    ct_.commands++;
    dirty_ = false;
    finalText_[0] = '\0';
    const uint32_t t0 = millis();
    writeText(cmd_);
    writeByte('\r');
    Res r = waitFinal(PROMPT_MS, "+CMGS:", nullptr, nullptr, true);
    out.promptMs = millis() - t0;
    if (r.fin != Fin::Prompt)
    {
        // No prompt: ESC (cancels a prompt that came late, M0: answered OK),
        // drain, probe - is the modem surely out of the prompt?
        out.beforePrompt = true;
        obs.fin = finalOf(r.fin);
        obs.code = r.code;
        noteError(out, r.fin, r.code);
        if (r.fin != Fin::Reboot)
        {
            writeByte(0x1B);
            drainQuiet(QUIET_MS, RESYNC_MAX_MS);
            obs.recovered = probe(2);
        }
        obs.dirty = r.dirty || dirty_;
        out.result = CmgsResult::decide(obs);
        if (!out.note[0])
        {
            copyText(out.note, sizeof(out.note), r.fin == Fin::Timeout ? "no prompt within 5 s" : "no prompt");
        }
        (out.result == CmsClass::Result::Ambiguous ? ct_.cmgsAmbiguous : ct_.cmgsNotSent)++;
        setCmgsPhase(CmgsPhase::Idle);
        return;
    }
#if defined(SMSGW_BENCH_TESTS)
    benchHold(CmgsPhase::HoldPrompt, benchHoldPromptS_.exchange(0), true);
#endif
    setCmgsPhase(CmgsPhase::Pdu);
    // The PDU, then Ctrl-Z; only +CMGS with the final OK counts (M0)
    const size_t n = PduSubmit::toHex(part, hex_, sizeof(hex_));
    MrCtx mr{-1};
    const uint32_t t1 = millis();
    if (uartOpen_)
    {
        uart_write_bytes(PORT, hex_, n);
    }
    writeByte(0x1A);
    obs.pduWritten = true;
    r = waitFinal(CMGS_MS, "+CMGS:", onCmgsLine, &mr, false);
    out.resultMs = millis() - t1;
#if defined(SMSGW_BENCH_TESTS)
    benchHold(CmgsPhase::HoldResult, benchHoldResultS_.exchange(0), false);
#endif
    setCmgsPhase(CmgsPhase::Idle);
    out.mr = mr.mr;
    obs.fin = finalOf(r.fin);
    obs.code = r.code;
    obs.mr = mr.mr;
    obs.dirty = r.dirty;
    noteError(out, r.fin, r.code);
    out.result = CmgsResult::decide(obs);
    if (r.fin == Fin::Timeout)
    {
        copyText(out.note, sizeof(out.note), "no result within 120 s");
        // ESC (never Ctrl-Z), then is the modem alive?
        writeByte(0x1B);
        drainQuiet(QUIET_MS, RESYNC_MAX_MS);
        if (!probe(3))
        {
            ct_.cmgsAmbiguous++;
            fail("no answer after a CMGS timeout");
            return;
        }
    }
    else if (out.result == CmsClass::Result::Ambiguous && !out.note[0])
    {
        copyText(out.note, sizeof(out.note),
                 r.fin == Fin::Ok       ? "OK without +CMGS"
                 : r.fin == Fin::Cme    ? "CME error after the PDU"
                 : r.fin == Fin::Reboot ? "modem rebooted"
                 : r.dirty              ? "UART error"
                                        : "ERROR after the PDU");
    }
    switch (out.result)
    {
    case CmsClass::Result::Sent:
        ct_.cmgsSent++;
        break;
    case CmsClass::Result::Ambiguous:
        ct_.cmgsAmbiguous++;
        break;
    default:
        ct_.cmgsNotSent++;
        break;
    }
}

void runJob(SendJob &job)
{
    char masked[Numbers::MAX_TEXT] = "";
    // Numeric +CMS ERROR codes for the classification; no answer = nothing attempted
    if (command("AT+CMEE=1").fin != Fin::Ok)
    {
        copyText(job.error, sizeof(job.error), "not attempted: the modem did not answer");
        return;
    }
    for (size_t i = 0; i < job.count; i++)
    {
        if (!canSend())
        {
            copyText(job.outcome[i].note, sizeof(job.outcome[i].note), "not attempted: modem not ready");
            break;
        }
        sendPart(job.parts[i], job.outcome[i]);
        const SendJob::Outcome &o = job.outcome[i];
        if (masked[0] == '\0')
        {
            // The destination of the TPDU, masked for the log
            char to[24] = "+";
            const uint8_t digits = job.parts[i].tpdu[2];
            for (uint8_t d = 0; d < digits && d < 20; d++)
            {
                const uint8_t o8 = job.parts[i].tpdu[4 + d / 2];
                to[1 + d] = (char)('0' + ((d & 1) ? o8 >> 4 : o8 & 0x0F));
                to[2 + d] = '\0';
            }
            Numbers::mask(to, masked, sizeof(masked));
        }
        log_->logf(o.result == CmsClass::Result::Sent ? LogLevel::INFO : LogLevel::WARNING,
                   "Modem: part %u/%u to %s: %s (MR %d, CMS %d, CME %d, prompt %lu ms, result %lu ms)",
                   (unsigned)(i + 1), (unsigned)job.count, masked, CmsClass::name(o.result), o.mr, o.cms, o.cme,
                   (unsigned long)o.promptMs, (unsigned long)o.resultMs);
        if (o.result != CmsClass::Result::Sent)
        {
            break; // design 3.5: a part that is not sent stops the rest
        }
    }
}

// --- states ---------------------------------------------------------------------------------

void readSettings()
{
    const ConfigCodec::Settings s = cfg_->settings();
    enabled_ = s.modemEnabled;
    if (pinSaved_.exchange(false))
    {
        pinRefused_ = false; // the admin saved a PIN (the web save clears the NVS flag too)
        pinLostPending_ = false;
    }
    copyText(pin_, sizeof(pin_), s.ltePin);
    copyText(apn_, sizeof(apn_), s.lteApn);
}

#if defined(SMSGW_BENCH_TESTS)
void onBenchLine(const char *line, size_t, void *)
{
    log_->logf(LogLevel::WARNING, "BENCH: < %s", line);
}
#endif

void handleControl()
{
    if (stopping_)
    {
        if (!stopped_)
        {
            if (uartOpen_)
            {
                log_->info("Modem: powering down for a restart");
                powerOff(true);
            }
            setState(State::Off);
            stopped_ = true;
        }
        return;
    }
    if (settingsDirty_.exchange(false))
    {
        const bool wasEnabled = enabled_;
        readSettings();
        if (!enabled_ && state_ != State::Disabled)
        {
            log_->info("Modem switched off in the settings");
            powerOff(uartOpen_);
            setState(State::Disabled);
        }
        else if (enabled_ && (state_ == State::Disabled || state_ == State::Blocked))
        {
            if (!wasEnabled)
            {
                log_->info("Modem switched on in the settings");
            }
            setError("");
            failStreak_ = 0;
            // The rest of the 20 s off period (an unsigned age: never a
            // stale absolute deadline; after 49.7 days off it may wait up
            // to 20 s more, harmless)
            const uint32_t now = millis(), off = now - offSince_;
            offHold_.start(now, off >= OFF_MIN_MS ? 0 : OFF_MIN_MS - off);
            setState(State::Off);
        }
    }
#if defined(SMSGW_BENCH_TESTS)
    if (benchCut_.exchange(false) && uartOpen_)
    {
        log_->warning("BENCH: modem supply cut without AT+CPOF");
        digitalWrite(LTE_PWR_PIN, LOW);
        gpio_set_direction((gpio_num_t)LTE_TX_PIN, GPIO_MODE_INPUT); // no back-feeding until the power cycle
    }
    char raw[64] = "";
    {
        std::lock_guard<std::mutex> l(benchAtMtx_);
        copyText(raw, sizeof(raw), benchAt_);
        benchAt_[0] = '\0';
    }
    if (raw[0] && uartOpen_)
    {
        // Bench: every answer line goes to the log
        log_->logf(LogLevel::WARNING, "BENCH: %s", raw);
        const Res r = command(raw, 10000, nullptr, onBenchLine, nullptr);
        log_->logf(LogLevel::WARNING, "BENCH: < final %d code %d", (int)r.fin, r.code);
    }
    if (benchScan_.exchange(false))
    {
        hint(false);
        hint(true);
    }
    if (benchReboot_.exchange(false) && uartOpen_ && state_ == State::Ready)
    {
        log_->warning("BENCH: AT+CFUN=1,1 (modem reboot)");
        command("AT+CFUN=1,1");
    }
#endif
}

void stepBooting()
{
    idle(100);
    const uint32_t t = millis() - poweredAt_;
    if ((atReady_ || t > BOOT_PROBE_AFTER_MS) && millis() - lastProbe_ >= 2000)
    {
        lastProbe_ = millis();
        if (command("AT", 1000).fin == Fin::Ok)
        {
            log_->logf(LogLevel::INFO, "Modem answering %lu ms after power-on%s", (unsigned long)t,
                       atReady_ ? "" : " (no *ATREADY seen)");
            setState(State::Init);
            return;
        }
    }
    if (t > BOOT_TIMEOUT_MS)
    {
        fail("no answer within 30 s of power-on");
    }
}

// The probe also keeps the numeric error format (it reverted once at boot)
void health()
{
    const bool ok = command("AT+CMEE=1", 2000).fin == Fin::Ok;
    lastHealth_ = millis();
    probeSoon_ = false; // a failed probe is retried after HEALTH_RETRY_MS, not at once
    if (ok)
    {
        healthFails_ = 0;
        return;
    }
    healthFails_++;
    log_->logf(LogLevel::WARNING, "Modem: no answer to AT (%u/%u)", healthFails_, HEALTH_FAILS);
    if (healthFails_ >= HEALTH_FAILS)
    {
        fail("no answer to AT 3 times");
    }
}

// Health in Registering and Ready: AT every 30 s, at once after a command
// timeout (M2 bench: a 30 s CMGL timeout and the 30 s interval delayed
// the power cycle to 56 s), 5 s after a failed probe. true = it ran
bool healthStep(uint32_t now)
{
    if (probeSoon_ || (healthFails_ ? now - lastHealth_ >= HEALTH_RETRY_MS : now - lastHealth_ >= HEALTH_MS))
    {
        probeSoon_ = false;
        health();
        return true;
    }
    if (timeoutsInRow_ >= HEALTH_FAILS)
    {
        fail("3 commands timed out in a row");
        return true;
    }
    return false;
}

void stepRegistering()
{
    idle(100);
    if (rebootSeen_)
    {
        return; // handled by the caller
    }
    if (healthStep(millis()))
    {
        return;
    }
    if (millis() - lastRegPoll_ < REG_POLL_MS)
    {
        return;
    }
    lastRegPoll_ = millis();
    const int stat = queryRegistration();
    querySignal();
    if (AtParse::registered(stat))
    {
        queryOperator();
        Status s = status();
        log_->logf(LogLevel::INFO, "Modem: %s, %s, CSQ %d (%d dBm)", AtParse::regText(stat), s.op, s.csq, s.dbm);
        lastSignal_ = lastHealth_ = millis();
        setState(State::Ready);
        return;
    }
    if (millis() - stateSince_ > REG_GIVE_UP_MS)
    {
        fail("not registered within 15 min");
    }
}

void finishJob(const std::shared_ptr<SendJob> &job)
{
    jobRunning_ = false; // before done: a caller that sees done may send the next one
    job->done = true;
    if (job->notify)
    {
        xTaskNotifyGive(job->notify);
    }
}

void stepReady()
{
    idle(50);
    const uint32_t now = millis();
    if (callPending_ && now - lastChup_ > 3000)
    {
        callPending_ = false;
        lastChup_ = now;
        command("AT+CHUP");
        ct_.callsRejected++;
    }
    // Acknowledged records (from the sink): deleted after the next complete
    // list of their storage shows them unchanged
    drainAcks();
    if (healthStep(now) || state_ != State::Ready)
    {
        return;
    }
    if (inSm_)
    {
        // Not verified on ME: nothing else until it is
        if (now - lastRestore_ >= RESTORE_RETRY_MS && !restoreMe() && restoreFails_ >= RESTORE_FAILS)
        {
            fail("the storage does not switch back to ME");
        }
        return;
    }
    const bool quiet = FlashPermit::quiesced() || stopping_;
    if (!drained_)
    {
        if (quiet || now - lastDrainTry_ < DRAIN_RETRY_MS)
        {
            return;
        }
        // Design 3.1: a full drain before sending; both lists complete
        lastDrainTry_ = now;
        const bool sm = scanSm();
        const bool me = sm && scanMe();
        drained_ = sm && me && !inSm_;
        if (drained_)
        {
            failStreak_ = 0; // a working modem: the backoff starts over
        }
        else
        {
            log_->warning("Modem: the first reading of the storage was not complete - retrying in 10 s");
        }
        return;
    }
    withStatus([quiet](Status &s) {
        s.quiesced = quiet;
        s.sendReady = !quiet;
    });
    std::shared_ptr<SendJob> job;
    {
        std::lock_guard<std::mutex> l(jobMtx_);
        job = job_;
        job_.reset();
    }
    if (job)
    {
        runJob(*job);
        finishJob(job);
        return;
    }
    if (quiet)
    {
        return; // no scans while the firmware is written
    }
    const bool smHeld = rescanHold_[1].active(now), meHeld = rescanHold_[0].active(now);
    if (((hintSm_ && !smHeld) || (hintMe_ && !meHeld)) &&
        (now - hintLast_ >= HINT_SETTLE_MS || now - hintFirst_ >= HINT_MAX_DELAY_MS))
    {
        if (hintSm_ && !smHeld)
        {
            scanSm();
        }
        if (hintMe_ && !meHeld && !inSm_)
        {
            scanMe();
        }
        return;
    }
    if (now - lastMeScan_ >= ME_SCAN_MS)
    {
        scanMe();
        return;
    }
    if (now - lastSmScan_ >= SM_SCAN_MS)
    {
        scanSm();
        return;
    }
    if (now - lastSignal_ >= SIGNAL_MS)
    {
        lastSignal_ = now;
        querySignal();
        const int stat = queryRegistration();
        if (!AtParse::registered(stat))
        {
            log_->logf(LogLevel::WARNING, "Modem: registration lost (%s)", AtParse::regText(stat));
            setState(State::Registering);
        }
        return;
    }
    if (now - lastCops_ >= COPS_MS)
    {
        queryOperator();
        return;
    }
    if (!networkTime_ && now - lastCclk_ >= CCLK_MS)
    {
        networkClock();
        return;
    }
}

// A queued job the task cannot run now is refused at once (the caller
// sees done with an error; nothing was attempted)
void refuseJob(const char *why)
{
    std::shared_ptr<SendJob> job;
    {
        std::lock_guard<std::mutex> l(jobMtx_);
        job = job_;
        job_.reset();
    }
    if (job)
    {
        copyText(job->error, sizeof(job->error), why);
        finishJob(job);
    }
}

void taskMain(void *)
{
    readSettings();
    if (!enabled_)
    {
        setState(State::Disabled);
        log_->info("Modem disabled in the settings");
    }
    lastClosed_ = FlashPermit::writeSectionsClosed();
    while (true)
    {
        resyncAfterWriters();
        {
            // Holds are retired as soon as they passed (Hardware/Hold.h)
            const uint32_t now = millis();
            rescanHold_[0].active(now);
            rescanHold_[1].active(now);
        }
        flushDirect();
        handleControl();
        if (millis() - lastStackCheck_ > 5000)
        {
            lastStackCheck_ = millis();
            ct_.stackFree = uxTaskGetStackHighWaterMark(nullptr);
            refreshTimeSource();
        }
        if (!canSend())
        {
            refuseJob(stopping_                     ? "the gateway is restarting"
                      : FlashPermit::quiesced()     ? "maintenance (firmware upload)"
                      : rebootSeen_                 ? "the modem restarted"
                      : state_ != State::Ready      ? "the modem is not ready"
                      : inSm_                       ? "the modem storage is being switched back"
                                                    : "the modem is still reading its storage");
        }
        if (stopped_)
        {
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }
        if (rebootSeen_ && (state_ == State::Init || state_ == State::Registering || state_ == State::Ready))
        {
            rebootSeen_ = false;
            ct_.unexpectedReboots++;
            log_->warning("Modem rebooted unexpectedly (*ATREADY) - initialising again");
            poweredAt_ = millis();
            smsDone_ = false;
            drained_ = false;
            inSm_ = true; // the storage is verified again before the next list
            pinSent_ = false;
            needResync_ = false;
            asm_.reset();
            setState(State::Init);
            // The init waits for SMS DONE; the modem answers AT once *ATREADY came
        }
        switch (state_)
        {
        case State::Disabled:
        case State::Blocked:
            vTaskDelay(pdMS_TO_TICKS(200));
            break;
        case State::Off:
        case State::PowerCycle:
            if (!offHold_.active(millis()))
            {
                powerOn();
            }
            else
            {
                vTaskDelay(pdMS_TO_TICKS(100));
            }
            break;
        case State::Booting:
            stepBooting();
            break;
        case State::Init:
            runInit();
            break;
        case State::Registering:
            stepRegistering();
            break;
        case State::Ready:
            stepReady();
            break;
        }
    }
}
} // namespace

const char *stateName(State s)
{
    switch (s)
    {
    case State::Disabled:
        return "disabled";
    case State::Blocked:
        return "blocked";
    case State::Off:
        return "off";
    case State::Booting:
        return "booting";
    case State::Init:
        return "initialising";
    case State::Registering:
        return "registering";
    case State::Ready:
        return "ready";
    case State::PowerCycle:
        return "power cycle";
    }
    return "?";
}

void begin(ConfigManager &config, Logger &logger)
{
    log_ = &logger;
    cfg_ = &config;
    ackQueue_ = xQueueCreate(32, sizeof(AckItem)); // 32 x 8 B: a burst of stored records between two task loops
    // The supply went off with the reset (GPIO2 pull-down) and in setup()
    // (Peripherals::modemOff): the first power-on waits OFF_MIN_MS from boot
    offSince_ = 0;
    offHold_.start(0, OFF_MIN_MS);
    if (xTaskCreatePinnedToCore(taskMain, "modem", TASK_STACK, nullptr, TASK_PRIORITY, &task_, TASK_CORE) != pdPASS)
    {
        task_ = nullptr;
        logger.error("Modem task not created (memory)");
    }
}

Status status()
{
    portENTER_CRITICAL(&mux_);
    Status s = st_;
    portEXIT_CRITICAL(&mux_);
    return s;
}

Counters counters()
{
    portENTER_CRITICAL(&mux_);
    Counters c = ct_;
    portEXIT_CRITICAL(&mux_);
    return c;
}

void settingsChanged()
{
    settingsDirty_ = true;
}

void pinSaved()
{
    pinSaved_ = true;
    settingsDirty_ = true;
}

void setSink(InboundSink *sink)
{
    sink_ = sink;
}

bool ack(Storage storage, uint16_t index, uint32_t hash)
{
    if (!ackQueue_ || storage == Storage::Direct)
    {
        return true;
    }
    const AckItem a{(uint8_t)storage, index, hash};
    return xQueueSend(ackQueue_, &a, 0) == pdTRUE; // full: the StoreTask tries again
}

bool send(const std::shared_ptr<SendJob> &job, const char **error)
{
    static const char *busy = "another send is running";
    if (!task_)
    {
        *error = "the modem task is not running";
        return false;
    }
    if (job->count == 0 || job->count > PduSubmit::MAX_PARTS)
    {
        *error = "no parts";
        return false;
    }
    bool expected = false;
    if (!jobRunning_.compare_exchange_strong(expected, true))
    {
        *error = busy;
        return false;
    }
    std::lock_guard<std::mutex> l(jobMtx_);
    job_ = job;
    return true;
}

bool prepareRestart(uint32_t timeoutMs)
{
    if (!task_)
    {
        return true;
    }
    stopping_ = true;
    // At least the worst CMGS path (the operation in progress finishes)
    const uint32_t budget = (timeoutMs > WORST_OP_MS ? timeoutMs : WORST_OP_MS) + POWER_DOWN_MAX_MS + 2000;
    const uint32_t start = millis();
    while (!stopped_ && millis() - start < budget)
    {
        esp_task_wdt_reset();
        delay(50);
    }
    return stopped_;
}

uint32_t stackFree()
{
    return task_ ? uxTaskGetStackHighWaterMark(task_) : 0;
}

bool networkTimeSet()
{
    return networkTime_;
}

CmgsPhase cmgsPhase(uint32_t &sinceMs, uint32_t &partsStarted)
{
    sinceMs = cmgsPhaseSince_;
    partsStarted = cmgsParts_;
    return (CmgsPhase)cmgsPhase_.load();
}

const char *cmgsPhaseName(CmgsPhase p)
{
    switch (p)
    {
    case CmgsPhase::Prompt:
        return "prompt";
    case CmgsPhase::HoldPrompt:
        return "held at the prompt";
    case CmgsPhase::Pdu:
        return "pdu";
    case CmgsPhase::HoldResult:
        return "held after the result";
    default:
        return "idle";
    }
}

#if defined(SMSGW_BENCH_TESTS)
void benchCutPower()
{
    benchCut_ = true;
}

void benchRebootModem()
{
    benchReboot_ = true;
}

void benchCommand(const char *cmd)
{
    std::lock_guard<std::mutex> l(benchAtMtx_);
    copyText(benchAt_, sizeof(benchAt_), cmd);
}

void benchHoldCmgs(uint32_t promptS, uint32_t resultS)
{
    benchHoldPromptS_ = promptS > 120 ? 120 : promptS;
    benchHoldResultS_ = resultS > 120 ? 120 : resultS;
}

void benchScan(int unpermitted)
{
    benchUnpermitted_ = unpermitted;
    benchScan_ = true;
}
#endif
} // namespace Modem
