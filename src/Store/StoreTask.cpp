/**
 * SMS Gateway Pro
 *
 * StoreTask - see StoreTask.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "StoreTask.h"

#include <esp_random.h>
#include <esp_timer.h>
#include <mutex>
#include <time.h>

#include "../Api/Cursor.h"
#include "../Hardware/FlashPermit.h"
#include "../Hardware/HeapGuard.h"
#include "../Modem/ModemTask.h"
#include "../Storage/FileSystem.h"
#include "../version.h"
#include "InboundPool.h"
#include "WriteSlots.h"
#include "PosixFs.h"
#include "StoreHtml.h"
#include "StoreRender.h"

namespace StoreTask
{
namespace
{
// Measured (M3 bench): at most 3,868 B used (fills, 10-part bursts, 7 kB
// pages); 6 kB keeps > 2 kB free
constexpr uint32_t TASK_STACK = 6144;
constexpr uint32_t OPEN_RETRY_MS = 30000;
// The loop task's priority (1), on its core: FreeRTOS time slicing shares
// the CPU while both are busy. Measured (M3 bench): at priority 3 a bulk
// job (300 records, 15 s without blocking) starved the loop task and the
// task watchdog (10 s) restarted the gateway; a backlog of 180 modem
// records would take ~9 s. The modem task (5) still preempts both.
// Watchdog margin: with time slicing the loop task gets every other tick
// while the StoreTask is busy, so its watchdog (10 s) is fed within one
// loop pass (measured < 0.1 s during the fills); a single file operation
// (<= 0.9 s, LittleFS allocator) does not block the loop task unless it
// waits for the same LittleFS lock (FileSystem::refresh, <= 0.6 s)
constexpr UBaseType_t TASK_PRIORITY = 1;
constexpr BaseType_t TASK_CORE = 1;
constexpr size_t POOL = 8;         // received records waiting to be stored
constexpr size_t READ_SLOTS = 4;   // read jobs (design 2: 4 x ~64 B)
constexpr size_t FN_SLOTS = 2;     // function jobs (bench / admin)
constexpr uint8_t NOTIFY_INDEX = 0xC0; // the notification job (one at a time)
constexpr uint32_t IDLE_WAIT_MS = 500;
constexpr uint32_t SEND_JOB_MAX_MS = 360000; // > the modem task's worst CMGS path (~300 s)

Logger *log_ = nullptr;
TaskHandle_t task_ = nullptr;
QueueHandle_t hiQ_ = nullptr; // inbound pool slot indices
QueueHandle_t loQ_ = nullptr; // job indices (read: 0..3, write: 0x40 | i, function: 0x80 | i)

Store::PosixFs fs_;
Store::MessageStore store_(fs_);
// The shared render buffer (design 2): one page at a time, copied out
alignas(8) char render_[RENDER_BUFFER];

std::atomic<bool> ready_{false};
std::atomic<bool> stopping_{false};
std::atomic<bool> idle_{true};

portMUX_TYPE viewMux_ = portMUX_INITIALIZER_UNLOCKED;
View view_;

// --- inbound pool ----------------------------------------------------------------------------
using Pool = Store::InboundPool<POOL, Pdu::MAX_TPDU>;
Pool pool_;

// --- read jobs -------------------------------------------------------------------------------
enum : uint8_t
{
    R_FREE,
    R_CLAIMED,
    R_PENDING,
    R_RUNNING,
    R_DONE,
    R_ABANDONED,
};
struct ReadSlot
{
    std::atomic<uint8_t> state{R_FREE};
    ReadParams p;
    uint8_t *data = nullptr;
    uint32_t len = 0;
    int16_t status = 0;
};
ReadSlot reads_[READ_SLOTS];

std::mutex fnMtx_;
std::shared_ptr<Job> fn_[FN_SLOTS];

void (*statusSource_)(Api::StatusInput &) = nullptr;
void (*costSource_)(Api::CostSettings &) = nullptr;
#if defined(SMSGW_BENCH_TESTS)
bool (*benchAllow_)(const char *) = nullptr;
#endif

// --- write jobs ------------------------------------------------------------------------------
// The state machine and the body hand-over: Store/WriteSlots.h (the
// request's own heap block, design 7: no second 4 kB copy; freed in this
// task - after the job ran, or when a cancelled slot is taken off the queue)
void freeBlock(void *p)
{
    free(p);
}
using Writes = Store::WriteSlots<WRITE_SLOTS, WriteParams, Api::Reply, WRITE_REPLY>;
Writes writes_(freeBlock);

// The write job's scratch in the render buffer: the node table, then the
// part buffers (Api/StoreOps.h Workspace)
constexpr size_t NODE_COUNT = 96; // ack: 1 object + 1 array + 50 ids; POST /sms: 9 members
constexpr size_t NODES_BYTES = NODE_COUNT * sizeof(Api::JNode);
constexpr size_t PARTS_OFFSET = (NODES_BYTES + 7) & ~(size_t)7;
static_assert(PARTS_OFFSET + PduSubmit::MAX_PARTS * sizeof(PduSubmit::Part) <= RENDER_BUFFER,
              "the write job's node table and parts fit the render buffer");

// --- sending ---------------------------------------------------------------------------------
std::shared_ptr<Modem::SendJob> job_;
uint32_t jobId_ = 0;
uint8_t jobPart_ = 0;
uint32_t jobSince_ = 0;
#if defined(SMSGW_BENCH_TESTS)
// Bench builds start with the real sending paused: a fault-injection
// restart must never send a test message by itself (POST
// /diag/bench/store action=hold on=0 releases it)
std::atomic<bool> holdSends_{true};
#else
std::atomic<bool> holdSends_{false};
#endif

#if defined(SMSGW_BENCH_TESTS)
std::mutex faultMtx_;
char faultPoint_[24] = "";
int faultLeft_ = 0;
#endif

// --- notifications ---------------------------------------------------------------------------
std::atomic<NotifyJob *> notify_{nullptr}; // the job in flight (one at a time)
std::mutex wantMtx_;
uint8_t wantChannels_ = 0;
uint8_t wantClasses_[Notify::CHANNELS] = {};
std::atomic<bool> wantChanged_{false};

// Counters of the task (copied into the view)
uint32_t inMax_ = 0, inLast_ = 0, readMax_ = 0, hkMax_ = 0;
uint32_t readJobs_ = 0, readLow_ = 0, sends_ = 0, writeJobs_ = 0, writeMax_ = 0;
uint32_t lastOpenTry_ = 0;
std::atomic<uint32_t> readRefusedA_{0};
uint32_t rebuildMs_ = 0;

Store::Clock now()
{
    Store::Clock c;
    const time_t t = time(nullptr);
    c.epoch = t > 1700000000 ? (uint32_t)t : 0; // no NTP / network time yet: no wall clock
    c.uptimeS = (uint32_t)(esp_timer_get_time() / 1000000);
    return c;
}

void storeLog(void *, int level, const char *text)
{
    log_->logf(level >= 2 ? LogLevel::ERROR : level == 1 ? LogLevel::WARNING : LogLevel::INFO, "%s", text);
}

void publish()
{
    View v;
    v.st = store_.stats();
    v.st.rebuildMs = rebuildMs_;
    const Store::Clock c = now();
    v.st.costHour = store_.cost().hour(Store::Cost::KEYS, c.epoch);
    v.st.costDay = store_.cost().day(Store::Cost::KEYS, c.epoch);
    v.opened = true;
    v.openFailed = !store_.ready();
    v.stackFree = uxTaskGetStackHighWaterMark(nullptr);
    v.poolUsed = (uint32_t)pool_.used();
    v.inMaxMs = inMax_;
    v.inLastMs = inLast_;
    v.readMaxMs = readMax_;
    v.housekeepMaxMs = hkMax_;
    v.longestWriteMs = fs_.longestWriteMs();
    v.readJobs = readJobs_;
    v.readRefused = readRefusedA_.load();
    v.readLowMemory = readLow_;
    v.ackRetries = pool_.ackRetries;
    v.inIoRetries = pool_.storeRetries;
    v.sendsStarted = sends_;
    v.sendsHeld = holdSends_;
    const Store::EventQueue &q = store_.events();
    v.events = (uint32_t)q.count();
    v.eventNext = q.nextId();
    v.eventChannels = q.channels();
    for (size_t c = 0; c < Notify::CHANNELS; c++)
    {
        v.backlog[c] = q.backlog(c);
        v.dropped[c] = q.dropped(c);
    }
    portENTER_CRITICAL(&viewMux_);
    view_ = v;
    portEXIT_CRITICAL(&viewMux_);
}

class Sink : public Modem::InboundSink
{
public:
    bool deliver(const Modem::InboundRecord &r) override
    {
        if (!hiQ_)
        {
            return false;
        }
        // Not ready (rebuilding, or the store did not open): refused, the
        // modem task offers it again at its next list
        const int i = pool_.offer((uint8_t)r.storage, r.index, r.hash, r.tpdu, r.tpduLen, ready_.load());
        if (i < 0)
        {
            return false;
        }
        const uint8_t idx = (uint8_t)i;
        if (xQueueSend(hiQ_, &idx, 0) != pdTRUE)
        {
            pool_.unclaim(i);
            return false;
        }
        xTaskNotifyGive(task_);
        return true;
    }
};
Sink sink_;

bool storeSlot(Pool::Slot &s)
{
    const uint32_t t0 = millis();
    const Store::MessageStore::InResult r = store_.storeInbound(s.tpdu, s.len, s.storage, now());
    const uint32_t dt = millis() - t0;
    inLast_ = dt;
    inMax_ = dt > inMax_ ? dt : inMax_;
    switch (r)
    {
    case Store::MessageStore::InResult::Stored:
    case Store::MessageStore::InResult::Duplicate:
    case Store::MessageStore::InResult::Report:
        return true;
    default:
        if (s.tries == 0 || s.tries % 10 == 9)
        {
            log_->logf(LogLevel::ERROR, "Store: a received record (%s %u) is not stored yet - kept, retried every 30 s",
                       Modem::storageName((Modem::Storage)s.storage), s.index);
        }
        return false;
    }
}

bool ackSlot(Pool::Slot &s)
{
    return (Modem::Storage)s.storage == Modem::Storage::Direct ||
           Modem::ack((Modem::Storage)s.storage, s.index, s.hash);
}

// The cases of runRead with large locals, not inlined: their frames are
// not on the stack while an inbox / sent page goes down into LittleFS
// (StoreTask stack 6 kB, M4 bench: the deepest path)
__attribute__((noinline)) int badCursor(Store::JsonOut &o)
{
    Api::Reply rp;
    char e[160];
    Api::errorReply(Api::Err::InvalidCursor, "the cursor is not one of this gateway (or the store was reset)", e,
                    sizeof(e), rp);
    o.rollback(0);
    o.raw(e);
    return rp.status;
}

__attribute__((noinline)) void renderStatusJob(Store::JsonOut &o, const Store::Clock &c)
{
    Api::StatusInput in;
    if (statusSource_)
    {
        statusSource_(in);
    }
    in.sendsHeld = holdSends_;
    Api::renderStatus(store_, in, c, o);
}

__attribute__((noinline)) void renderDiagJob(Store::JsonOut &o)
{
    Store::renderStoreDiag(store_, o);
    // + the task's own figures (latencies in ms, stack, pool)
    if (!o.overflow() && o.size() > 1)
    {
        o.rollback(o.size() - 1); // the closing brace
        char t[400];
        const uint32_t used = (uint32_t)pool_.used();
        snprintf(t, sizeof(t),
                 ",\"task\":{\"stackFree\":%lu,\"poolUsed\":%lu,\"storeMaxMs\":%lu,\"storeLastMs\":%lu,"
                 "\"readMaxMs\":%lu,\"housekeepMaxMs\":%lu,\"longestWriteMs\":%lu,\"readJobs\":%lu,"
                 "\"readRefused\":%lu,\"readLowMemory\":%lu,\"ackRetries\":%lu,\"ioRetries\":%lu,"
                 "\"sendsStarted\":%lu,\"sendsHeld\":%s,\"inFlight\":%s,\"writeJobs\":%lu,\"writeMaxMs\":%lu}}",
                 (unsigned long)uxTaskGetStackHighWaterMark(nullptr), (unsigned long)used,
                 (unsigned long)inMax_, (unsigned long)inLast_, (unsigned long)readMax_,
                 (unsigned long)hkMax_, (unsigned long)fs_.longestWriteMs(), (unsigned long)readJobs_,
                 (unsigned long)readRefusedA_.load(), (unsigned long)readLow_, (unsigned long)pool_.ackRetries,
                 (unsigned long)pool_.storeRetries, (unsigned long)sends_, holdSends_ ? "true" : "false",
                 job_ ? "true" : "false", (unsigned long)writeJobs_, (unsigned long)writeMax_);
        o.raw(t);
    }
}

// The admin interface's message pages (Store/StoreHtml.h) into the render
// buffer. Returns the page length (0 with status 404 / 503 / 400: the web
// layer shows why)
size_t runUiRead(const ReadParams &p, const Store::Clock &c, int &status)
{
    Store::HtmlOut h(render_, sizeof(render_));
    if (!store_.ready())
    {
        status = 503;
        return 0;
    }
    bool ok = true;
    switch (p.kind)
    {
    case Read::UiInbox:
    {
        Store::UiInQuery q;
        q.before = p.a;
        ok = Store::htmlInbox(store_, q, store_.scratch(), h);
        break;
    }
    case Read::UiInboxOne:
        if (!Store::htmlInboxOne(store_, p.a, store_.scratch(), h))
        {
            status = 404;
            return 0;
        }
        break;
    case Read::UiSent:
    {
        Store::UiOutQuery q;
        q.instance = store_.stats().instanceId;
        if (p.cursor[0] && !Api::decodeCursor(q.instance, p.cursor, q.cursorSeg, q.cursorOrd))
        {
            status = 400;
            return 0;
        }
        ok = Store::htmlSent(store_, q, c, store_.scratch(), h);
        break;
    }
    case Read::UiSms:
        if (!Store::htmlSms(store_, p.a, c, store_.scratch(), h))
        {
            status = 404;
            return 0;
        }
        break;
    default:
        status = 404;
        return 0;
    }
    if (!ok || h.overflow())
    {
        status = 503; // cannot happen (pages end early); never a torn page
        return 0;
    }
    return h.size();
}

void runRead(uint8_t i)
{
    ReadSlot &r = reads_[i];
    uint8_t expect = R_PENDING;
    if (!r.state.compare_exchange_strong(expect, R_RUNNING))
    {
        if (expect == R_ABANDONED)
        {
            r.state = R_FREE;
        }
        return;
    }
    const uint32_t t0 = millis();
    Store::JsonOut o(render_, sizeof(render_));
    const Store::Clock c = now();
    bool found = true;
    int status = 200;
    size_t htmlLen = SIZE_MAX; // the length of an HTML page (Ui*), else the JSON writer's
    if (r.p.kind >= Read::UiInbox)
    {
        htmlLen = runUiRead(r.p, c, status);
    }
    else if (!store_.ready())
    {
        o.raw("{\"error\":{\"code\":\"not_ready\",\"message\":\"the message store is being rebuilt\"}}");
        status = 503;
    }
    else
    {
        switch (r.p.kind)
        {
        case Read::Inbox:
        {
            Store::InboxQuery q;
            q.sinceId = r.p.a;
            q.limit = r.p.limit;
            q.unackedOnly = r.p.flag;
            Store::renderInbox(store_, q, c, store_.scratch(), o);
            break;
        }
        case Read::InboxOne:
            found = Store::renderInboxOne(store_, r.p.a, r.p.flag, c, store_.scratch(), o);
            break;
        case Read::Sent:
        {
            Store::SentQuery q;
            q.instance = store_.stats().instanceId;
            q.limit = r.p.limit;
            memcpy(q.ref, r.p.ref, sizeof(q.ref));
            q.from = r.p.from;
            q.to = r.p.to;
            if (r.p.cursor[0] && !Api::decodeCursor(q.instance, r.p.cursor, q.cursorSeg, q.cursorOrd))
            {
                status = badCursor(o);
                break;
            }
            Store::renderSent(store_, q, c, store_.scratch(), o);
            break;
        }
        case Read::Status:
            renderStatusJob(o, c);
            break;
        case Read::Sms:
            found = Store::renderSms(store_, r.p.a, c, store_.scratch(), o);
            break;
        case Read::Active:
            Store::renderActive(store_, c, o);
            break;
        case Read::Diag:
            renderDiagJob(o);
            break;
        }
        if (!found)
        {
            o.rollback(0);
            o.raw("{\"error\":{\"code\":\"not_found\",\"message\":\"not found (evicted or never existed)\"}}");
            status = 404;
        }
        else if (o.overflow())
        {
            // Cannot happen (pages end early with has_more); never a torn page
            o.rollback(0);
            o.raw("{\"error\":{\"code\":\"low_memory\",\"message\":\"the page did not fit\"}}");
            status = 503;
        }
    }
    // The page gets its own allocation (HeapGuard); the render buffer is free again
    const size_t len = htmlLen != SIZE_MAX ? htmlLen : o.size();
    uint8_t *copy = nullptr;
    // + what the responses going out now may still take (HeapGuard::streaming)
    if (HeapGuard::admit(HeapGuard::usable(),
                         len + HeapGuard::BASE_RESERVE + HeapGuard::extraReserve() + HeapGuard::streamingGrowth(), len,
                         0, 1) ==
        HeapGuard::Admit::Ok)
    {
        copy = (uint8_t *)malloc(len ? len : 1);
    }
    if (copy)
    {
        memcpy(copy, render_, len);
        r.data = copy;
        r.len = (uint32_t)len;
        r.status = (int16_t)status;
    }
    else
    {
        readLow_++;
        r.data = nullptr;
        r.len = 0;
        r.status = 503;
    }
    readJobs_++;
    const uint32_t dt = millis() - t0;
    readMax_ = dt > readMax_ ? dt : readMax_;
    expect = R_RUNNING;
    if (!r.state.compare_exchange_strong(expect, R_DONE))
    {
        free(r.data); // the caller left
        r.data = nullptr;
        r.state = R_FREE;
    }
}

void runWrite(uint8_t i)
{
    if (!writes_.begin(i))
    {
        return; // cancelled before it started (its block freed): nothing written
    }
    Writes::Slot &w = writes_.slot(i);
    // From here the job is not cancelled any more: it is written and answered
    const uint32_t t0 = millis();
    const Store::Clock c = now();
    Api::Workspace ws;
    ws.nodes = reinterpret_cast<Api::JNode *>(render_);
    ws.nodeCount = NODE_COUNT;
    ws.parts = reinterpret_cast<PduSubmit::Part *>(render_ + PARTS_OFFSET);
    Api::Reply rp;
    char *body = w.body;
    const size_t len = w.bodyLen;
    char *out = w.out;
    const size_t cap = sizeof(w.out);
    switch (w.p.kind)
    {
    case Write::PostSms:
    {
        if (FlashPermit::quiesced())
        {
            Api::errorReply(Api::Err::Maintenance, "a firmware upload is running - try again after it", out, cap, rp);
            break;
        }
        // Static: this runs only in the StoreTask, and the context (with
        // its cost settings, ~450 B with the copy) stays off the 6 kB stack
        static Api::PostCtx ctx;
        ctx.idemKey = nullptr;
        ctx.idemLen = 0;
        ctx.keySlot = w.p.keySlot;
        ctx.keyUid = w.p.keyUid;
        ctx.keyHourLimit = w.p.keyHourLimit;
        ctx.keyDayLimit = w.p.keyDayLimit;
        if (costSource_)
        {
            costSource_(ctx.cost);
        }
        else
        {
            ctx.cost = Api::CostSettings();
        }
        if (w.p.hasIdem)
        {
            ctx.idemKey = w.p.idem;
            ctx.idemLen = w.p.idemLen;
        }
        ctx.concatRef = (uint8_t)esp_random();
#if defined(SMSGW_BENCH_TESTS)
        ctx.benchAllowed = benchAllow_;
#endif
        Api::postSms(store_, c, ctx, body, len, ws, out, cap, rp);
        break;
    }
    case Write::Cancel:
        Api::cancelSms(store_, c, w.p.id, out, cap, rp);
        break;
    case Write::Ack:
        Api::ackInbox(store_, body, len, ws, out, cap, rp);
        break;
#if defined(SMSGW_BENCH_TESTS)
    case Write::BenchHold:
    {
        // Bench builds: {"held": true|false} releases / holds the real sending
        Api::JsonDoc doc(ws.nodes, ws.nodeCount);
        const Api::JNode *h = nullptr;
        if (body && doc.parse(body, len) == Api::JErr::None)
        {
            h = doc.member(doc.root(), "held");
        }
        if (!h || h->type != Api::JType::Bool || doc.root()->count != 1)
        {
            Api::errorReply(Api::Err::InvalidRequest, "body: {\"held\": true | false}", out, cap, rp);
            break;
        }
        const bool held = h->boolean;
        holdSends_ = held;
        log_->logf(LogLevel::WARNING, "BENCH: real sending %s through the API", held ? "held" : "released");
        const int n = snprintf(out, cap, "{\"sending_held\":%s}", held ? "true" : "false");
        rp.status = 200;
        rp.len = n > 0 ? (size_t)n : 0;
        break;
    }
#endif
    }
    // The body is used up (the store copied what it keeps): freed here
    writes_.bodyDone(i);
    if (rp.len == 0 || rp.len >= cap)
    {
        Api::errorReply(Api::Err::LowMemory, "the reply did not fit", out, cap, rp);
    }
    out[rp.len] = '\0';
    w.replyLen = rp.len;
    w.reply = rp;
    writeJobs_++;
    const uint32_t dt = millis() - t0;
    writeMax_ = dt > writeMax_ ? dt : writeMax_;
    writes_.finish(i); // DONE (or freed: the caller abandoned it meanwhile)
}

void runFn(uint8_t i)
{
    std::shared_ptr<Job> j;
    {
        std::lock_guard<std::mutex> l(fnMtx_);
        j = fn_[i];
        fn_[i].reset();
    }
    if (!j)
    {
        return;
    }
    j->work(*j, store_, now());
    j->done = true;
}

Store::SendOutcome outcomeOf(const Modem::SendJob &j)
{
    Store::SendOutcome o;
    const Modem::SendJob::Outcome &x = j.outcome[0];
    o.attempted = x.attempted && !j.error[0];
    o.result = x.result;
    o.beforePrompt = x.beforePrompt;
    o.mr = x.mr;
    o.cms = x.cms;
    o.cme = x.cme;
    return o;
}

// The part in flight finished: its result goes to the store
bool collectSend()
{
    if (!job_ || !job_->done.load())
    {
        if (job_ && millis() - jobSince_ > SEND_JOB_MAX_MS)
        {
            // The modem task never finished it: unknown (never sent again)
            log_->logf(LogLevel::ERROR, "Store: no result for message %lu part %u - unknown", (unsigned long)jobId_,
                       jobPart_ + 1);
            Store::SendOutcome o;
            o.attempted = true;
            o.result = CmsClass::Result::Ambiguous;
            store_.sendResult(jobId_, jobPart_, o, now());
            job_.reset();
            return true;
        }
        return false;
    }
    store_.sendResult(jobId_, jobPart_, outcomeOf(*job_), now());
    job_.reset();
    return true;
}

// The next part to the modem task (one at a time)
bool startSend()
{
    if (job_ || stopping_ || holdSends_ || !store_.ready() || FlashPermit::quiesced() || !Modem::status().sendReady)
    {
        return false;
    }
    auto j = std::make_shared<Modem::SendJob>();
    uint32_t id;
    uint8_t part;
    if (!store_.beginSend(now(), j->parts[0], id, part))
    {
        return false;
    }
    j->count = 1;
    j->notify = task_;
    const char *why = nullptr;
    jobId_ = id;
    jobPart_ = part;
    jobSince_ = millis();
    if (!Modem::send(j, &why))
    {
        // Refused before anything was written: queued again, no attempt counted
        log_->logf(LogLevel::WARNING, "Store: the modem refused part %u of message %lu (%s)", part + 1,
                   (unsigned long)id, why ? why : "?");
        Store::SendOutcome o;
        store_.sendResult(id, part, o, now());
        return true;
    }
    job_ = j;
    sends_++;
    return true;
}

// The settings' wishes into the store (before it opens, then at every change)
void applyWanted()
{
    uint8_t ch, cls[Notify::CHANNELS];
    {
        std::lock_guard<std::mutex> l(wantMtx_);
        ch = wantChannels_;
        memcpy(cls, wantClasses_, sizeof(cls));
        wantChanged_ = false;
    }
    store_.setNotifyWanted(ch, cls);
}

// The current state of the gateway for the system events' payloads (the
// web layer's status source: modem, heap; static, off the 6 kB stack)
__attribute__((noinline)) void sysState(Notify::SysState &sys)
{
    static Api::StatusInput in;
    in = Api::StatusInput();
    if (statusSource_)
    {
        statusSource_(in);
    }
    sys.modemState = in.modemState;
    sys.canSend = in.canSend;
    sys.sim = in.sim;
    sys.op = in.op;
    sys.meUsed = in.meUsed;
    sys.meTotal = in.meTotal;
    sys.fsUsedPct = FileSystem::usedPercent();
    sys.storageError = store_.stats().alarmStorage;
}

__attribute__((noinline)) void runNotify()
{
    NotifyJob *j = notify_.load();
    if (!j || j->state.load() != NotifyJob::PENDING)
    {
        return;
    }
    const Store::Clock c = now();
    Store::EventQueue &q = store_.eventsRW();
    const uint8_t ch = j->channel < Notify::CHANNELS ? j->channel : 0;
    j->ok = store_.ready();
    if (j->ok)
    {
        static Notify::SysState sys; // the strings point into the status source's static copy
        sys = Notify::SysState();
        Notify::Header h;
        h.instance = store_.stats().instanceId;
        h.fw = FIRMWARE_VERSION;
        switch (j->kind)
        {
        case NotifyJob::Kind::Batch:
            sysState(sys);
            j->batch.channel = ch;
            j->batch.from = q.cursor(ch);
            Notify::renderBatch(store_, j->batch, h, sys, c, store_.scratch(), j->buf, j->cap, j->batchRes);
            q.setInflight(ch, j->batchRes.events ? j->batchRes.lastId : 0);
            break;
        case NotifyJob::Kind::Mail:
            sysState(sys);
            j->mail.from = q.cursor(ch);
            Notify::renderMail(store_, j->mail, h, sys, c, store_.scratch(), render_, sizeof(render_), j->buf,
                               j->cap, j->mailRes);
            q.setInflight(ch, j->mailRes.len ? j->mailRes.eventId : 0);
            break;
        case NotifyJob::Kind::Done:
            j->ok = store_.notifyDone(ch, j->next);
            q.setInflight(ch, 0);
            break;
        case NotifyJob::Kind::Skip:
        {
            uint32_t n = 0;
            for (uint32_t id = q.firstAtOrAfter(q.cursor(ch)); id < q.nextId(); id++)
            {
                const Store::QEvent *e = q.get(id);
                n += e && e->type && (Notify::evClass((Notify::Ev)e->type) & j->classes);
            }
            j->skipped = n;
            j->ok = n == 0 || store_.notifyDone(ch, q.nextId());
            q.setInflight(ch, 0);
            break;
        }
        }
    }
    j->cursor = q.cursor(ch);
    j->backlog = q.backlog(ch);
    notify_.store(nullptr);
    j->state.store(NotifyJob::DONE, std::memory_order_release);
}

// System events from the state of the modem and the storage (design 5.5),
// once a second; an edge raises an event once until it clears
__attribute__((noinline)) void notifyEdges(const Store::Clock &c)
{
    static Modem::Status m; // off the stack
    static bool upOnce = false, downSent = false, simSent = false, meSent = false, qSent = false, fsSent = false,
                ioSent = false;
    static uint32_t downSince = 0;
    if (!store_.ready())
    {
        return;
    }
    m = Modem::status();
    // modem.down: not able to send for 60 s once it was up (5 min after
    // the start: the modem takes ~30 s to register); a firmware upload's
    // quiesce or a disabled modem is no outage
    const bool off = m.state == Modem::State::Disabled;
    const bool up = off || m.quiesced || (m.state == Modem::State::Ready && m.sendReady);
    if (up)
    {
        if (downSent && !off)
        {
            store_.notifyEvent(Notify::Ev::ModemUp, 0, 0, c);
        }
        downSent = off ? downSent : false;
        downSince = 0;
        upOnce = upOnce || !off;
    }
    else
    {
        if (!downSince)
        {
            downSince = c.uptimeS ? c.uptimeS : 1;
        }
        if (!downSent && c.uptimeS - downSince >= (upOnce ? 60u : 300u))
        {
            downSent = store_.notifyEvent(Notify::Ev::ModemDown, 0, 0, c) || !store_.wants(Notify::Ev::ModemDown);
        }
    }
    // sim.error: the modem answered about its SIM and it is not ready
    const bool simBad = m.sim[0] && strcmp(m.sim, "ready") != 0 && m.state != Modem::State::Off &&
                        m.state != Modem::State::Disabled;
    if (simBad && !simSent)
    {
        simSent = store_.notifyEvent(Notify::Ev::SimError, 0, 0, c) || !store_.wants(Notify::Ev::SimError);
    }
    simSent = simSent && simBad;
    const bool meFull = m.meTotal > 0 && m.meUsed >= m.meTotal;
    if (meFull && !meSent)
    {
        meSent = store_.notifyEvent(Notify::Ev::StorageModemFull, 0, 0, c) ||
                 !store_.wants(Notify::Ev::StorageModemFull);
    }
    meSent = meSent && meFull;
    const bool qFull = store_.outbox().count() >= Store::Outbox::CAPACITY;
    if (qFull && !qSent)
    {
        qSent = store_.notifyEvent(Notify::Ev::QueueFull, 0, 0, c) || !store_.wants(Notify::Ev::QueueFull);
    }
    qSent = qSent && qFull;
    const bool fsFull = FileSystem::usedPercent() >= 90;
    if (fsFull && !fsSent)
    {
        fsSent = store_.notifyEvent(Notify::Ev::StorageFull, 0, (uint8_t)Notify::StorageReason::Partition, c) ||
                 !store_.wants(Notify::Ev::StorageFull);
    }
    fsSent = fsSent && fsFull;
    const bool io = store_.stats().alarmStorage;
    static uint32_t ioRetryAt = 0;
    if (io && !ioSent && (int32_t)(c.uptimeS - ioRetryAt) >= 0)
    {
        // Logged only if the storage takes it (likely not while writes fail):
        // tried again after 60 s, not every second (each try is
        // another failing append); the alarm is in /status anyway
        ioSent = store_.notifyEvent(Notify::Ev::StorageFull, 0, (uint8_t)Notify::StorageReason::WriteError, c) ||
                 !store_.wants(Notify::Ev::StorageFull);
        ioRetryAt = c.uptimeS + 60;
    }
    ioSent = ioSent && io;
}

void faultHook(const char *point)
{
#if defined(SMSGW_BENCH_TESTS)
    bool fire = false;
    {
        std::lock_guard<std::mutex> l(faultMtx_);
        if (faultPoint_[0] && strcmp(point, faultPoint_) == 0 && --faultLeft_ <= 0)
        {
            faultPoint_[0] = '\0';
            fire = true;
        }
    }
    if (fire)
    {
        log_->logf(LogLevel::WARNING, "BENCH: fault point %s - restarting now", point);
        Serial.flush();
        esp_restart();
    }
#else
    (void)point;
#endif
}

void taskMain(void *)
{
    store_.setLog(storeLog, nullptr);
    Store::setFaultHook(faultHook);
    const uint32_t t0 = millis();
    uint64_t fresh = ((uint64_t)esp_random() << 32) | esp_random();
    if (!fresh)
    {
        fresh = 1;
    }
    applyWanted(); // the boot repair of a lost sms.received needs it
    bool ok = FileSystem::mounted() && store_.open(now(), fresh);
    const uint32_t rebuild = millis() - t0;
    rebuildMs_ = rebuild;
    store_.setRebuildMs(rebuild);
    if (ok)
    {
        log_->logf(LogLevel::INFO, "Store: rebuilt in %lu ms", (unsigned long)rebuild);
    }
    else
    {
        log_->error(FileSystem::mounted() ? "Store: the message store did not open (I/O error) - nothing is stored"
                                          : "Store: LittleFS not mounted - nothing is stored");
    }
    ready_ = ok;
    publish();
    uint32_t lastPublish = 0;
    lastOpenTry_ = millis();
    for (;;)
    {
        bool did = false;
        idle_ = false;
        // A store that did not open (an I/O error proves nothing about the
        // data: nothing was repaired) is opened again every 30 s
        if (!store_.ready() && FileSystem::mounted() && millis() - lastOpenTry_ >= OPEN_RETRY_MS)
        {
            lastOpenTry_ = millis();
            const uint32_t o0 = millis();
            if (store_.open(now(), fresh))
            {
                rebuildMs_ = millis() - o0;
                store_.setRebuildMs(rebuildMs_);
                log_->logf(LogLevel::WARNING, "Store: opened at a later try (rebuilt in %lu ms)",
                           (unsigned long)rebuildMs_);
            }
        }
        ready_ = store_.ready();
        if (wantChanged_.load())
        {
            applyWanted();
        }
        // 1. the modem first: received records, the part in flight
        uint8_t idx;
        while (xQueueReceive(hiQ_, &idx, 0) == pdTRUE)
        {
            did = pool_.process(idx, millis(), storeSlot, ackSlot) || did;
        }
        did = collectSend() || did;
        did = pool_.retry(millis(), storeSlot, ackSlot) || did;
        // 2. one job
        if (xQueueReceive(loQ_, &idx, 0) == pdTRUE)
        {
            if (idx == NOTIFY_INDEX)
            {
                runNotify();
            }
            else if (idx & 0x80)
            {
                runFn(idx & 0x7F);
            }
            else if (idx & 0x40)
            {
                if ((idx & 0x3F) < WRITE_SLOTS)
                {
                    runWrite(idx & 0x3F);
                }
            }
            else if (idx < READ_SLOTS)
            {
                runRead(idx);
            }
            did = true;
        }
        // 3. sending, then housekeeping (not while a firmware is written)
        if (!did && !stopping_)
        {
            did = startSend();
        }
        if (!did && !stopping_ && store_.ready() && !FlashPermit::quiesced())
        {
            const uint32_t h0 = millis();
            did = store_.housekeeping(now());
            const uint32_t dt = millis() - h0;
            hkMax_ = dt > hkMax_ ? dt : hkMax_;
        }
        if (did || millis() - lastPublish > 1000)
        {
            if (millis() - lastPublish > 1000)
            {
                notifyEdges(now());
            }
            publish();
            lastPublish = millis();
        }
        if (!did)
        {
            idle_ = !job_;
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(IDLE_WAIT_MS));
        }
    }
}
} // namespace

void begin(Logger &logger)
{
    log_ = &logger;
    hiQ_ = xQueueCreate(POOL, sizeof(uint8_t));
    loQ_ = xQueueCreate(READ_SLOTS + WRITE_SLOTS + FN_SLOTS + 1, sizeof(uint8_t)); // + the notification job
    if (xTaskCreatePinnedToCore(taskMain, "store", TASK_STACK, nullptr, TASK_PRIORITY, &task_, TASK_CORE) != pdPASS)
    {
        task_ = nullptr;
        logger.error("Store task not created (memory)");
    }
}

Modem::InboundSink *sink()
{
    return &sink_;
}

bool ready()
{
    return ready_;
}

View view()
{
    portENTER_CRITICAL(&viewMux_);
    View v = view_;
    portEXIT_CRITICAL(&viewMux_);
    return v;
}

int submitRead(const ReadParams &p)
{
    if (!task_)
    {
        return -1;
    }
    for (size_t i = 0; i < READ_SLOTS; i++)
    {
        uint8_t expect = R_FREE;
        if (!reads_[i].state.compare_exchange_strong(expect, R_CLAIMED))
        {
            continue;
        }
        reads_[i].p = p;
        reads_[i].data = nullptr;
        reads_[i].len = 0;
        reads_[i].status = 0;
        reads_[i].state = R_PENDING;
        const uint8_t idx = (uint8_t)i;
        if (xQueueSend(loQ_, &idx, 0) != pdTRUE)
        {
            reads_[i].state = R_FREE;
            break;
        }
        xTaskNotifyGive(task_);
        return (int)i;
    }
    readRefusedA_++;
    return -1;
}

Poll poll(int slot, const uint8_t **data, size_t *len, int *status)
{
    if (slot < 0 || slot >= (int)READ_SLOTS || reads_[slot].state.load() != R_DONE)
    {
        return Poll::Pending;
    }
    *data = reads_[slot].data;
    *len = reads_[slot].len;
    *status = reads_[slot].status;
    return Poll::Done;
}

bool take(int slot, uint8_t **data, size_t *len, int *status)
{
    if (slot < 0 || slot >= (int)READ_SLOTS || reads_[slot].state.load() != R_DONE)
    {
        return false;
    }
    ReadSlot &r = reads_[slot];
    *data = r.data;
    *len = r.len;
    *status = r.status;
    r.data = nullptr;
    r.state = R_FREE; // only the caller moves a DONE slot on
    return true;
}

void release(int slot)
{
    if (slot < 0 || slot >= (int)READ_SLOTS)
    {
        return;
    }
    ReadSlot &r = reads_[slot];
    for (;;)
    {
        uint8_t s = r.state.load();
        if (s == R_DONE)
        {
            free(r.data);
            r.data = nullptr;
            r.state = R_FREE;
            return;
        }
        if (s != R_PENDING && s != R_RUNNING)
        {
            return;
        }
        if (r.state.compare_exchange_strong(s, R_ABANDONED))
        {
            return; // the task frees it
        }
    }
}

void setStatusSource(void (*fill)(Api::StatusInput &))
{
    statusSource_ = fill;
}

void setCostSource(void (*get)(Api::CostSettings &))
{
    costSource_ = get;
}

#if defined(SMSGW_BENCH_TESTS)
void setBenchAllow(bool (*allowed)(const char *e164))
{
    benchAllow_ = allowed;
}
#endif

int submitWrite(const WriteParams &p, void *block, char *body, size_t len)
{
    if (!task_ || len > WRITE_BODY)
    {
        return -1;
    }
    const int i = writes_.submit(p, block, body, len);
    if (i < 0)
    {
        return -1;
    }
    const uint8_t idx = (uint8_t)(0x40 | i);
    if (xQueueSend(loQ_, &idx, 0) != pdTRUE)
    {
        writes_.unsubmit(i); // cannot happen (the queue holds every slot): the caller keeps the block
        return -1;
    }
    xTaskNotifyGive(task_);
    return i;
}

Poll pollWrite(int slot, const char **data, size_t *len, Api::Reply *reply)
{
    if (!writes_.done(slot))
    {
        return Poll::Pending;
    }
    Writes::Slot &w = writes_.slot((size_t)slot);
    *data = w.out;
    *len = w.replyLen;
    *reply = w.reply;
    return Poll::Done;
}

bool cancelWrite(int slot)
{
    return writes_.cancel(slot);
}

void releaseWrite(int slot)
{
    writes_.release(slot);
}

void abandonWrite(int slot)
{
    writes_.abandon(slot);
}

bool submit(const std::shared_ptr<Job> &job)
{
    if (!task_)
    {
        return false;
    }
    std::lock_guard<std::mutex> l(fnMtx_);
    for (size_t i = 0; i < FN_SLOTS; i++)
    {
        if (!fn_[i])
        {
            const uint8_t idx = (uint8_t)(0x80 | i);
            fn_[i] = job;
            if (xQueueSend(loQ_, &idx, 0) != pdTRUE)
            {
                fn_[i].reset();
                return false;
            }
            xTaskNotifyGive(task_);
            return true;
        }
    }
    return false;
}

void setNotifyWanted(uint8_t channels, const uint8_t classes[Notify::CHANNELS])
{
    {
        std::lock_guard<std::mutex> l(wantMtx_);
        wantChannels_ = channels;
        memcpy(wantClasses_, classes, sizeof(wantClasses_));
    }
    wantChanged_ = true;
    if (task_)
    {
        xTaskNotifyGive(task_);
    }
}

bool submitNotify(NotifyJob *job)
{
    if (!task_ || !ready_.load() || !job)
    {
        return false;
    }
    NotifyJob *expect = nullptr;
    if (!notify_.compare_exchange_strong(expect, job))
    {
        return false;
    }
    job->state.store(NotifyJob::PENDING);
    const uint8_t idx = NOTIFY_INDEX;
    if (xQueueSend(loQ_, &idx, 0) != pdTRUE)
    {
        job->state.store(NotifyJob::FREE);
        notify_.store(nullptr);
        return false;
    }
    xTaskNotifyGive(task_);
    return true;
}

std::shared_ptr<Job> resetKeyCost(uint8_t slot)
{
    auto job = std::make_shared<Job>();
    job->work = [slot](Job &j, Store::MessageStore &s, const Store::Clock &) {
        if (!s.resetKeyCost(slot))
        {
            j.code = 500; // the caller tries again (never cleared before it succeeded)
            log_->logf(LogLevel::WARNING, "Store: the counters of key slot %u were not reset yet (retried)", slot);
        }
    };
    return submit(job) ? job : nullptr;
}

bool prepareRestart(uint32_t timeoutMs)
{
    if (!task_)
    {
        return true;
    }
    stopping_ = true;
    xTaskNotifyGive(task_);
    const uint32_t start = millis();
    while (millis() - start < timeoutMs)
    {
        if (idle_.load())
        {
            return true;
        }
        delay(20);
    }
    return false;
}

uint32_t stackFree()
{
    return task_ ? uxTaskGetStackHighWaterMark(task_) : 0;
}

#if defined(SMSGW_BENCH_TESTS)
bool armFault(const char *point, int occurrence)
{
    bool known = false;
    for (size_t i = 0; i < Store::FAULT_POINT_COUNT; i++)
    {
        known = known || strcmp(point, Store::FAULT_POINTS[i]) == 0;
    }
    if (!known || occurrence < 1)
    {
        return false;
    }
    std::lock_guard<std::mutex> l(faultMtx_);
    snprintf(faultPoint_, sizeof(faultPoint_), "%s", point);
    faultLeft_ = occurrence;
    return true;
}

void holdSends(bool hold)
{
    holdSends_ = hold;
    if (task_)
    {
        xTaskNotifyGive(task_);
    }
}
#endif
} // namespace StoreTask
