/**
 * SMS Gateway Pro
 *
 * StoreTask - the only writer of messages in LittleFS (design 2): one
 * FreeRTOS task (6 kB stack) owns the message store (Store/MessageStore.h)
 * and runs everything that touches it.
 *
 * - Two priorities: requests of the modem task (a received record to
 *   store, the result of a part) before API / bench jobs, so a burst of
 *   reads never delays an AT+CMGD.
 * - Received records (Modem/InboundSink.h): deliver() copies the record
 *   into a pool of 8 slots (Store/InboundPool.h) and wakes the task; it
 *   never blocks, never takes the flash permit (M2 rule) and refuses while
 *   the store is not ready. Once the record is durable the task
 *   acknowledges it (Modem::ack) and the modem task deletes it after a
 *   later complete list confirmed it. An I/O error: no ack (the record
 *   stays in the modem), retried every 30 s without end, alarm
 *   storage.error.
 * - Sending: the task picks the next part (Store/Outbox.h), persists
 *   "sending", hands ONE part to the modem task (Modem::send) and records
 *   the result when the job is done - one part at a time.
 * - Reads: read jobs from a pool of 4 (128 B each) are rendered into the
 *   shared 8 kB render buffer, then copied into an allocation of their
 *   own admitted by HeapGuard::admit; the buffer is free for the next job
 *   at once, and the job slot once the caller took the page.
 * - Writes of the REST API: write jobs from a pool of 2 (each with its
 *   own copy of the body, design 2), parsed and executed here
 *   (Api/StoreOps.h), the reply rendered into the job.
 * - The callers (the AsyncTCP task submits, the loop task polls and
 *   answers: Web/ApiServer.h) never touch the store or the file system.
 * - The flash permit is taken per file operation (Store/PosixFs.h), each
 *   at most one record or 4 kB; housekeeping runs in small steps and not
 *   during quiesce (firmware upload).
 * - At start the store is rebuilt (design 4.5); until then ready() is
 *   false (the API answers 503 not_ready). An open that failed (a read error)
 *   is tried again every 30 s.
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
#include <functional>
#include <memory>

#include "../Api/StoreOps.h"
#include "../Data/Logging.h"
#include "../Modem/InboundSink.h"
#include "../Notify/Render.h"
#include "MessageStore.h"

namespace StoreTask
{
// The shared render buffer (design 2). Design 7: the JSON
// document of the API bodies gets no buffer of its own - a write job puts
// its node table and part buffers into this buffer (Api/JsonIn.h). A read
// job renders into it and copies the page out before it returns; a write
// job parses, encodes and stores before it returns: both run only in the
// StoreTask, one job at a time, so the two uses never overlap
constexpr size_t RENDER_BUFFER = 8192;

// setup(): creates the task (it opens the store); the file system is mounted
void begin(Logger &logger);

// The inbound sink for the modem task
Modem::InboundSink *sink();

// The store is open and rebuilt (any task)
bool ready();

// A copy for the Status page / diagnostics (any task)
struct View
{
    Store::Stats st;
    bool opened = false;   // open() ran
    bool openFailed = false;
    uint32_t stackFree = 0;
    uint32_t poolUsed = 0;     // inbound slots in use
    uint32_t inMaxMs = 0;      // slowest stored received record (ms, incl. eviction)
    uint32_t inLastMs = 0;
    uint32_t readMaxMs = 0;    // slowest read job (render + copy)
    uint32_t housekeepMaxMs = 0;
    uint32_t longestWriteMs = 0; // longest single file operation (permit held)
    uint32_t readJobs = 0, readRefused = 0, readLowMemory = 0;
    uint32_t acksQueued = 0, ackRetries = 0, inIoRetries = 0;
    uint32_t sendsStarted = 0;
    bool sendsHeld = false; // bench: the scheduler is paused
    // The notification event queue (design 5.7)
    uint32_t events = 0, eventNext = 0;
    uint32_t backlog[Notify::CHANNELS] = {}, dropped[Notify::CHANNELS] = {};
    uint8_t eventChannels = 0;
};
View view();

// --- read jobs (AsyncTCP; design 2) -----------------------------------------------------------
enum class Read : uint8_t
{
    Inbox,    // a = since_id, limit, flag = unacked only
    InboxOne, // a = id, flag = raw
    Sent,     // a = cursor segment, b = cursor ordinal, limit
    Sms,      // a = id
    Active,
    Diag,
    Status,   // GET /api/v1/status (the non-store fields from the status source)
    // The admin interface's message pages (HTML, Store/StoreHtml.h; 404 /
    // 503 with an empty page - the web layer says why)
    UiInbox,   // a = before (0 = the newest)
    UiInboxOne, // a = id
    UiSent,    // cursor ("" = the newest, with the queue)
    UiSms,     // a = id
};
struct ReadParams
{
    Read kind = Read::Diag;
    uint32_t a = 0, b = 0;
    uint16_t limit = 20;
    bool flag = false;
    // Sent: the cursor text ("" = from the start; checked in the task
    // against the store's instance id: 400 invalid_cursor), the filters
    char cursor[24] = "";
    char ref[Store::REF_MAX + 1] = "";
    uint32_t from = 0, to = 0;
};
enum class Poll : uint8_t
{
    Pending,
    Done,
};
// -1 = the pool is full (answer 503 + Retry-After)
int submitRead(const ReadParams &p);
// Done: data / len = the page (JSON, or HTML for Ui*), status = HTTP status (200, 400, 404, 503)
Poll poll(int slot, const uint8_t **data, size_t *len, int *status);
// The caller is done with the slot (also when it gave up waiting)
void release(int slot);
// Done: the page's allocation passes to the caller (who frees it with
// free(), e.g. when its response is destroyed) and the slot is free at
// once - a slow client never holds a read job (design 2: the response
// owns its copy). false = not done
bool take(int slot, uint8_t **data, size_t *len, int *status);

// The fields of GET /status that are not the store's (modem, heap, API
// counters): filled in the StoreTask by the web layer's function
void setStatusSource(void (*fill)(Api::StatusInput &));

// --- write jobs (AsyncTCP -> StoreTask -> loop; design 2) ---------------------------------------
// A pool of WRITE_SLOTS jobs; each takes over the request's own heap block
// with the body (no second copy, design 7) and keeps a small reply. State:
// PENDING -> WRITING -> DONE, or PENDING -> CANCELLED (compare-and-swap):
// the task takes a job only by PENDING -> WRITING; the caller's deadline
// answers 503 only when its PENDING -> CANCELLED wins (then nothing was
// written); a job in WRITING always finishes (the write is the point of
// no return). The reply is rendered into the job's buffer; the loop task
// sends it and releases the slot (or releases it unsent when the client
// left: the message stays stored)
constexpr size_t WRITE_SLOTS = 2;          // design 7 fallback 1
constexpr size_t WRITE_BODY = Api::MAX_BODY; // 4 kB (413 above)
constexpr size_t WRITE_REPLY = 256;          // the longest reply: an error envelope (~220 B)
enum class Write : uint8_t
{
    PostSms,   // body
    Cancel,    // id
    Ack,       // body
#if defined(SMSGW_BENCH_TESTS)
    BenchHold, // body {"held": bool}
#endif
};
struct WriteParams
{
    Write kind = Write::PostSms;
    uint32_t id = 0;
    bool flag = false;
    uint8_t keySlot = 0xFF;
    uint32_t keyUid = 0;
    uint32_t keyHourLimit = 0, keyDayLimit = 0;
    char idem[Api::IDEM_KEY_MAX + 1] = ""; // the Idempotency-Key header
    uint8_t idemLen = 0;
    bool hasIdem = false;
};
// The job takes over block (a malloc'ed block holding body; nullptr when
// len is 0): >= 0 = the slot owns and frees it from now on; -1 = the pool is
// full (503 busy + Retry-After: 1), the caller still owns block
int submitWrite(const WriteParams &p, void *block, char *body, size_t len);
// Done: data / len = the reply (JSON), reply = status / Retry-After / replay
Poll pollWrite(int slot, const char **data, size_t *len, Api::Reply *reply);
// PENDING -> CANCELLED. true = won: nothing was or will be written
bool cancelWrite(int slot);
// The caller is done with a DONE job (sent, or the client left)
void releaseWrite(int slot);
// The caller gives up on the job in whatever state and never touches the
// slot again (Store/WriteSlots.h): a pending job is cancelled, one being
// written is freed by the task when it ends, a done one is released
void abandonWrite(int slot);
// The cost settings for POST /sms (read in the task when the job runs)
void setCostSource(void (*get)(Api::CostSettings &));
#if defined(SMSGW_BENCH_TESTS)
// Bench builds: the numbers a bench build may send to (nullptr = any)
void setBenchAllow(bool (*allowed)(const char *e164));
#endif

// --- function jobs (bench / admin actions; run in the task) ----------------------------------
struct Job
{
    std::function<void(Job &, Store::MessageStore &, const Store::Clock &)> work;
    String result; // JSON
    int code = 200;
    std::atomic<bool> done{false};
};
// false = busy (answer 503)
bool submit(const std::shared_ptr<Job> &job);

// A key slot got a new key / lost its key (Web/ApiKeys.h, loop task):
// its sending counters are reset in the task (MessageStore::resetKeyCost,
// persisted by a checkpoint). The job (nullptr = the pool is busy: try
// again later); done with code 200 = reset and persisted, else try again
std::shared_ptr<Job> resetKeyCost(uint8_t slot);

// --- notifications (Notify/NotifyTask.h, design 5.7) ------------------------------------------
// What the channels want (the settings): applied in the task (before the
// store opens, then at every change). classes[c] = Notify::F_* of channel c
void setNotifyWanted(uint8_t channels, const uint8_t classes[Notify::CHANNELS]);

// One job of the notification task at a time (a static object of its
// own, no heap): render the next webhook batch / mail of a channel into
// the task's body buffer, or move a channel's cursor once it is done.
// State: FREE -> PENDING (submitNotify) -> DONE (the task), the caller
// reads the result and sets it FREE
struct NotifyJob
{
    enum class Kind : uint8_t
    {
        Batch, // renderBatch into buf
        Mail,  // renderMail into buf (the render buffer is the text scratch)
        Done,  // notifyDone(channel, next): delivered / given up / passed over
        Skip,  // every queued event of the classes passed over at once (the e-mail's hourly limit)
    };
    enum : uint8_t
    {
        FREE,
        PENDING,
        DONE,
    };
    std::atomic<uint8_t> state{FREE};
    Kind kind = Kind::Batch;
    uint8_t channel = 0;
    uint32_t next = 0;      // Done
    uint8_t classes = 0;    // Skip
    uint32_t skipped = 0;   // Skip: events of the classes passed over
    Notify::BatchReq batch; // Batch (from = the channel's cursor, filled in the task when 0)
    Notify::MailReq mail;   // Mail
    char *buf = nullptr;
    size_t cap = 0;
    // results
    Notify::BatchRes batchRes;
    Notify::MailRes mailRes;
    uint32_t cursor = 0;  // the channel's cursor after the job
    uint32_t backlog = 0; // ... and its backlog
    bool ok = false;      // Done: logged (false = an I/O error, tried again later)
};
// false = the store is not ready / a job is in flight
bool submitNotify(NotifyJob *job);

// A planned restart (loop task, after Modem::prepareRestart): no new
// work, the result of a part in flight recorded. true = idle
bool prepareRestart(uint32_t timeoutMs);

uint32_t stackFree();

#if defined(SMSGW_BENCH_TESTS)
// Bench: restart at the n-th time the store passes the named fault point
bool armFault(const char *point, int occurrence);
// Bench: pause / resume the real sending (fault tests use fake results)
void holdSends(bool hold);
#endif
} // namespace StoreTask
