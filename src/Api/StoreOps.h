/**
 * SMS Gateway Pro
 *
 * StoreOps - what the REST API does inside the StoreTask (design 2: the
 * JSON bodies are parsed there, never on the AsyncTCP stack, and every
 * write goes through the message store's own sequence): POST /sms,
 * POST /sms/{id}/cancel, POST /inbox/ack and the /status page. Pure C++
 * over Store::MessageStore, unit-tested natively against the in-memory
 * file system (test/test_api_store).
 *
 * POST /sms, in this order:
 * 1. the body parsed strictly (Api/JsonIn.h) and validated (Api/Requests.h);
 * 2. idempotency (design 5.3): an entry of this key (hash of the API key's
 *    uid + the header) for a message created within 24 h answers with the
 *    original id and response (202, replay) when the normalised body is
 *    the same, else 422 idempotency_conflict. An entry whose message is
 *    older than 24 h (or no longer in the store: evicted from the archive,
 *    beyond the retention) frees the key. Without a valid clock the age is
 *    unknown and the entry still counts (never a second message);
 * 3. cost protection (Api/Cost.h): number rules, then the limits
 *    (sent this hour / day + still queued + the new parts);
 * 4. the text encoded into parts (PduSubmit), 422 when it cannot be;
 * 5. Store::MessageStore::enqueue: ob/<id> + the "queued" record, both
 *    synced - only then 202 (design 4.1). The outbox full = 503 queue_full.
 * The modem's state plays no part: with the modem down the message is
 * queued (202) and /status shows it (design 5.4).
 *
 * Memory: the node table and the part buffers are given by the caller
 * (the StoreTask puts them into the shared render buffer, see JsonIn.h);
 * the reply is written into the caller's buffer once the body is no
 * longer needed (the job's own buffer).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include "../Store/MessageStore.h"
#include "../Store/StoreRender.h"
#include "Cost.h"
#include "Errors.h"
#include "JsonIn.h"
#include "Requests.h"

namespace Api
{
constexpr uint32_t IDEM_RETENTION_S = 24 * 3600; // design 5.3

// What the handler knows about the request (copied into the write job)
struct PostCtx
{
    uint8_t keySlot = 0xFF; // 0..3 (key_id)
    uint32_t keyUid = 0;
    uint32_t keyHourLimit = 0, keyDayLimit = 0;
    CostSettings cost;
    const char *idemKey = nullptr; // nullptr = no Idempotency-Key header
    size_t idemLen = 0;
    uint8_t concatRef = 0;         // random, for multi-part messages
#if defined(SMSGW_BENCH_TESTS) || !defined(ESP_PLATFORM)
    // Bench builds (and the native tests): only the bench's own test
    // numbers (fails closed). Not in a release build
    bool (*benchAllowed)(const char *e164) = nullptr;
#endif
};

// The answer of a write job, rendered into out
struct Reply
{
    uint16_t status = 500;
    uint32_t retryAfterS = 0; // > 0: a Retry-After header
    bool replay = false;      // Idempotent-Replayed: true
    size_t len = 0;
    Err err = Err::Count;     // the error code (Count = none: a success)
};

// Scratch memory of one write job (in the render buffer on the device)
struct Workspace
{
    JNode *nodes = nullptr;
    size_t nodeCount = 0;
    PduSubmit::Part *parts = nullptr; // PduSubmit::MAX_PARTS
};

// Renders the error e (message) as the reply
void errorReply(Err e, const char *message, char *out, size_t cap, Reply &r, uint32_t retryAfterS = 0);

void postSms(Store::MessageStore &s, const Store::Clock &now, const PostCtx &ctx, char *body, size_t len,
             const Workspace &ws, char *out, size_t cap, Reply &r);
void cancelSms(Store::MessageStore &s, const Store::Clock &now, uint32_t id, char *out, size_t cap, Reply &r);
void ackInbox(Store::MessageStore &s, char *body, size_t len, const Workspace &ws, char *out, size_t cap, Reply &r);

// Parts still queued / being sent in the outbox (all keys, and of key slot)
void pendingParts(const Store::MessageStore &s, uint8_t key, uint32_t &all, uint32_t &ofKey);

// --- GET /status, GET /healthz ---------------------------------------------------------------

// API counters (snapshot of the web layer's atomics)
struct Counters
{
    uint32_t requests = 0;
    uint32_t ok2xx = 0, client4xx = 0, server5xx = 0;
    uint32_t unauthorized = 0, throttled = 0, limited = 0;
    uint32_t sent = 0, replays = 0;
    uint32_t busy = 0, timeout = 0, lowMemory = 0, notReady = 0, queueFull = 0, storageError = 0, maintenance = 0;
};

struct StatusInput
{
    const char *fw = "";
    uint32_t uptimeS = 0;
    // modem (Modem::Status)
    const char *modemState = "off";
    bool canSend = false;
    bool maintenance = false; // quiesce (firmware upload)
    const char *sim = "";
    const char *op = "";
    int regStat = -1;
    const char *regText = "";
    int csq = 99, dbm = 0;
    int meUsed = -1, meTotal = -1;
    bool smscMissing = false;
    // heap (HeapGuard::usable())
    uint32_t heapFree = 0, heapLargest = 0, heapMin = 0;
    bool sendsHeld = false; // bench: sending paused
    Counters counters;
    // The notification channels (Notify/NotifyTask.h): webhook, smtp
    struct Channel
    {
        bool enabled = false;
        const char *state = "disabled";
        uint32_t backlog = 0, delivered = 0, failed = 0, givenUp = 0, dropped = 0, skipped = 0;
        int lastStatus = 0;
        const char *lastError = "";
        uint32_t lastSuccess = 0; // epoch, 0 = none
        uint32_t retryInS = 0;
        const char *transport = "http"; // webhook: http / https; e-mail: plain / starttls / smtps
        const char *verify = nullptr;   // with TLS: bundle / ca / pin / insecure
    } notify[2];
};

void renderStatus(Store::MessageStore &s, const StatusInput &in, const Store::Clock &now, Store::JsonOut &o);

// GET /healthz: 200 when the store is open and has no storage error
// (and the web server answers - this is it); 503 otherwise. The modem is
// not part of it: a gateway with the modem down still accepts and keeps
// messages (design 5.4), and /status has the details
inline bool healthy(bool storeReady, bool storageAlarm)
{
    return storeReady && !storageAlarm;
}
} // namespace Api
