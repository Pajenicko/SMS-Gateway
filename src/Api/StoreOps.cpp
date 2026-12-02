/**
 * SMS Gateway Pro
 *
 * StoreOps - see StoreOps.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "StoreOps.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>

namespace Api
{
void errorReply(Err e, const char *message, char *out, size_t cap, Reply &r, uint32_t retryAfterS)
{
    const ErrInfo &i = errInfo(e);
    r.status = i.status;
    r.retryAfterS = retryAfterS ? retryAfterS : i.retryAfterS;
    r.replay = false;
    r.err = e;
    r.len = envelope(out, cap, e, message);
}

namespace
{
void accepted(char *out, size_t cap, Reply &r, uint32_t id, unsigned parts, uint8_t encoding, bool replay)
{
    const int n = snprintf(out, cap, "{\"id\":%" PRIu32 ",\"status\":\"queued\",\"parts\":%u,\"encoding\":\"%s\"}", id,
                           parts, encoding == (uint8_t)PduSubmit::Encoding::Ucs2 ? "ucs2" : "gsm7");
    r.status = 202;
    r.retryAfterS = 0;
    r.replay = replay;
    r.len = n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

bool parseBody(char *body, size_t len, const Workspace &ws, JsonDoc &doc, char *out, size_t cap, Reply &r)
{
    size_t at = 0;
    const JErr e = doc.parse(body, len, &at);
    if (e != JErr::None)
    {
        char m[112];
        snprintf(m, sizeof(m), "%s (at byte %u)", jerrText(e), (unsigned)at);
        errorReply(Err::InvalidJson, m, out, cap, r);
        return false;
    }
    (void)ws;
    return true;
}
} // namespace

void pendingParts(const Store::MessageStore &s, uint8_t key, uint32_t &all, uint32_t &ofKey)
{
    all = 0;
    ofKey = 0;
    for (size_t i = 0; i < Store::Outbox::CAPACITY; i++)
    {
        const Store::OutEntry &e = s.outbox().slot(i);
        if (!e.id)
        {
            continue;
        }
        uint32_t n = 0;
        for (size_t k = 0; k < e.parts; k++)
        {
            const Store::Part p = e.part(k);
            n += p == Store::Part::Queued || p == Store::Part::Sending;
        }
        all += n;
        if (e.keyId == key)
        {
            ofKey += n;
        }
    }
}

namespace
{
// Everything of POST /sms before the write (parse, validation, idempotency,
// cost protection, encoding). Not inlined: its frame (~0.8 kB) is gone
// before enqueue() goes down into LittleFS (StoreTask stack, 6 kB).
// true = go on and write q / plan; false = r holds the answer
__attribute__((noinline)) bool prepare(Store::MessageStore &s, const Store::Clock &now, const PostCtx &ctx,
                                       char *body, size_t len, const Workspace &ws, char *out, size_t cap, Reply &r,
                                       SmsRequest &q, PduSubmit::Plan &plan, uint32_t &ik, uint32_t &bh)
{
    if (!s.ready())
    {
        errorReply(Err::NotReady, "the message store is being rebuilt", out, cap, r);
        return false;
    }
    JsonDoc doc(ws.nodes, ws.nodeCount);
    if (!parseBody(body, len, ws, doc, out, cap, r))
    {
        return false;
    }
    Problem p;
    if (!parseSms(doc, q, p))
    {
        errorReply(p.err, p.message, out, cap, r);
        return false;
    }

    // 2. idempotency
    ik = 0;
    bh = 0;
    if (ctx.idemKey)
    {
        ik = idemKeyHash(ctx.keyUid, ctx.idemKey, ctx.idemLen);
        bh = bodyHash(q);
        if (const Store::IdemEntry *x = s.idem().find(ik))
        {
            Store::OutView v;
            const Store::OutEntry *live = nullptr;
            Store::SideEntry side;
            const uint32_t xid = x->id, xbody = x->body;
            if (Store::lookupOut(s, xid, s.scratch(), v, live, side))
            {
                const uint32_t created = live ? live->createdEpoch() : v.createdAt;
                const bool fresh = !now.valid() || !created || now.epoch < created ||
                                   now.epoch - created <= IDEM_RETENTION_S;
                if (fresh)
                {
                    if (xbody != bh)
                    {
                        errorReply(Err::IdempotencyConflict,
                                   "this Idempotency-Key was used with another request body", out, cap, r);
                        return false;
                    }
                    accepted(out, cap, r, xid, live ? live->parts : v.parts, v.encoding, true);
                    return false;
                }
            }
            // older than 24 h / no longer stored: the key is free again
        }
    }

    // 3. cost protection: numbers
    const NumberCheck nc = checkNumber(ctx.cost, q.to);
    if (nc != NumberCheck::Ok)
    {
        errorReply(Err::NumberNotAllowed, numberCheckText(nc), out, cap, r);
        return false;
    }
#if defined(SMSGW_BENCH_TESTS) || !defined(ESP_PLATFORM)
    if (ctx.benchAllowed && !ctx.benchAllowed(q.to))
    {
        errorReply(Err::NumberNotAllowed, "bench build: only the bench test numbers", out, cap, r);
        return false;
    }
#endif

    // 4. encoding
    PduSubmit::Options o;
    o.to = q.to;
    o.report = q.report;
    o.validityMin = toMinutes(q.validityS);
    o.encoding = q.encoding;
    o.concatRef = ctx.concatRef;
    const PduSubmit::Error pe = PduSubmit::encode(q.text, q.textLen, o, ws.parts, PduSubmit::MAX_PARTS, plan);
    switch (pe)
    {
    case PduSubmit::Error::None:
        break;
    case PduSubmit::Error::NotGsm7:
        errorReply(Err::NotGsm7, PduSubmit::errorText(pe), out, cap, r);
        return false;
    case PduSubmit::Error::TooLong:
    case PduSubmit::Error::NoRoom:
        errorReply(Err::TextTooLong, PduSubmit::errorText(PduSubmit::Error::TooLong), out, cap, r);
        return false;
    case PduSubmit::Error::BadNumber:
        errorReply(Err::InvalidNumber, PduSubmit::errorText(pe), out, cap, r);
        return false;
    default:
        errorReply(Err::InvalidRequest, PduSubmit::errorText(pe), out, cap, r);
        return false;
    }

    // 3b. cost protection: limits (per part)
    LimitInput li;
    li.epoch = now.epoch;
    li.newParts = (uint32_t)plan.parts;
    const Store::Cost &cost = s.cost();
    li.keySentHour = ctx.keySlot < Store::Cost::KEYS ? cost.hour(ctx.keySlot, now.epoch) : 0;
    li.keySentDay = ctx.keySlot < Store::Cost::KEYS ? cost.day(ctx.keySlot, now.epoch) : 0;
    li.allSentHour = cost.hour(Store::Cost::KEYS, now.epoch);
    li.allSentDay = cost.day(Store::Cost::KEYS, now.epoch);
    pendingParts(s, ctx.keySlot, li.allPending, li.keyPending);
    li.keyHourLimit = ctx.keyHourLimit;
    li.keyDayLimit = ctx.keyDayLimit;
    li.globalHourLimit = ctx.cost.globalHour;
    li.globalDayLimit = ctx.cost.globalDay;
    const LimitResult lr = checkLimits(li);
    if (!lr.ok)
    {
        char m[112];
        snprintf(m, sizeof(m), "the %s sending limit would be exceeded (counted per part, queued parts included)",
                 lr.which);
        errorReply(Err::LimitExceeded, m, out, cap, r, lr.retryAfterS);
        return false;
    }
    return true;
}
} // namespace

void postSms(Store::MessageStore &s, const Store::Clock &now, const PostCtx &ctx, char *body, size_t len,
             const Workspace &ws, char *out, size_t cap, Reply &r)
{
    SmsRequest q;
    PduSubmit::Plan plan;
    uint32_t ik = 0, bh = 0;
    if (!prepare(s, now, ctx, body, len, ws, out, cap, r, q, plan, ik, bh))
    {
        return;
    }

    // 5. durable write, then 202
    Store::MessageStore::NewMessage m;
    m.to = q.to;
    m.parts = ws.parts;
    m.count = (uint8_t)plan.parts;
    m.encoding = plan.encoding;
    m.report = q.report;
    m.validityMin = toMinutes(q.validityS);
    m.ttlMin = toMinutes(q.ttlS);
    m.high = q.high;
    m.concatRef = ctx.concatRef;
    m.keyId = ctx.keySlot;
    m.ref = q.ref;
    m.idemKey = ik;
    m.idemBody = bh;
    m.idemChecked = true;
    uint32_t id = 0;
    const Store::MessageStore::EnqResult er = s.enqueue(m, now, id);
    switch (er)
    {
    case Store::MessageStore::EnqResult::Ok:
        accepted(out, cap, r, id, (unsigned)plan.parts, (uint8_t)plan.encoding, false);
        return;
    case Store::MessageStore::EnqResult::Full:
        errorReply(Err::QueueFull, "the outbox is full (150 messages); it empties at about one part per second", out,
                   cap, r);
        return;
    case Store::MessageStore::EnqResult::NotReady:
        errorReply(Err::NotReady, "the message store is being rebuilt", out, cap, r);
        return;
    case Store::MessageStore::EnqResult::IoError:
        errorReply(Err::StorageError, "the message could not be stored (nothing was queued)", out, cap, r);
        return;
    default:
        errorReply(Err::InvalidRequest, "the message was refused by the store", out, cap, r);
        return;
    }
}

namespace
{
// The message is in the archive (its OutView off the frame of cancelSms)
__attribute__((noinline)) bool archived(Store::MessageStore &s, uint32_t id)
{
    Store::OutView v;
    const Store::OutEntry *live = nullptr;
    Store::SideEntry side;
    return Store::lookupOut(s, id, s.scratch(), v, live, side);
}
} // namespace

void cancelSms(Store::MessageStore &s, const Store::Clock &now, uint32_t id, char *out, size_t cap, Reply &r)
{
    if (!s.ready())
    {
        errorReply(Err::NotReady, "the message store is being rebuilt", out, cap, r);
        return;
    }
    // The entry as it will be after the cancel (the store archives a final
    // message at once): canceled, or partially_sent when parts were sent
    Store::OutEntry after;
    unsigned canceled = 0;
    if (const Store::OutEntry *e = s.outbox().find(id))
    {
        after = *e;
        for (size_t i = 0; i < after.parts; i++)
        {
            canceled += after.part(i) == Store::Part::Queued;
        }
        Store::applyCancel(after);
    }
    switch (s.cancel(id, now))
    {
    case Store::MessageStore::CancelResult::Ok:
    {
        const Store::StatusResult sr = s.outboxStatus(after, now);
        const int n = snprintf(out, cap, "{\"id\":%" PRIu32 ",\"status\":\"%s\",\"canceled_parts\":%u}", id,
                               Store::statusName(sr.status), canceled);
        r.status = 200;
        r.retryAfterS = 0;
        r.len = n > 0 && (size_t)n < cap ? (size_t)n : 0;
        return;
    }
    case Store::MessageStore::CancelResult::Conflict:
        errorReply(Err::Conflict, "nothing of the message is queued any more (sent, sending or final)", out, cap, r);
        return;
    case Store::MessageStore::CancelResult::IoError:
        errorReply(Err::StorageError, "the cancellation could not be stored", out, cap, r);
        return;
    case Store::MessageStore::CancelResult::NotFound:
    default:
    {
        if (archived(s, id))
        {
            errorReply(Err::Conflict, "the message is final already (archived)", out, cap, r);
        }
        else
        {
            errorReply(Err::NotFound, "no such message (evicted or never existed)", out, cap, r);
        }
        return;
    }
    }
}

void ackInbox(Store::MessageStore &s, char *body, size_t len, const Workspace &ws, char *out, size_t cap, Reply &r)
{
    if (!s.ready())
    {
        errorReply(Err::NotReady, "the message store is being rebuilt", out, cap, r);
        return;
    }
    JsonDoc doc(ws.nodes, ws.nodeCount);
    if (!parseBody(body, len, ws, doc, out, cap, r))
    {
        return;
    }
    static uint32_t ids[ACK_MAX]; // StoreTask only: off its stack
    size_t n = 0;
    Problem p;
    if (!parseAck(doc, ids, n, p))
    {
        errorReply(p.err, p.message, out, cap, r);
        return;
    }
    uint32_t changed = 0;
    if (!s.ack(ids, n, changed))
    {
        errorReply(Err::StorageError, "the acknowledgement could not be stored", out, cap, r);
        return;
    }
    const int k = snprintf(out, cap, "{\"acked\":%" PRIu32 "}", changed);
    r.status = 200;
    r.retryAfterS = 0;
    r.len = k > 0 && (size_t)k < cap ? (size_t)k : 0;
}

void renderStatus(Store::MessageStore &s, const StatusInput &in, const Store::Clock &now, Store::JsonOut &o)
{
    const Store::Stats &st = s.stats();
    char t[24];
    o.beginObj();
    o.key("fw");
    o.str(in.fw);
    o.key("api_version");
    o.str("1");
    snprintf(t, sizeof(t), "%016" PRIx64, st.instanceId);
    o.key("instance_id");
    o.str(t);
    o.key("time");
    o.iso(now.epoch);
    o.key("time_valid");
    o.raw(now.valid() ? "true" : "false");
    o.key("uptime_s");
    o.num(in.uptimeS);

    o.key("modem");
    o.beginObj();
    o.key("state");
    o.str(in.modemState);
    o.key("can_send");
    o.raw(in.canSend ? "true" : "false");
    o.key("sim");
    o.str(in.sim);
    o.key("operator");
    o.str(in.op);
    o.key("registration");
    if (in.regStat >= 0)
    {
        o.str(in.regText);
    }
    else
    {
        o.raw("null");
    }
    o.key("signal");
    if (in.csq != 99)
    {
        o.beginObj();
        o.key("csq");
        o.num(in.csq);
        o.key("dbm");
        o.num(in.dbm);
        o.endObj();
    }
    else
    {
        o.raw("null");
    }
    o.endObj();

    uint32_t pending = 0, unused = 0;
    pendingParts(s, 0xFE, pending, unused);
    o.key("queues");
    o.beginObj();
    o.key("outbox");
    o.num(st.outbox);
    o.key("outbox_capacity");
    o.num((int64_t)Store::Outbox::CAPACITY);
    o.key("queued_parts");
    o.num(pending);
    o.key("awaiting_reports");
    o.num(st.reports);
    o.key("reassembly");
    o.num(st.reasm);
    o.key("sending_held");
    o.raw(in.sendsHeld ? "true" : "false");
    o.endObj();

    o.key("storage");
    o.beginObj();
    o.key("ready");
    o.raw(st.ready ? "true" : "false");
    o.key("in");
    o.raw("{\"segments\":");
    o.num(st.inSegments);
    o.raw(",\"blocks\":");
    o.num(st.inBlocks);
    o.raw(",\"quota_blocks\":");
    o.num(st.inQuota);
    o.raw(",\"next_id\":");
    o.num(st.nextInId);
    o.raw("}");
    o.key("out");
    o.raw("{\"segments\":");
    o.num(st.outSegments);
    o.raw(",\"blocks\":");
    o.num(st.outBlocks);
    o.raw(",\"quota_blocks\":");
    o.num(st.outQuota);
    o.raw(",\"next_id\":");
    o.num(st.nextOutId);
    o.raw("}");
    o.key("unacked_evicted");
    o.num(st.unackedEvicted);
    o.key("modem_storage");
    if (in.meTotal > 0)
    {
        o.raw("{\"used\":");
        o.num(in.meUsed);
        o.raw(",\"total\":");
        o.num(in.meTotal);
        o.raw("}");
    }
    else
    {
        o.raw("null");
    }
    o.endObj();

    // Alarms: stable names (the M5 webhook uses the same)
    o.key("alarms");
    o.beginArr();
    const struct
    {
        bool on;
        const char *name;
    } alarms[] = {
        {!st.ready, "storage.not_ready"},
        {st.alarmStorage, "storage.error"},
        {st.alarmCorrupt, "storage.corrupt"},
        {st.alarmStateLost, "storage.state_lost"},
        {st.alarmMissingOb, "storage.missing_message"},
        {st.alarmUnacked, "inbox.evicted"},
        {in.meTotal > 0 && in.meUsed >= in.meTotal, "storage.modem_full"},
        {st.outbox >= Store::Outbox::CAPACITY, "queue.full"},
        {!in.canSend && !in.maintenance, "modem.down"},
        {in.smscMissing, "modem.no_smsc"},
        {in.maintenance, "maintenance"},
        // an enabled channel whose TLS verifies nothing (design 5.5: visible)
        {(in.notify[0].enabled && in.notify[0].verify && !strcmp(in.notify[0].verify, "insecure")) ||
             (in.notify[1].enabled && in.notify[1].verify && !strcmp(in.notify[1].verify, "insecure")),
         "notify.tls_insecure"},
    };
    for (const auto &a : alarms)
    {
        if (a.on)
        {
            o.sep();
            o.str(a.name);
        }
    }
    o.endArr();

    // The notification channels (design 5.5, 5.7)
    static const char *const CH[2] = {"webhook", "smtp"};
    for (size_t c = 0; c < 2; c++)
    {
        const StatusInput::Channel &n = in.notify[c];
        o.key(CH[c]);
        o.beginObj();
        o.key("enabled");
        o.raw(n.enabled ? "true" : "false");
        o.key("state");
        o.str(n.state);
        o.key("backlog");
        o.num(n.backlog);
        o.key("delivered");
        o.num(n.delivered);
        o.key("failed");
        o.num(n.failed);
        o.key("given_up");
        o.num(n.givenUp);
        o.key("dropped");
        o.num(n.dropped);
        if (c == 1)
        {
            o.key("skipped");
            o.num(n.skipped);
        }
        o.key("last_status");
        if (n.lastStatus)
        {
            o.num(n.lastStatus);
        }
        else
        {
            o.raw("null");
        }
        o.key("last_error");
        if (n.lastError && n.lastError[0])
        {
            o.str(n.lastError);
        }
        else
        {
            o.raw("null");
        }
        o.key("last_success");
        o.iso(n.lastSuccess);
        o.key("retry_in_s");
        o.num(n.retryInS);
        o.key("transport");
        o.str(n.transport ? n.transport : "");
        o.key("tls_verify");
        if (n.verify)
        {
            o.str(n.verify);
        }
        else
        {
            o.raw("null");
        }
        o.endObj();
    }

    o.key("heap");
    o.raw("{\"free\":");
    o.num(in.heapFree);
    o.raw(",\"largest\":");
    o.num(in.heapLargest);
    o.raw(",\"min\":");
    o.num(in.heapMin);
    o.raw("}");

    const Counters &c = in.counters;
    const Store::Cost &cost = s.cost();
    o.key("counters");
    o.beginObj();
    const struct
    {
        const char *k;
        uint32_t v;
    } nums[] = {
        {"requests", c.requests},
        {"responses_2xx", c.ok2xx},
        {"responses_4xx", c.client4xx},
        {"responses_5xx", c.server5xx},
        {"unauthorized", c.unauthorized},
        {"throttled", c.throttled},
        {"limited", c.limited},
        {"accepted", c.sent},
        {"replays", c.replays},
        {"parts_sent_hour", cost.hour(Store::Cost::KEYS, now.epoch)},
        {"parts_sent_day", cost.day(Store::Cost::KEYS, now.epoch)},
    };
    for (const auto &n : nums)
    {
        o.key(n.k);
        o.num(n.v);
    }
    o.key("unavailable");
    o.beginObj();
    const struct
    {
        const char *k;
        uint32_t v;
    } u[] = {
        {"busy", c.busy},
        {"timeout", c.timeout},
        {"low_memory", c.lowMemory},
        {"not_ready", c.notReady},
        {"queue_full", c.queueFull},
        {"storage_error", c.storageError},
        {"maintenance", c.maintenance},
    };
    for (const auto &n : u)
    {
        o.key(n.k);
        o.num(n.v);
    }
    o.endObj();
    o.endObj();
    o.endObj();
}
} // namespace Api
