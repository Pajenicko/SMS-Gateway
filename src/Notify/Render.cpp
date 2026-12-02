/**
 * SMS Gateway Pro
 *
 * Render - see Render.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "Render.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>

#include "../Sms/Numbers.h"
#include "../Store/MsgStatus.h"
#include "Mail.h"

namespace Notify
{
namespace
{
constexpr size_t CLOSE = 3; // "]}" + NUL

void header(Store::JsonOut &o, const Header &h, const Store::Clock &now)
{
    char id[20];
    snprintf(id, sizeof(id), "%016" PRIx64, h.instance);
    o.beginObj();
    o.key("gateway");
    o.beginObj();
    o.key("instance_id");
    o.str(id);
    o.key("firmware");
    o.str(h.fw);
    o.endObj();
    o.key("sent_at");
    o.iso(now.epoch);
    o.key("time_valid");
    o.raw(now.valid() ? "true" : "false");
    o.key("events");
    o.beginArr();
}

void modemObj(Store::JsonOut &o, const SysState &sys)
{
    o.key("modem");
    o.beginObj();
    o.key("state");
    o.str(sys.modemState);
    o.key("can_send");
    o.raw(sys.canSend ? "true" : "false");
    o.key("sim");
    o.str(sys.sim);
    o.key("operator");
    o.str(sys.op);
    o.endObj();
}

// The data of a system event: the current state of what it is about
void systemData(Store::JsonOut &o, Ev t, uint8_t aux, const Store::MessageStore &s, const SysState &sys)
{
    o.beginObj();
    switch (t)
    {
    case Ev::ModemDown:
    case Ev::ModemUp:
    case Ev::SimError:
        modemObj(o, sys);
        break;
    case Ev::StorageFull:
        o.key("reason");
        o.str(aux == (uint8_t)StorageReason::WriteError ? "write_error" : "partition");
        o.key("partition_used_pct");
        o.num(sys.fsUsedPct);
        o.key("storage_error");
        o.raw(sys.storageError ? "true" : "false");
        break;
    case Ev::StorageModemFull:
        o.key("modem_storage");
        if (sys.meTotal > 0)
        {
            o.beginObj();
            o.key("used");
            o.num(sys.meUsed);
            o.key("total");
            o.num(sys.meTotal);
            o.endObj();
        }
        else
        {
            o.raw("null");
        }
        break;
    case Ev::QueueFull:
        o.key("outbox");
        o.num((int64_t)s.outbox().count());
        o.key("capacity");
        o.num((int64_t)Store::Outbox::CAPACITY);
        break;
    default:
        break;
    }
    o.endObj();
}

void evicted(Store::JsonOut &o, uint32_t id)
{
    o.beginObj();
    o.key("id");
    o.num(id);
    o.key("evicted");
    o.raw("true");
    o.endObj();
}

// One event at the writer's position. stop: the text cut (SIZE_MAX = none)
void event(Store::MessageStore &s, uint32_t id, const Store::QEvent &e, const SysState &sys, const Store::Clock &now,
           uint8_t *rec, Store::JsonOut &o, size_t stop, bool *cut)
{
    const Ev t = (Ev)e.type;
    o.beginObj();
    o.key("event_id");
    o.num(id);
    o.key("type");
    o.str(evName(t));
    o.key("occurred_at");
    o.iso(e.time);
    o.key("data");
    if (t == Ev::SmsReceived)
    {
        const size_t m = o.mark();
        if (!Store::renderInMessage(s, e.ref, rec, o, stop, cut))
        {
            o.rollback(m);
            evicted(o, e.ref);
        }
    }
    else if (t == Ev::SmsStatus)
    {
        const size_t m = o.mark();
        if (!Store::renderSms(s, e.ref, now, rec, o, false))
        {
            if (o.overflow())
            {
                // does not fit here: the caller decides (next batch / alone)
                o.endObj();
                return;
            }
            o.rollback(m);
            evicted(o, e.ref);
        }
    }
    else
    {
        systemData(o, t, e.aux, s, sys);
    }
    o.endObj();
}
} // namespace

void renderBatch(Store::MessageStore &s, const BatchReq &q, const Header &h, const SysState &sys,
                 const Store::Clock &now, uint8_t *rec, char *buf, size_t cap, BatchRes &r)
{
    r = BatchRes();
    const Store::EventQueue &ev = s.events();
    uint32_t id = ev.firstAtOrAfter(q.from);
    r.next = id;
    if (cap < 256)
    {
        return;
    }
    Store::JsonOut o(buf, cap - CLOSE);
    header(o, h, now);
    const size_t empty = o.mark();
    for (; id < ev.nextId() && r.events < q.maxEvents; id++)
    {
        const Store::QEvent *e = ev.get(id);
        if (!e || e->type == 0 || !(evClass((Ev)e->type) & q.classes))
        {
            r.next = id + 1; // passed over
            continue;
        }
        const size_t m = o.mark();
        o.sep();
        event(s, id, *e, sys, now, rec, o, SIZE_MAX, nullptr);
        if (!o.overflow())
        {
            r.events++;
            r.lastId = id;
            r.next = id + 1;
            continue;
        }
        o.rollback(m);
        if (r.events)
        {
            break; // the next batch starts with it
        }
        // Alone and still too large: the text cut to fit (the closing
        // brackets and "truncated" need ~40 B)
        bool cut = false;
        o.rollback(empty); // the first element: no separator
        event(s, id, *e, sys, now, rec, o, cap - CLOSE - 64, &cut);
        if (o.overflow())
        {
            // Cannot happen (an sms.status without text is < 2 kB): the
            // reference only, so the queue never sticks
            o.rollback(empty);
            o.beginObj();
            o.key("event_id");
            o.num(id);
            o.key("type");
            o.str(evName((Ev)e->type));
            o.key("occurred_at");
            o.iso(e->time);
            o.key("data");
            o.beginObj();
            o.key("id");
            o.num(e->ref);
            o.key("truncated");
            o.raw("true");
            o.endObj();
            o.endObj();
            cut = true;
        }
        r.truncated = cut;
        r.events = 1;
        r.lastId = id;
        r.next = id + 1;
        break;
    }
    if (!r.events)
    {
        r.len = 0;
        return;
    }
    // The closing brackets have their room (cap - CLOSE above)
    const size_t n = o.size();
    buf[n] = ']';
    buf[n + 1] = '}';
    buf[n + 2] = '\0';
    r.len = n + 2;
    (void)empty;
}

size_t renderLocal(Ev type, const Header &h, const SysState &sys, const Store::Clock &now, uint32_t uptimeS,
                   uint32_t backlog, char *buf, size_t cap)
{
    if (cap < 256)
    {
        return 0;
    }
    Store::JsonOut o(buf, cap - CLOSE);
    header(o, h, now);
    o.beginObj();
    o.key("event_id");
    o.num(0);
    o.key("type");
    o.str(evName(type));
    o.key("occurred_at");
    o.iso(now.epoch);
    o.key("data");
    o.beginObj();
    o.key("uptime_s");
    o.num(uptimeS);
    o.key("backlog");
    o.num(backlog);
    modemObj(o, sys);
    o.endObj();
    o.endObj();
    if (o.overflow())
    {
        return 0;
    }
    const size_t n = o.size();
    buf[n] = ']';
    buf[n + 1] = '}';
    buf[n + 2] = '\0';
    return n + 2;
}

// --- mail ----------------------------------------------------------------------------------

namespace
{
void line(Out &b, const char *k, const char *v)
{
    b.put(k);
    b.put(": ");
    b.put(v);
    b.put("\n");
}

void timeLine(Out &b, const char *k, uint32_t epoch, bool valid)
{
    char t[64];
    if (epoch && valid)
    {
        Store::JsonOut j(t, sizeof(t));
        j.iso(epoch);
        // strip the quotes of the JSON string
        char x[40];
        snprintf(x, sizeof(x), "%.*s", (int)(j.size() > 2 ? j.size() - 2 : 0), t + 1); // ISO-8601, UTC ("Z")
        line(b, k, x);
    }
    else
    {
        line(b, k, "unknown (the gateway had no valid clock)");
    }
}

// The body text (UTF-8, LF lines) of one event into b; textBytes = how
// much of the SMS text to include
void mailBody(Store::MessageStore &s, uint32_t id, const Store::QEvent &e, const Config &cfg, const SysState &sys,
              const Store::Clock &now, uint8_t *rec, const Store::InboundText *in, const char *text,
              size_t textBytes, bool cutText, uint32_t skipped, Out &b, char *fromOut, size_t fromCap)
{
    const Ev t = (Ev)e.type;
    char v[128];
    line(b, "Event", evName(t));
    timeLine(b, "Time", e.time, e.time != 0);
    if (fromCap)
    {
        fromOut[0] = '\0';
    }
    if (t == Ev::SmsReceived)
    {
        if (!in)
        {
            snprintf(v, sizeof(v), "%lu (no longer stored)", (unsigned long)e.ref);
            line(b, "Message id", v);
        }
        else
        {
            char num[Numbers::MAX_TEXT];
            if (cfg.fullNumber)
            {
                snprintf(num, sizeof(num), "%s", in->from);
            }
            else
            {
                Numbers::mask(in->from, num, sizeof(num), in->from[0] != '+' && (in->from[0] < '0' || in->from[0] > '9'));
            }
            snprintf(fromOut, fromCap, "%s", num);
            line(b, "From", num[0] ? num : "(unknown)");
            snprintf(v, sizeof(v), "%lu (%u part%s%s, %s)", (unsigned long)e.ref, (unsigned)in->parts,
                     in->parts == 1 ? "" : "s", in->complete ? "" : ", incomplete", in->encoding);
            line(b, "Message id", v);
            timeLine(b, "Received", in->receivedAt, in->timeValid);
            b.put("\n");
            if (!cfg.includeText)
            {
                b.put("(The text is not included in notification e-mails - read it with GET /api/v1/inbox/");
                snprintf(v, sizeof(v), "%lu", (unsigned long)e.ref);
                b.put(v);
                b.put(")\n");
            }
            else if (in->binary)
            {
                b.put("(Binary message - read it with GET /api/v1/inbox/");
                snprintf(v, sizeof(v), "%lu", (unsigned long)e.ref);
                b.put(v);
                b.put("?raw=1)\n");
            }
            else
            {
                b.put(text, textBytes);
                b.put("\n");
                if (cutText)
                {
                    b.put("\n[... shortened - the full text: GET /api/v1/inbox/");
                    snprintf(v, sizeof(v), "%lu", (unsigned long)e.ref);
                    b.put(v);
                    b.put("]\n");
                }
            }
        }
    }
    else if (t == Ev::SmsStatus)
    {
        Store::OutView ov;
        const Store::OutEntry *live = nullptr;
        Store::SideEntry side;
        if (!Store::lookupOut(s, e.ref, rec, ov, live, side))
        {
            snprintf(v, sizeof(v), "%lu (no longer stored)", (unsigned long)e.ref);
            line(b, "Message id", v);
        }
        else
        {
            const Store::StatusResult sr = live ? s.outboxStatus(*live, now) : s.archivedStatus(ov, side, now);
            snprintf(v, sizeof(v), "%lu", (unsigned long)e.ref);
            line(b, "Message id", v);
            char num[Numbers::MAX_TEXT];
            if (cfg.fullNumber)
            {
                snprintf(num, sizeof(num), "%s", ov.to);
            }
            else
            {
                Numbers::mask(ov.to, num, sizeof(num));
            }
            snprintf(fromOut, fromCap, "%s", num);
            line(b, "To", num);
            snprintf(v, sizeof(v), "%s%s", Store::statusName(sr.status), sr.final ? " (final)" : "");
            line(b, "Status", v);
            snprintf(v, sizeof(v), "%u", (unsigned)ov.parts);
            line(b, "Parts", v);
            if (ov.ref[0])
            {
                line(b, "Ref", ov.ref); // printable ASCII (checked by the API)
            }
        }
    }
    else
    {
        switch (t)
        {
        case Ev::ModemDown:
        case Ev::ModemUp:
        case Ev::SimError:
            line(b, "Modem", sys.modemState);
            line(b, "Can send", sys.canSend ? "yes" : "no");
            line(b, "SIM", sys.sim[0] ? sys.sim : "-");
            line(b, "Operator", sys.op[0] ? sys.op : "-");
            break;
        case Ev::StorageFull:
            line(b, "Reason", e.aux == (uint8_t)StorageReason::WriteError ? "a storage write failed"
                                                                           : "the storage partition is >= 90 % used");
            snprintf(v, sizeof(v), "%lu %%", (unsigned long)sys.fsUsedPct);
            line(b, "Partition used", v);
            break;
        case Ev::StorageModemFull:
            snprintf(v, sizeof(v), "%d of %d", sys.meUsed, sys.meTotal);
            line(b, "Modem message storage", v);
            break;
        case Ev::QueueFull:
            snprintf(v, sizeof(v), "%u of %u", (unsigned)s.outbox().count(), (unsigned)Store::Outbox::CAPACITY);
            line(b, "Outbox", v);
            break;
        default:
            break;
        }
    }
    if (skipped)
    {
        snprintf(v, sizeof(v), "\nNote: %lu earlier notification%s not mailed (hourly limit).\n",
                 (unsigned long)skipped, skipped == 1 ? " was" : "s were");
        b.put(v);
    }
    snprintf(v, sizeof(v), "\n-- \nSMS gateway %s, event %lu\n", cfg.ehlo, (unsigned long)id);
    b.put(v);
}
} // namespace

void renderMail(Store::MessageStore &s, const MailReq &q, const Header &h, const SysState &sys,
                const Store::Clock &now, uint8_t *rec, char *text, size_t textCap, char *out, size_t cap, MailRes &r)
{
    r = MailRes();
    const Store::EventQueue &ev = s.events();
    uint32_t id = ev.firstAtOrAfter(q.from);
    r.next = id;
    const Store::QEvent *e = nullptr;
    for (; id < ev.nextId(); id++)
    {
        e = ev.get(id);
        if (e && e->type != 0 && (evClass((Ev)e->type) & q.classes))
        {
            break;
        }
        r.next = id + 1; // passed over
        e = nullptr;
    }
    if (!e || !q.cfg || textCap < 64)
    {
        return;
    }
    const Config &cfg = *q.cfg;
    r.eventId = id;
    r.next = id + 1;
    // The SMS text first (into the text scratch): the body below copies it
    Store::InboundText in;
    bool haveIn = false;
    const size_t bodyCap = textCap / 2; // the first half: the text, the second: the body
    if ((Ev)e->type == Ev::SmsReceived)
    {
        haveIn = Store::readInbound(s, e->ref, rec, in, text, bodyCap);
    }
    char *body = text + bodyCap;
    const size_t bodyRoom = textCap - bodyCap;
    const char *rc[RCPT_MAX];
    size_t nr = 0;
    for (const auto &a : cfg.rcpt)
    {
        if (a[0])
        {
            rc[nr++] = a;
        }
    }
    size_t textBytes = haveIn ? in.textLen : 0;
    bool cut = haveIn && in.cut;
    for (int attempt = 0; attempt < 12; attempt++)
    {
        Out b(body, bodyRoom);
        char from[Numbers::MAX_TEXT];
        mailBody(s, id, *e, cfg, sys, now, rec, haveIn ? &in : nullptr, text, textBytes, cut, q.skipped, b, from,
                 sizeof(from));
        if (b.ok())
        {
            char subject[SUBJECT_MAX + 64];
            expandSubject(cfg.subject, evName((Ev)e->type), from, e->ref, cfg.ehlo, subject, sizeof(subject));
            MailMeta m;
            m.from = cfg.from;
            m.rcpt = rc;
            m.rcptCount = nr;
            m.subject = subject;
            m.date = now.epoch;
            m.event = evName((Ev)e->type);
            m.eventId = id;
            m.instance = h.instance;
            m.uniq = q.uniq;
            m.domain = cfg.ehlo;
            Out o(out, cap);
            if (composeMail(m, b.data(), b.size(), o))
            {
                r.len = o.size();
                r.cut = cut;
                return;
            }
        }
        if (textBytes == 0)
        {
            break;
        }
        // Too large: shorten the text (whole characters) and try again
        textBytes = utf8Cut(text, textBytes, textBytes * 2 / 3);
        cut = true;
    }
    r.len = 0; // cannot happen without the text (headers + a short body < 1 kB)
}

size_t renderTestMail(const Config &cfg, const Header &h, const Store::Clock &now, uint32_t uniq, char *out,
                      size_t cap, uint32_t skipped)
{
    // Static: called only by the notification task (its stack is small)
    static char body[512];
    Out b(body, sizeof(body));
    if (skipped)
    {
        static char t[320];
        snprintf(t, sizeof(t),
                 "%lu notification%s of the SMS gateway %s %s not mailed in the last hour: the hourly limit of %u "
                 "mails was reached.\nThe messages are in the inbox (GET /api/v1/inbox).\n",
                 (unsigned long)skipped, skipped == 1 ? "" : "s", cfg.ehlo, skipped == 1 ? "was" : "were",
                 (unsigned)cfg.ratePerHour);
        b.put(t);
    }
    else
    {
        b.put("This is a test e-mail of the SMS gateway ");
        b.put(cfg.ehlo);
        b.put(".\nNotifications of the selected events will arrive like this one.\n");
    }
    char t[80];
    snprintf(t, sizeof(t), "\nFirmware %s, instance %016" PRIx64 "\n", h.fw, h.instance);
    b.put(t);
    const char *rc[RCPT_MAX];
    size_t nr = 0;
    for (const auto &a : cfg.rcpt)
    {
        if (a[0])
        {
            rc[nr++] = a;
        }
    }
    char subject[SUBJECT_MAX + 64];
    expandSubject(cfg.subject, skipped ? "summary" : "test", "", 0, cfg.ehlo, subject, sizeof(subject));
    MailMeta m;
    m.from = cfg.from;
    m.rcpt = rc;
    m.rcptCount = nr;
    m.subject = subject;
    m.date = now.epoch;
    m.event = skipped ? "summary" : "test";
    m.eventId = 0;
    m.instance = h.instance;
    m.uniq = uniq;
    m.domain = cfg.ehlo;
    Out o(out, cap);
    return b.ok() && composeMail(m, b.data(), b.size(), o) ? o.size() : 0;
}
} // namespace Notify
