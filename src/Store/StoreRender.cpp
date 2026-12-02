/**
 * SMS Gateway Pro
 *
 * StoreRender - see StoreRender.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "StoreRender.h"

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../Api/Cursor.h"
#include "../Sms/Gsm7.h"
#include "../Sms/Pdu.h"
#include "RenderCommon.h"
#include "StoreHtml.h"
#include "TextJoin.h"

namespace Store
{
using detail::alphabetName;
using detail::reportName;
using detail::scan;

// --- JsonOut ---------------------------------------------------------------------------------

void JsonOut::put(const char *s, size_t n)
{
    if (over_ || n > cap_ - 1 - n_)
    {
        over_ = true;
        return;
    }
    memcpy(b_ + n_, s, n);
    n_ += n;
    term();
}

void JsonOut::raw(const char *s)
{
    put(s, strlen(s));
}

void JsonOut::ch(char c)
{
    put(&c, 1);
}

void JsonOut::codePoint(uint32_t cp)
{
    char t[8];
    if (cp == '"' || cp == '\\')
    {
        t[0] = '\\';
        t[1] = (char)cp;
        put(t, 2);
    }
    else if (cp < 0x20 || cp == 0x7F)
    {
        snprintf(t, sizeof(t), "\\u%04X", (unsigned)cp);
        put(t, 6);
    }
    else
    {
        size_t n = 0;
        Gsm7::putUtf8(t, sizeof(t), n, cp);
        put(t, n);
    }
}

void JsonOut::str(const char *s)
{
    ch('"');
    // UTF-8 passes; control characters and quotes escaped
    for (; s && *s; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (c < 0x80)
        {
            codePoint(c);
        }
        else
        {
            put((const char *)s, 1);
        }
    }
    ch('"');
}

void JsonOut::num(int64_t v)
{
    char t[24];
    snprintf(t, sizeof(t), "%lld", (long long)v);
    raw(t);
}

void JsonOut::sep()
{
    if (!first_)
    {
        ch(',');
    }
    first_ = false;
}

void JsonOut::key(const char *k)
{
    sep();
    ch('"');
    raw(k);
    raw("\":");
    first_ = false;
}

void JsonOut::iso(uint32_t epoch)
{
    if (!epoch)
    {
        raw("null");
        return;
    }
    // Civil from days (H. Hinnant)
    int64_t z = epoch / 86400 + 719468;
    const uint32_t secs = epoch % 86400;
    const int64_t era = z / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = (int64_t)yoe + era * 400 + (m <= 2);
    char t[48];
    snprintf(t, sizeof(t), "\"%04d-%02u-%02uT%02u:%02u:%02uZ\"", (int)y, m, d, secs / 3600, secs / 60 % 60, secs % 60);
    raw(t);
}

void JsonOut::hex(const uint8_t *p, size_t n)
{
    static const char H[] = "0123456789ABCDEF";
    ch('"');
    for (size_t i = 0; i < n && !over_; i++)
    {
        const char t[2] = {H[p[i] >> 4], H[p[i] & 15]};
        put(t, 2);
    }
    ch('"');
}

namespace
{
void sctsField(JsonOut &o, const Pdu::Timestamp &t)
{
    if (!t.valid)
    {
        o.raw("null");
        return;
    }
    const int q = t.tzQuarters * 15;
    char b[40];
    snprintf(b, sizeof(b), "\"20%02u-%02u-%02uT%02u:%02u:%02u%c%02d:%02d\"", t.year, t.month, t.day, t.hour, t.minute,
             t.second, q < 0 ? '-' : '+', (q < 0 ? -q : q) / 60, (q < 0 ? -q : q) % 60);
    o.raw(b);
}

// Text into the JSON writer, cut once the output reaches stop (whole
// characters only: a cut never splits an escape or a UTF-8 sequence)
struct EmitCtx
{
    JsonOut *o;
    size_t stop;
    bool cut;
};

void emitJson(void *ctx, uint32_t cp)
{
    EmitCtx &c = *(EmitCtx *)ctx;
    if (c.cut || c.o->size() >= c.stop)
    {
        c.cut = true;
        return;
    }
    c.o->codePoint(cp);
}

// Text as UTF-8 into a buffer (the e-mail body), cut at whole characters
struct Utf8Ctx
{
    char *out;
    size_t cap; // incl. the NUL
    size_t n;
    bool cut;
};

void emitUtf8(void *ctx, uint32_t cp)
{
    Utf8Ctx &c = *(Utf8Ctx *)ctx;
    if (c.cut)
    {
        return;
    }
    char b[4];
    size_t k;
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
    {
        cp = 0xFFFD; // never invalid UTF-8 in a mail
    }
    if (cp < 0x80)
    {
        b[0] = (char)cp;
        k = 1;
    }
    else if (cp < 0x800)
    {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        k = 2;
    }
    else if (cp < 0x10000)
    {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        k = 3;
    }
    else
    {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        k = 4;
    }
    if (c.n + k + 1 > c.cap)
    {
        c.cut = true;
        return;
    }
    memcpy(c.out + c.n, b, k);
    c.n += k;
    c.out[c.n] = '\0';
}

// Text (or hex data) of joined parts. deliver = DELIVER TPDUs, else SUBMIT.
// stop: the output size at which the text is cut (*cut set; the webhook's
// oversize event), SIZE_MAX = never
void textField(JsonOut &o, const uint8_t *const *tpdu, const uint8_t *len, size_t parts, bool deliver,
               size_t stop = SIZE_MAX, bool *cut = nullptr)
{
    // Binary? (the first part decides the field; mixed sets are rare)
    Pdu::Decoded m;
    bool any = false, binary = false;
    for (size_t i = 0; i < parts; i++)
    {
        const bool ok = deliver ? Pdu::decodeTpdu(tpdu[i], len[i], m, nullptr, 0) == Pdu::Error::None
                                : decodeSubmit(tpdu[i], len[i], m);
        if (ok)
        {
            binary = binary || m.alphabet == Pdu::Alphabet::Bit8 || m.compressed;
            any = true;
        }
    }
    if (!any)
    {
        o.key("text");
        o.raw("null");
        return;
    }
    if (binary)
    {
        o.key("data");
        o.ch('"');
        static const char H[] = "0123456789ABCDEF";
        for (size_t i = 0; i < parts; i++)
        {
            const bool ok = deliver ? Pdu::decodeTpdu(tpdu[i], len[i], m, nullptr, 0) == Pdu::Error::None
                                    : decodeSubmit(tpdu[i], len[i], m);
            if (!ok)
            {
                continue;
            }
            for (size_t k = m.udhLen; k < m.udLen; k++)
            {
                if (o.size() + 2 > stop)
                {
                    if (cut)
                    {
                        *cut = true;
                    }
                    break;
                }
                const uint8_t b = tpdu[i][m.udOffset + k];
                const char t[3] = {H[b >> 4], H[b & 15], 0};
                o.raw(t);
            }
        }
        o.ch('"');
        return;
    }
    o.key("text");
    o.ch('"');
    EmitCtx ec{&o, stop, false};
    TextJoin j(emitJson, &ec);
    for (size_t i = 0; i < parts; i++)
    {
        const bool ok = deliver ? Pdu::decodeTpdu(tpdu[i], len[i], m, nullptr, 0) == Pdu::Error::None
                                : decodeSubmit(tpdu[i], len[i], m);
        if (ok)
        {
            j.part(tpdu[i], m);
        }
    }
    j.finish();
    o.ch('"');
    if (cut && ec.cut)
    {
        *cut = true;
    }
}

// One received message from its in/ body (stop / cut: textField)
void inMessage(MessageStore &s, const InView &v, bool raw, JsonOut &o, size_t stop = SIZE_MAX, bool *cut = nullptr)
{
    Pdu::Decoded m;
    const bool ok = Pdu::decodeTpdu(v.tpdu[0], v.len[0], m, nullptr, 0) == Pdu::Error::None;
    o.beginObj();
    o.key("id");
    o.num(v.id);
    o.key("from");
    if (ok)
    {
        o.str(m.address.text);
    }
    else
    {
        o.raw("null");
    }
    o.key("received_at");
    o.iso(v.receivedAt);
    o.key("time_valid");
    o.raw((v.flags & 1) ? "true" : "false");
    o.key("scts");
    if (ok)
    {
        sctsField(o, m.scts);
    }
    else
    {
        o.raw("null");
    }
    o.key("encoding");
    o.str(ok ? alphabetName(m.alphabet) : "unknown");
    o.key("parts");
    o.num(v.parts);
    o.key("complete");
    o.raw(v.kind == InKind::Incomplete ? "false" : "true");
    if (ok && m.concat.present)
    {
        o.key("total");
        o.num(m.concat.total);
    }
    o.key("acked");
    o.raw(s.acked(v.id) ? "true" : "false");
    if (raw)
    {
        o.key("tpdu");
        o.beginArr();
        for (size_t i = 0; i < v.parts; i++)
        {
            o.sep();
            o.hex(v.tpdu[i], v.len[i]);
        }
        o.endArr();
    }
    else
    {
        bool c = false;
        textField(o, v.tpdu, v.len, v.parts, true, stop, &c);
        if (c)
        {
            o.key("truncated");
            o.raw("true");
            if (cut)
            {
                *cut = true;
            }
        }
    }
    o.endObj();
}

void outMessage(MessageStore &s, const OutView &v, const SideEntry *side, const OutEntry *live, const Clock &now,
                JsonOut &o, bool withText)
{
    StatusResult sr;
    if (live)
    {
        sr = s.outboxStatus(*live, now);
    }
    else
    {
        sr = s.archivedStatus(v, *side, now);
    }
    o.beginObj();
    o.key("id");
    o.num(v.id);
    o.key("to");
    o.str(v.to);
    o.key("status");
    o.str(statusName(sr.status));
    o.key("final");
    o.raw(sr.final ? "true" : "false");
    const uint32_t created = live ? live->createdEpoch() : v.createdAt;
    o.key("created_at");
    o.iso(created);
    o.key("time_valid");
    o.raw(created ? "true" : "false");
    if (!live)
    {
        o.key("archived_at");
        o.iso(v.archivedAt);
    }
    o.key("encoding");
    o.str(v.encoding == (uint8_t)PduSubmit::Encoding::Ucs2 ? "ucs2" : "gsm7");
    const uint8_t flags = live ? live->flags : v.flags;
    o.key("report");
    o.raw((flags & OutEntry::F_REPORT) ? "true" : "false");
    o.key("priority");
    o.str((flags & OutEntry::F_HIGH) ? "high" : "normal");
    o.key("ref");
    o.str(v.ref);
    o.key("key_id");
    if (v.keyId == 0xFF || v.keyId == WEB_KEY_ID) // none (bench) / the admin interface (Store/StoreHtml.h)
    {
        o.raw("null");
    }
    else
    {
        o.num(v.keyId);
    }
    const uint16_t err = live ? live->lastError : v.lastError;
    o.key("error_code");
    if (err == STORAGE_ERROR)
    {
        o.str("storage");
    }
    else if (err)
    {
        o.num(err);
    }
    else
    {
        o.raw("null");
    }
    // The part the error belongs to: a failed / unknown / expired part, or
    // a queued part waiting in retry backoff (attempts > 0). One per
    // message: a part that is not sent stops the rest (design 3.5)
    int errPart = -1;
    for (size_t i = 0; i < v.parts && err && errPart < 0; i++)
    {
        const Part st = live ? live->part(i) : (Part)(v.head[i].st & 0x0F);
        const uint8_t att = live ? live->attempts(i) : v.head[i].st >> 4;
        if (st == Part::Failed || st == Part::Unknown || st == Part::Expired || (st == Part::Queued && att > 0))
        {
            errPart = (int)i;
        }
    }
    o.key("parts");
    o.beginArr();
    for (size_t i = 0; i < v.parts; i++)
    {
        const Part st = live ? live->part(i) : (Part)(v.head[i].st & 0x0F);
        const uint8_t attempts = live ? live->attempts(i) : v.head[i].st >> 4;
        const uint8_t mr = live ? live->mr[i] : v.head[i].mr;
        const uint32_t sentAt = live ? live->sentAt(i) : v.head[i].sentAt;
        const uint8_t rep = detail::partReport(s, v.id, i, st, flags, side);
        o.sep();
        o.beginObj();
        o.key("state");
        o.str(partName(st));
        o.key("attempts");
        o.num(attempts);
        o.key("mr");
        if (st == Part::Sent)
        {
            o.num(mr);
        }
        else
        {
            o.raw("null");
        }
        o.key("sent_at");
        o.iso(st == Part::Sent ? sentAt : 0);
        o.key("report");
        o.str(reportName(rep));
        if (Report::isStatus(rep))
        {
            o.key("report_status");
            o.num(rep);
        }
        o.key("error_code");
        if ((int)i != errPart)
        {
            o.raw("null");
        }
        else if (err == STORAGE_ERROR)
        {
            o.str("storage");
        }
        else
        {
            o.num(err);
        }
        o.endObj();
    }
    o.endArr();
    if (withText)
    {
        const uint8_t *tp[MAX_PARTS];
        uint8_t ln[MAX_PARTS];
        size_t n = 0;
        for (size_t i = 0; i < v.parts; i++)
        {
            if (v.head[i].tpduLen)
            {
                tp[n] = v.tpdu[i];
                ln[n++] = v.head[i].tpduLen;
            }
        }
        if (n)
        {
            textField(o, tp, ln, n, false);
        }
        else
        {
            o.key("text");
            o.raw("null");
        }
    }
    o.endObj();
}

constexpr int SEGMENTS_PER_PAGE = 4;
constexpr size_t TAIL_ROOM = 64; // has_more + cursor after the last record
} // namespace

bool renderInbox(MessageStore &s, const InboxQuery &q, const Clock &, uint8_t *rec, JsonOut &o)
{
    const uint16_t limit = q.limit == 0 ? 20 : q.limit > 50 ? 50 : q.limit;
    o.beginObj();
    o.key("messages");
    o.beginArr();
    uint16_t count = 0;
    uint32_t last = q.sinceId;
    bool full = false, more = false;
    int scanned = 0;
    for (SegSum *sum = s.segments().after(Stream::In, 0); sum && !full; sum = s.segments().after(Stream::In, sum->seg))
    {
        if (!sum->maxId || sum->maxId <= q.sinceId)
        {
            continue;
        }
        if (q.unackedOnly)
        {
            bool any = false;
            for (uint32_t id = sum->minId > q.sinceId ? sum->minId : q.sinceId + 1; id <= sum->maxId && !any; id++)
            {
                any = !s.acked(id);
            }
            if (!any)
            {
                last = sum->maxId;
                continue;
            }
        }
        if (scanned++ >= SEGMENTS_PER_PAGE)
        {
            more = true;
            break;
        }
        scan(s, Stream::In, sum->seg, rec, [&](const uint8_t *body, size_t len, uint32_t) {
            InView v;
            if (!parseIn(body, len, v) || !v.id || v.id <= q.sinceId)
            {
                return true;
            }
            if (count >= limit)
            {
                more = full = true;
                return false;
            }
            if (q.unackedOnly && s.acked(v.id))
            {
                last = v.id;
                return true;
            }
            const size_t mk = o.mark();
            o.sep();
            inMessage(s, v, false, o);
            if (o.overflow() || o.room() < TAIL_ROOM)
            {
                o.rollback(mk);
                more = full = true;
                return false;
            }
            count++;
            last = v.id;
            return true;
        });
    }
    o.endArr();
    o.key("has_more");
    o.raw(more ? "true" : "false");
    o.key("next_since_id");
    o.num(last);
    o.endObj();
    return !o.overflow();
}

bool renderInboxOne(MessageStore &s, uint32_t id, bool raw, const Clock &, uint8_t *rec, JsonOut &o)
{
    SegSum *sum = s.segments().holding(Stream::In, id);
    if (!sum)
    {
        return false;
    }
    bool found = false;
    scan(s, Stream::In, sum->seg, rec, [&](const uint8_t *body, size_t len, uint32_t) {
        InView v;
        if (parseIn(body, len, v) && v.id == id)
        {
            inMessage(s, v, raw, o);
            found = true;
            return false;
        }
        return true;
    });
    return found && !o.overflow();
}

bool renderInMessage(MessageStore &s, uint32_t id, uint8_t *rec, JsonOut &o, size_t stop, bool *cut)
{
    SegSum *sum = s.segments().holding(Stream::In, id);
    if (!sum)
    {
        return false;
    }
    bool found = false;
    scan(s, Stream::In, sum->seg, rec, [&](const uint8_t *body, size_t len, uint32_t) {
        InView v;
        if (parseIn(body, len, v) && v.id == id)
        {
            inMessage(s, v, false, o, stop, cut);
            found = true;
            return false;
        }
        return true;
    });
    return found;
}

bool readInbound(MessageStore &s, uint32_t id, uint8_t *rec, InboundText &t, char *text, size_t cap)
{
    t = InboundText();
    if (cap)
    {
        text[0] = '\0';
    }
    SegSum *sum = s.segments().holding(Stream::In, id);
    if (!sum || cap == 0)
    {
        return false;
    }
    bool found = false;
    scan(s, Stream::In, sum->seg, rec, [&](const uint8_t *body, size_t len, uint32_t) {
        InView v;
        if (!parseIn(body, len, v) || v.id != id)
        {
            return true;
        }
        found = true;
        t.receivedAt = v.receivedAt;
        t.timeValid = (v.flags & 1) != 0;
        t.parts = v.parts;
        t.complete = v.kind != InKind::Incomplete;
        Pdu::Decoded m;
        if (Pdu::decodeTpdu(v.tpdu[0], v.len[0], m, nullptr, 0) == Pdu::Error::None)
        {
            snprintf(t.from, sizeof(t.from), "%s", m.address.text);
            t.encoding = alphabetName(m.alphabet);
        }
        bool binary = false;
        for (size_t i = 0; i < v.parts; i++)
        {
            if (Pdu::decodeTpdu(v.tpdu[i], v.len[i], m, nullptr, 0) == Pdu::Error::None)
            {
                binary = binary || m.alphabet == Pdu::Alphabet::Bit8 || m.compressed;
            }
        }
        t.binary = binary;
        if (!binary)
        {
            Utf8Ctx uc{text, cap, 0, false};
            TextJoin j(emitUtf8, &uc);
            for (size_t i = 0; i < v.parts; i++)
            {
                if (Pdu::decodeTpdu(v.tpdu[i], v.len[i], m, nullptr, 0) == Pdu::Error::None)
                {
                    j.part(v.tpdu[i], m);
                }
            }
            j.finish();
            t.textLen = uc.n;
            t.cut = uc.cut;
        }
        return false;
    });
    return found;
}

bool renderSent(MessageStore &s, const SentQuery &q, const Clock &now, uint8_t *rec, JsonOut &o)
{
    const uint16_t limit = q.limit == 0 ? 20 : q.limit > 50 ? 50 : q.limit;
    o.beginObj();
    o.key("messages");
    o.beginArr();
    uint32_t seg = q.cursorSeg;
    uint32_t ord = q.cursorOrd;
    SegSum *sum = seg ? s.segments().find(seg) : nullptr;
    if (seg && (!sum || sum->stream() != Stream::Out))
    {
        sum = s.segments().after(Stream::Out, seg); // evicted: the next existing segment
        ord = 0;
    }
    else if (!seg)
    {
        sum = s.segments().after(Stream::Out, 0);
        ord = 0;
    }
    uint16_t count = 0;
    bool more = false;
    int scanned = 0;
    uint32_t curSeg = sum ? sum->seg : (q.cursorSeg ? q.cursorSeg : 0);
    uint32_t curOrd = sum ? ord : q.cursorOrd;
    while (sum && !more)
    {
        if (scanned++ >= SEGMENTS_PER_PAGE)
        {
            // The budget is used up: the cursor points to the start of this
            // (not yet scanned) segment, never back into the previous one
            curSeg = sum->seg;
            curOrd = 0;
            more = true;
            break;
        }
        curSeg = sum->seg;
        s.segments().acquire(curSeg);
        const long sc = s.sidecarCount(curSeg);
        const uint32_t n = sc > 0 ? (uint32_t)sc : 0;
        for (; curOrd < n; curOrd++)
        {
            if (count >= limit)
            {
                more = true;
                break;
            }
            SideEntry side;
            uint32_t next;
            const size_t len = s.readSidecar(curSeg, curOrd, side) ? s.readRecord(Stream::Out, curSeg, side.offset, rec, next) : 0;
            OutView v;
            if (!len || !parseOut(rec + REC_HEADER, len, v))
            {
                continue;
            }
            if ((q.ref[0] && strcmp(v.ref, q.ref) != 0) || ((q.from || q.to) && !v.createdAt) ||
                (q.from && v.createdAt < q.from) || (q.to && v.createdAt >= q.to))
            {
                continue; // filtered out; the cursor moves on
            }
            const size_t mk = o.mark();
            o.sep();
            outMessage(s, v, &side, nullptr, now, o, true);
            if (o.overflow() || o.room() < TAIL_ROOM)
            {
                o.rollback(mk);
                more = true;
                break;
            }
            count++;
        }
        s.segments().release(curSeg);
        if (more)
        {
            break;
        }
        SegSum *nx = s.segments().after(Stream::Out, curSeg);
        if (!nx)
        {
            break; // the open segment: the cursor stays at its end
        }
        sum = nx;
        curOrd = 0;
    }
    o.endArr();
    o.key("has_more");
    o.raw(more ? "true" : "false");
    char c[Api::CURSOR_LEN + 1];
    Api::encodeCursor(q.instance, curSeg, (uint16_t)curOrd, c);
    o.key("next_cursor");
    o.str(c);
    o.endObj();
    return !o.overflow();
}

bool lookupOut(MessageStore &s, uint32_t id, uint8_t *rec, OutView &v, const OutEntry *&live, SideEntry &side)
{
    live = s.outbox().find(id);
    if (live)
    {
        char p[32];
        snprintf(p, sizeof(p), "/ms/ob/%" PRIu32, id);
        size_t n = 0, len = 0;
        const long sz = s.fs().size(p);
        const uint8_t *b = nullptr;
        if (sz > 0 && (size_t)sz <= MAX_RECORD && s.fs().read(p, 0, rec, (size_t)sz, n) && n == (size_t)sz)
        {
            b = unwrapFile(rec, n, MAGIC_OB, len);
        }
        if (!b || !parseOut(b, len, v) || v.id != id)
        {
            v = OutView();
            v.id = id;
            v.parts = live->parts;
            v.keyId = live->keyId;
            v.createdAt = live->createdEpoch();
        }
        return true;
    }
    // Archive: segments whose id range holds it; the sidecar has the ids
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        SegSum &sum = s.segments().slot(i);
        if (!sum.seg || sum.stream() != Stream::Out || id < sum.minId || id > sum.maxId)
        {
            continue;
        }
        const long sc = s.sidecarCount(sum.seg);
        for (uint32_t k = sc > 0 ? (uint32_t)sc : 0; k-- > 0;)
        {
            if (!s.readSidecar(sum.seg, k, side) || side.id != id)
            {
                continue;
            }
            uint32_t next;
            s.segments().acquire(sum.seg);
            const size_t len = s.readRecord(Stream::Out, sum.seg, side.offset, rec, next);
            s.segments().release(sum.seg);
            if (len && parseOut(rec + REC_HEADER, len, v) && v.id == id)
            {
                return true;
            }
        }
    }
    return false;
}

bool renderSms(MessageStore &s, uint32_t id, const Clock &now, uint8_t *rec, JsonOut &o, bool withText)
{
    OutView v;
    const OutEntry *live = nullptr;
    SideEntry side;
    if (!lookupOut(s, id, rec, v, live, side))
    {
        return false;
    }
    outMessage(s, v, live ? nullptr : &side, live, now, o, withText);
    return !o.overflow();
}

bool renderActive(MessageStore &s, const Clock &now, JsonOut &o)
{
    bool truncated = false;
    o.beginObj();
    o.key("outbox");
    o.beginArr();
    for (size_t i = 0; i < Outbox::CAPACITY && !truncated; i++)
    {
        const OutEntry &e = s.outbox().slot(i);
        if (!e.id)
        {
            continue;
        }
        const StatusResult sr = s.outboxStatus(e, now);
        const size_t mk = o.mark();
        o.sep();
        o.beginObj();
        o.key("id");
        o.num(e.id);
        o.key("status");
        o.str(statusName(sr.status));
        o.key("priority");
        o.str(e.high() ? "high" : "normal");
        o.key("parts");
        o.beginArr();
        for (size_t k = 0; k < e.parts; k++)
        {
            o.sep();
            o.str(partName(e.part(k)));
        }
        o.endArr();
        o.endObj();
        if (o.overflow() || o.room() < 2 * TAIL_ROOM)
        {
            o.rollback(mk);
            truncated = true;
        }
    }
    o.endArr();
    o.key("awaiting_reports");
    o.beginArr();
    for (size_t i = 0; i < Reports::CAPACITY && !truncated; i++)
    {
        const RepEntry &r = s.reports().slot(i);
        if (!r.id)
        {
            continue;
        }
        const size_t mk = o.mark();
        o.sep();
        o.beginObj();
        o.key("id");
        o.num(r.id);
        o.key("part");
        o.num(r.part + 1);
        o.key("mr");
        o.num(r.mr);
        o.key("sent_at");
        o.iso(r.sentAt);
        o.endObj();
        if (o.overflow() || o.room() < TAIL_ROOM)
        {
            o.rollback(mk);
            truncated = true;
        }
    }
    o.endArr();
    o.key("truncated");
    o.raw(truncated ? "true" : "false");
    o.endObj();
    return !o.overflow();
}

void renderStoreDiag(MessageStore &s, JsonOut &o)
{
    const Stats &st = s.stats();
    char id[20];
    snprintf(id, sizeof(id), "%016" PRIx64, st.instanceId);
    o.beginObj();
    o.key("ready");
    o.raw(st.ready ? "true" : "false");
    o.key("instance_id");
    o.str(id);
    o.key("rebuild_ms");
    o.num(st.rebuildMs);
    o.key("in");
    o.raw("{");
    o.raw("\"segments\":");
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
    const struct
    {
        const char *k;
        uint32_t v;
    } nums[] = {{"outbox", st.outbox},
                {"reasm", st.reasm},
                {"pending_reports", st.reports},
                {"idempotency", st.idem},
                {"dedup", st.dedup},
                {"next_segment", st.nextSeg},
                {"log_bytes", st.logBytes},
                {"seq", st.seq},
                {"stored", st.stored},
                {"duplicates", st.duplicates},
                {"reports_matched", st.reportsMatched},
                {"reports_unmatched", st.reportsUnmatched},
                {"reports_dropped", st.reportsDropped},
                {"unacked_evicted", st.unackedEvicted},
                {"evictions", st.evictions},
                {"checkpoints", st.checkpoints},
                {"enqueued", st.enqueued},
                {"archived", st.archived},
                {"parts_sent", st.partsSent},
                {"io_errors", st.ioErrors},
                {"torn_tails", st.tornTails},
                {"log_torn_records", st.logTornRecords},
                {"corrupt_bytes", st.corruptBytes},
                {"reconciled", st.reconciled},
                {"fs_writes", st.fsWrites},
                {"fs_write_bytes", st.fsBytes}};
    for (const auto &n : nums)
    {
        o.key(n.k);
        o.num(n.v);
    }
    o.key("alarms");
    o.beginArr();
    if (st.alarmStorage)
    {
        o.sep();
        o.str("storage.error");
    }
    if (st.alarmUnacked)
    {
        o.sep();
        o.str("inbox.evicted");
    }
    if (st.alarmStateLost)
    {
        o.sep();
        o.str("storage.state_lost");
    }
    if (st.alarmMissingOb)
    {
        o.sep();
        o.str("storage.missing_message");
    }
    if (st.alarmCorrupt)
    {
        o.sep();
        o.str("storage.corrupt");
    }
    o.endArr();
    o.key("last_error");
    o.str(st.lastError);
    o.endObj();
}
} // namespace Store
