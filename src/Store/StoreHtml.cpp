/**
 * SMS Gateway Pro
 *
 * StoreHtml - see StoreHtml.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "StoreHtml.h"

#include <cinttypes>
#include <cstdio>

#include "../Api/Cursor.h"
#include "../Sms/Pdu.h"
#include "../Web/HtmlEscape.h"
#include "RenderCommon.h"
#include "StoreRender.h"
#include "TextJoin.h"

namespace Store
{
// --- HtmlOut ---------------------------------------------------------------------------------

void HtmlOut::put(const char *s, size_t n)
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

void HtmlOut::text(const char *utf8)
{
    HtmlEscape::appendHtml(*this, utf8);
}

void HtmlOut::codePoint(uint32_t cp)
{
    HtmlEscape::appendCodePoint(*this, cp);
}

void HtmlOut::num(uint32_t v)
{
    char t[12];
    snprintf(t, sizeof(t), "%" PRIu32, v);
    raw(t);
}

void HtmlOut::time(uint32_t epoch)
{
    if (!epoch)
    {
        raw("-");
        return;
    }
    // Civil from days (H. Hinnant), as JsonOut::iso
    const int64_t z = epoch / 86400 + 719468;
    const uint32_t secs = epoch % 86400;
    const int64_t era = z / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = (int64_t)yoe + era * 400 + (m <= 2);
    char t[40];
    snprintf(t, sizeof(t), "%04d-%02u-%02u %02u:%02u:%02u", (int)y, m, d, (unsigned)(secs / 3600),
             (unsigned)(secs / 60 % 60), (unsigned)(secs % 60));
    raw(t);
}

namespace
{
using detail::alphabetName;
using detail::reportName;
using detail::scan;

// Room kept after a row for the page's end (the paging links, </table>)
constexpr size_t UI_TAIL_ROOM = 320;
constexpr int UI_SEGMENTS = 4; // as the API pages (design 5.2)
constexpr size_t PREVIEW_CHARS = 40; // text shown in a list row

// Text of joined parts as escaped HTML: at most maxChars characters (the
// list preview) or until the output reaches stop (the detail page), cut
// at whole characters
struct TextCtx
{
    HtmlOut *o;
    size_t maxChars;
    size_t stop;
    size_t chars;
    bool cut;
};

void emitHtml(void *ctx, uint32_t cp)
{
    TextCtx &c = *(TextCtx *)ctx;
    if (c.cut)
    {
        return;
    }
    if (c.chars >= c.maxChars || c.o->size() >= c.stop)
    {
        c.cut = true;
        return;
    }
    c.chars++;
    c.o->codePoint(cp);
}

// The text of parts (DELIVER = deliver, else SUBMIT) into o; binary data
// as hex. Returns true when it was cut
bool textHtml(HtmlOut &o, const uint8_t *const *tpdu, const uint8_t *len, size_t parts, bool deliver,
              size_t maxChars, size_t stop, bool *binaryOut = nullptr)
{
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
    if (binaryOut)
    {
        *binaryOut = binary;
    }
    if (!any)
    {
        o.raw("<i>(not decodable)</i>");
        return false;
    }
    if (binary)
    {
        static const char H[] = "0123456789ABCDEF";
        size_t n = 0;
        o.raw("<code>");
        for (size_t i = 0; i < parts; i++)
        {
            const bool ok = deliver ? Pdu::decodeTpdu(tpdu[i], len[i], m, nullptr, 0) == Pdu::Error::None
                                    : decodeSubmit(tpdu[i], len[i], m);
            for (size_t k = m.udhLen; ok && k < m.udLen; k++)
            {
                if (n >= maxChars || o.size() + 2 > stop)
                {
                    o.raw("</code>");
                    return true;
                }
                const uint8_t b = tpdu[i][m.udOffset + k];
                const char t[3] = {H[b >> 4], H[b & 15], 0};
                o.raw(t);
                n++;
            }
        }
        o.raw("</code>");
        return false;
    }
    TextCtx tc{&o, maxChars, stop, 0, false};
    TextJoin j(emitHtml, &tc);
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
    return tc.cut;
}

void keyText(HtmlOut &o, uint8_t key)
{
    if (key == WEB_KEY_ID)
    {
        o.raw("web");
    }
    else if (key == 0xFF)
    {
        o.raw("-");
    }
    else
    {
        o.num(key);
    }
}

// Status as a class for the colour: ok (delivered / sent), w (in progress), e (failed ...)
const char *statusClass(Status st)
{
    switch (st)
    {
    case Status::Delivered:
    case Status::Sent:
        return "ok";
    case Status::Queued:
    case Status::Sending:
    case Status::Canceled:
        return "m";
    default:
        return "e";
    }
}

void statusCell(HtmlOut &o, const StatusResult &sr)
{
    o.raw("<span class=");
    o.raw(statusClass(sr.status));
    o.raw(">");
    o.raw(statusName(sr.status));
    o.raw("</span>");
    if (!sr.final)
    {
        o.raw(" <small>(not final)</small>");
    }
}

void inRow(MessageStore &s, const InView &v, HtmlOut &o)
{
    Pdu::Decoded m;
    const bool ok = Pdu::decodeTpdu(v.tpdu[0], v.len[0], m, nullptr, 0) == Pdu::Error::None;
    o.raw("<tr><td><a href=i?id=");
    o.num(v.id);
    o.raw(">");
    o.num(v.id);
    o.raw("</a><td>");
    if (v.flags & 1)
    {
        o.time(v.receivedAt);
    }
    else
    {
        o.raw("<small>no clock</small>");
    }
    o.raw("<td><bdi>");
    o.text(ok ? m.address.text : "?");
    o.raw("</bdi><td>");
    o.num(v.parts);
    if (v.kind == InKind::Incomplete)
    {
        o.raw(" <span class=w>incomplete</span>");
    }
    o.raw(s.acked(v.id) ? "<td class=ok>yes" : "<td>no");
    o.raw("<td><bdi>");
    if (textHtml(o, v.tpdu, v.len, v.parts, true, PREVIEW_CHARS, SIZE_MAX))
    {
        o.raw("\xE2\x80\xA6"); // ...
    }
    o.raw("</bdi>");
}

// The previous segment of a stream (cursor order backwards), nullptr = none
SegSum *prevSeg(MessageStore &s, Stream st, uint32_t seg)
{
    SegSum *b = nullptr;
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        SegSum &x = s.segments().slot(i);
        if (x.seg && x.stream() == st && x.seg < seg && (!b || x.seg > b->seg))
        {
            b = &x;
        }
    }
    return b;
}

void pagingLink(HtmlOut &o, const char *href, const char *label)
{
    o.raw("<a class='b b2' href='");
    o.raw(href); // generated: a path, digits / hex
    o.raw("'>");
    o.raw(label);
    o.raw("</a>");
}

void ackForm(HtmlOut &o, uint32_t id)
{
    o.raw("<form method=post action='/msg/ack' class=i>");
    o += FORM_MARK;
    o.raw("<input type=hidden name=id value=");
    o.num(id);
    o.raw("><button>Acknowledge</button></form>");
}
} // namespace

// --- received --------------------------------------------------------------------------------

bool htmlInbox(MessageStore &s, const UiInQuery &q, uint8_t *rec, HtmlOut &o)
{
    const uint16_t limit = q.limit == 0 || q.limit > UI_PAGE ? UI_PAGE : q.limit;
    const uint32_t before = q.before ? q.before : s.nextInId();
    o.raw("<section><h2>Received messages</h2><p class=m>Newest first; times UTC. Acknowledged = confirmed by an "
          "integration (POST /inbox/ack) or here.</p><table><tr><th>Id<th>Received<th>From<th>Parts<th>Ack"
          "<th>Text");
    const size_t frame = o.mark();
    uint16_t count = 0;
    uint32_t oldest = 0;  // the smallest id shown
    uint32_t lastMin = 0; // the smallest id of the last segment scanned
    bool more = false;
    int scanned = 0;
    // Offsets of the newest records of one segment below `before`: the
    // segment is read forward, its last ones are shown backwards. Static:
    // this runs in the StoreTask only (off its stack)
    static uint32_t offs[UI_PAGE];
    for (SegSum *sum = prevSeg(s, Stream::In, UINT32_MAX); sum; sum = prevSeg(s, Stream::In, sum->seg))
    {
        if (!sum->maxId || sum->minId >= before)
        {
            continue;
        }
        if (count >= limit || scanned++ >= UI_SEGMENTS)
        {
            more = true; // older messages in this segment
            break;
        }
        lastMin = sum->minId;
        const size_t want = limit - count;
        size_t total = 0;
        scan(s, Stream::In, sum->seg, rec, [&](const uint8_t *body, size_t len, uint32_t at) {
            InView v;
            if (parseIn(body, len, v) && v.id && v.id < before)
            {
                offs[total % want] = at;
                total++;
            }
            return true;
        });
        const size_t n = total < want ? total : want;
        more = total > want; // older ones in this segment
        s.segments().acquire(sum->seg);
        for (size_t k = 0; k < n; k++)
        {
            uint32_t next;
            const size_t len = s.readRecord(Stream::In, sum->seg, offs[(total - 1 - k) % want], rec, next);
            InView v;
            if (!len || !parseIn(rec + REC_HEADER, len, v) || !v.id)
            {
                continue;
            }
            const size_t mk = o.mark();
            inRow(s, v, o);
            if (o.overflow() || o.room() < UI_TAIL_ROOM)
            {
                o.rollback(mk);
                more = true;
                break;
            }
            count++;
            oldest = v.id;
        }
        s.segments().release(sum->seg);
        if (more)
        {
            break;
        }
    }
    if (o.mark() == frame)
    {
        o.raw("<tr><td colspan=6 class=m>No messages");
    }
    o.raw("</table><p>");
    if (more)
    {
        // Below the oldest shown (or, when a whole segment budget showed
        // nothing readable, below that segment)
        char href[40];
        snprintf(href, sizeof(href), "in?before=%" PRIu32, oldest ? oldest : lastMin);
        pagingLink(o, href, "Older");
    }
    if (q.before)
    {
        pagingLink(o, "in", "Newest");
    }
    o.raw("</p></section>");
    return !o.overflow();
}

bool htmlInboxOne(MessageStore &s, uint32_t id, uint8_t *rec, HtmlOut &o)
{
    SegSum *sum = s.segments().holding(Stream::In, id);
    if (!sum)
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
        Pdu::Decoded m;
        const bool ok = Pdu::decodeTpdu(v.tpdu[0], v.len[0], m, nullptr, 0) == Pdu::Error::None;
        const bool acked = s.acked(v.id);
        o.raw("<section><h2>Received message ");
        o.num(v.id);
        o.raw("</h2><table class=kv><tr><td>From<td><bdi>");
        o.text(ok ? m.address.text : "?");
        o.raw("</bdi>");
        if (ok && m.address.alphanumeric)
        {
            o.raw(" <small>(alphanumeric sender)</small>");
        }
        o.raw("<tr><td>Received<td>");
        if (v.flags & 1)
        {
            o.time(v.receivedAt);
            o.raw(" UTC");
        }
        else
        {
            o.raw("no valid clock at the time");
        }
        if (ok && m.scts.valid)
        {
            const int q = m.scts.tzQuarters * 15;
            char t[48];
            snprintf(t, sizeof(t), "20%02u-%02u-%02u %02u:%02u:%02u %c%02d:%02d", m.scts.year, m.scts.month,
                     m.scts.day, m.scts.hour, m.scts.minute, m.scts.second, q < 0 ? '-' : '+', (q < 0 ? -q : q) / 60,
                     (q < 0 ? -q : q) % 60);
            o.raw("<tr><td>SMS centre time<td>");
            o.raw(t);
        }
        o.raw("<tr><td>Encoding<td>");
        o.raw(ok ? alphabetName(m.alphabet) : "unknown");
        o.raw("<tr><td>Parts<td>");
        o.num(v.parts);
        if (ok && m.concat.present)
        {
            o.raw(" of ");
            o.num(m.concat.total);
        }
        if (v.kind == InKind::Incomplete)
        {
            o.raw(" <span class=w>incomplete (parts missing)</span>");
        }
        o.raw("<tr><td>Acknowledged<td>");
        o.raw(acked ? "<span class=ok>yes</span>" : "no");
        o.raw("</table><h3>Text</h3><div class=msg><bdi>");
        // The text up to the room left for the end of the page
        const size_t stop = o.size() + (o.room() > UI_TAIL_ROOM + 64 ? o.room() - UI_TAIL_ROOM - 64 : 0);
        if (textHtml(o, v.tpdu, v.len, v.parts, true, SIZE_MAX, stop))
        {
            o.raw("</bdi></div><p class=w>The text is longer than this page: the full text is in the API "
                  "(GET /api/v1/inbox/");
            o.num(v.id);
            o.raw(").</p>");
        }
        else
        {
            o.raw("</bdi></div>");
        }
        o.raw("<p>");
        if (!acked)
        {
            ackForm(o, v.id);
        }
        o.raw(" <a class='b b2' href=in>Back to the received messages</a></p></section>");
        return false;
    });
    return found && !o.overflow();
}

// --- sent ------------------------------------------------------------------------------------

namespace
{
// The queue (outbox in RAM, design 4.1): every entry, then the parts
// waiting for a report (as a count)
void queueSection(MessageStore &s, const Clock &now, HtmlOut &o)
{
    o.raw("<section><h2>Queue</h2><table><tr><th>Id<th>Created<th>Status<th>Parts sent<th>Priority<th>Key");
    size_t shown = 0, total = 0;
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        const OutEntry &e = s.outbox().slot(i);
        if (!e.id)
        {
            continue;
        }
        total++;
        if (o.room() < 2 * UI_TAIL_ROOM + 2048)
        {
            continue; // keep room for the sent log; the count says how many
        }
        size_t sent = 0;
        for (size_t k = 0; k < e.parts; k++)
        {
            sent += e.part(k) == Part::Sent;
        }
        o.raw("<tr><td><a href=o?id=");
        o.num(e.id);
        o.raw(">");
        o.num(e.id);
        o.raw("</a><td>");
        o.time(e.createdEpoch());
        o.raw("<td>");
        statusCell(o, s.outboxStatus(e, now));
        o.raw("<td>");
        o.num((uint32_t)sent);
        o.raw(" of ");
        o.num(e.parts);
        o.raw(e.high() ? "<td>high<td>" : "<td>normal<td>");
        keyText(o, e.keyId);
        shown++;
    }
    if (!total)
    {
        o.raw("<tr><td colspan=6 class=m>Empty");
    }
    o.raw("</table><p class=m>");
    o.num((uint32_t)total);
    o.raw(" of 150 in the queue");
    if (shown < total)
    {
        o.raw(" (");
        o.num((uint32_t)shown);
        o.raw(" shown)");
    }
    o.raw("; ");
    o.num((uint32_t)s.reports().count());
    o.raw(" sent parts waiting for a delivery report.</p></section>");
}

void sentRow(MessageStore &s, const OutView &v, const SideEntry &side, const Clock &now, HtmlOut &o)
{
    o.raw("<tr><td><a href=o?id=");
    o.num(v.id);
    o.raw(">");
    o.num(v.id);
    o.raw("</a><td>");
    o.time(v.createdAt);
    o.raw("<td><bdi>");
    o.text(v.to);
    o.raw("</bdi><td>");
    statusCell(o, s.archivedStatus(v, side, now));
    o.raw("<td>");
    o.num(v.parts);
    o.raw("<td>");
    keyText(o, v.keyId);
    o.raw("<td><bdi>");
    o.text(v.ref);
    o.raw("</bdi>");
}
} // namespace

bool htmlSent(MessageStore &s, const UiOutQuery &q, const Clock &now, uint8_t *rec, HtmlOut &o)
{
    const uint16_t limit = q.limit == 0 || q.limit > UI_PAGE ? UI_PAGE : q.limit;
    if (!q.cursorSeg)
    {
        queueSection(s, now, o);
    }
    o.raw("<section><h2>Sent log</h2><p class=m>Newest first (by the time a message left the queue); times UTC. "
          "Key: the API key_id, web = this interface.</p><table><tr><th>Id<th>Created<th>To<th>Status<th>Parts"
          "<th>Key<th>Ref");
    const size_t frame = o.mark();
    // Start: the entry before the cursor, else the newest entry
    SegSum *sum = nullptr;
    uint32_t ord = 0; // entries [0, ord) of sum are still to show
    if (q.cursorSeg)
    {
        sum = s.segments().find(q.cursorSeg);
        if (sum && sum->stream() == Stream::Out)
        {
            ord = q.cursorOrd;
        }
        else
        {
            sum = prevSeg(s, Stream::Out, q.cursorSeg); // evicted: the next older one that exists
            ord = UINT32_MAX;
        }
    }
    else
    {
        sum = prevSeg(s, Stream::Out, UINT32_MAX);
        ord = UINT32_MAX;
    }
    uint16_t count = 0;
    bool more = false;
    int scanned = 0;
    uint32_t curSeg = 0, curOrd = 0;
    while (sum && !more)
    {
        if (scanned++ >= UI_SEGMENTS)
        {
            more = true;
            curSeg = sum->seg;
            curOrd = ord;
            break;
        }
        const uint32_t seg = sum->seg;
        s.segments().acquire(seg);
        const long sc = s.sidecarCount(seg);
        const uint32_t n = sc > 0 ? (uint32_t)sc : 0;
        if (ord > n)
        {
            ord = n;
        }
        while (ord > 0)
        {
            if (count >= limit)
            {
                more = true;
                break;
            }
            SideEntry side;
            uint32_t next;
            const size_t len =
                s.readSidecar(seg, ord - 1, side) ? s.readRecord(Stream::Out, seg, side.offset, rec, next) : 0;
            OutView v;
            if (!len || !parseOut(rec + REC_HEADER, len, v))
            {
                ord--;
                continue;
            }
            const size_t mk = o.mark();
            sentRow(s, v, side, now, o);
            if (o.overflow() || o.room() < UI_TAIL_ROOM)
            {
                o.rollback(mk);
                more = true;
                break;
            }
            ord--;
            count++;
        }
        s.segments().release(seg);
        curSeg = seg;
        curOrd = ord;
        if (more)
        {
            break;
        }
        sum = prevSeg(s, Stream::Out, seg);
        ord = UINT32_MAX;
        if (sum && count >= limit)
        {
            more = true;
            curSeg = sum->seg;
            curOrd = 0xFFFF; // the end of that segment (clamped to its count)
        }
    }
    if (o.mark() == frame)
    {
        o.raw("<tr><td colspan=7 class=m>No messages");
    }
    o.raw("</table><p>");
    if (more)
    {
        char c[Api::CURSOR_LEN + 1];
        Api::encodeCursor(q.instance, curSeg, (uint16_t)(curOrd > 0xFFFF ? 0xFFFF : curOrd), c);
        char href[48];
        snprintf(href, sizeof(href), "out?c=%s", c);
        pagingLink(o, href, "Older");
    }
    if (q.cursorSeg)
    {
        pagingLink(o, "out", "Newest");
    }
    o.raw("</p></section>");
    return !o.overflow();
}

bool htmlSms(MessageStore &s, uint32_t id, const Clock &now, uint8_t *rec, HtmlOut &o)
{
    OutView v;
    const OutEntry *live = nullptr;
    SideEntry side;
    if (!lookupOut(s, id, rec, v, live, side))
    {
        return false;
    }
    const StatusResult sr = live ? s.outboxStatus(*live, now) : s.archivedStatus(v, side, now);
    const uint8_t flags = live ? live->flags : v.flags;
    const uint16_t err = live ? live->lastError : v.lastError;
    o.raw("<section><h2>Sent message ");
    o.num(v.id);
    o.raw("</h2><table class=kv><tr><td>To<td><bdi>");
    o.text(v.to[0] ? v.to : "?");
    o.raw("</bdi><tr><td>Status<td>");
    statusCell(o, sr);
    o.raw(live ? " <small>(in the queue)</small>" : " <small>(archived)</small>");
    o.raw("<tr><td>Created<td>");
    const uint32_t created = live ? live->createdEpoch() : v.createdAt;
    if (created)
    {
        o.time(created);
        o.raw(" UTC");
    }
    else
    {
        o.raw("no valid clock at the time");
    }
    if (!live)
    {
        o.raw("<tr><td>Archived<td>");
        o.time(v.archivedAt);
    }
    o.raw("<tr><td>Encoding<td>");
    o.raw(v.encoding == (uint8_t)PduSubmit::Encoding::Ucs2 ? "ucs2" : "gsm7");
    o.raw("<tr><td>Delivery report<td>");
    o.raw((flags & OutEntry::F_REPORT) ? "asked" : "not asked");
    o.raw("<tr><td>Priority<td>");
    o.raw((flags & OutEntry::F_HIGH) ? "high" : "normal");
    o.raw("<tr><td>Key<td>");
    keyText(o, live ? live->keyId : v.keyId);
    o.raw("<tr><td>Ref<td><bdi>");
    o.text(v.ref);
    o.raw("</bdi>");
    if (err)
    {
        o.raw("<tr><td>Error code<td class=e>");
        if (err == STORAGE_ERROR)
        {
            o.raw("storage (the message file was lost)");
        }
        else
        {
            o.num(err);
        }
    }
    o.raw("</table><h3>Parts</h3><table><tr><th>#<th>State<th>Attempts<th>MR<th>Sent at<th>Report<th>Error");
    // The part an error belongs to (one per message: a part that is not
    // sent stops the rest, design 3.5)
    int errPart = -1;
    bool queued = false;
    for (size_t i = 0; i < v.parts; i++)
    {
        const Part st = live ? live->part(i) : (Part)(v.head[i].st & 0x0F);
        const uint8_t att = live ? live->attempts(i) : v.head[i].st >> 4;
        queued = queued || st == Part::Queued;
        if (err && errPart < 0 &&
            (st == Part::Failed || st == Part::Unknown || st == Part::Expired || (st == Part::Queued && att > 0)))
        {
            errPart = (int)i;
        }
    }
    for (size_t i = 0; i < v.parts; i++)
    {
        const Part st = live ? live->part(i) : (Part)(v.head[i].st & 0x0F);
        const uint8_t attempts = live ? live->attempts(i) : v.head[i].st >> 4;
        const uint8_t mr = live ? live->mr[i] : v.head[i].mr;
        const uint32_t sentAt = live ? live->sentAt(i) : v.head[i].sentAt;
        const uint8_t rep = detail::partReport(s, v.id, i, st, flags, live ? nullptr : &side);
        o.raw("<tr><td>");
        o.num((uint32_t)(i + 1));
        o.raw("<td>");
        o.raw(partName(st));
        o.raw("<td>");
        o.num(attempts);
        o.raw("<td>");
        if (st == Part::Sent)
        {
            o.num(mr);
        }
        else
        {
            o.raw("-");
        }
        o.raw("<td>");
        o.time(st == Part::Sent ? sentAt : 0);
        o.raw("<td>");
        o.raw(reportName(rep));
        if (Report::isStatus(rep))
        {
            char t[16];
            snprintf(t, sizeof(t), " (TP-ST %u)", (unsigned)rep);
            o.raw(t);
        }
        o.raw("<td>");
        if ((int)i == errPart)
        {
            if (err == STORAGE_ERROR)
            {
                o.raw("storage");
            }
            else
            {
                o.num(err);
            }
        }
        else
        {
            o.raw("-");
        }
    }
    o.raw("</table><h3>Text</h3><div class=msg><bdi>");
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
    bool cut = false;
    if (n)
    {
        const size_t stop = o.size() + (o.room() > UI_TAIL_ROOM + 64 ? o.room() - UI_TAIL_ROOM - 64 : 0);
        cut = textHtml(o, tp, ln, n, false, SIZE_MAX, stop);
    }
    else
    {
        o.raw("<i>(not available)</i>");
    }
    o.raw("</bdi></div>");
    if (cut)
    {
        o.raw("<p class=w>The text is longer than this page: the full text is in the API.</p>");
    }
    o.raw("<p>");
    if (live && queued)
    {
        o.raw("<form method=post action='/msg/cancel' class=i>");
        o += FORM_MARK;
        o.raw("<input type=hidden name=id value=");
        o.num(v.id);
        o.raw("><button class=x>Cancel the parts not sent yet</button></form>");
    }
    o.raw(" <a class='b b2' href=out>Back to the sent messages</a></p></section>");
    return !o.overflow();
}
} // namespace Store
