/**
 * SMS Gateway Pro
 *
 * Mail - the notification e-mail (design 5.7): headers and a UTF-8 text
 * body into one buffer, ready for the DATA phase (CRLF lines, dot-stuffed,
 * without the final "."):
 *
 *   Date (only with a valid clock - the relay adds one otherwise), From,
 *   To (the recipients), Subject (the template with {event} {from} {id}
 *   {gateway} replaced; RFC 2047 encoded when not plain ASCII),
 *   Message-ID, MIME-Version, Content-Type text/plain; charset=UTF-8,
 *   Content-Transfer-Encoding quoted-printable or base64 (whichever is
 *   shorter for the text), Auto-Submitted: auto-generated,
 *   X-SMS-Gateway-Event / -Event-Id.
 *
 * Header values come only from the validated settings (Config.h refuses
 * CR / LF / control characters) and from numbers / ids the gateway made;
 * the SMS text is only ever in the encoded body, so nothing in an SMS can
 * add a header or end the DATA phase. Lines are at most 78 characters in
 * the headers (encoded words folded) and 76 in the body.
 *
 * Pure C++, unit-tested natively (test/test_notify_smtp).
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
#include <cstdio>
#include <cstring>

#include "Config.h"
#include "Mime.h"

namespace Notify
{
struct MailMeta
{
    const char *from = "";
    const char *const *rcpt = nullptr; // rcptCount addresses
    size_t rcptCount = 0;
    const char *subject = ""; // expanded, UTF-8
    uint32_t date = 0;        // epoch, 0 = no valid clock (no Date header)
    const char *event = "";   // "sms.received"
    uint32_t eventId = 0;
    uint64_t instance = 0;
    uint32_t uniq = 0;        // makes the Message-ID unique (uptime, a counter)
    const char *domain = "sms-gateway"; // the EHLO name
};

// "Wed, 25 Nov 2026 10:00:00 +0000"
inline void rfc5322Date(uint32_t epoch, char *out, size_t cap)
{
    static const char *const DAYS[] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"};
    static const char *const MONTHS[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const int64_t days = epoch / 86400;
    const uint32_t secs = epoch % 86400;
    int64_t z = days + 719468;
    const int64_t era = z / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = (int64_t)yoe + era * 400 + (m <= 2);
    snprintf(out, cap, "%s, %02u %s %04d %02u:%02u:%02u +0000", DAYS[days % 7], d, MONTHS[m - 1], (int)y,
             secs / 3600, secs / 60 % 60, secs % 60);
}

// One character of src into out at n (cap incl. the NUL): a well-formed
// UTF-8 sequence as is, a control character (C0, DEL, C1) as a space, any
// other byte as U+FFFD; nothing when it does not fit whole. Returns the
// bytes of src used (0 = out is full)
inline size_t subjectChar(const char *src, char *out, size_t &n, size_t cap)
{
    uint32_t cp = 0;
    size_t len = utf8Next(src, cp);
    const char *put = src;
    size_t k = len;
    if (len == 0)
    {
        put = "\xEF\xBF\xBD";
        k = 3;
        len = 1;
    }
    else if (cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp < 0xA0))
    {
        put = " ";
        k = 1;
    }
    if (n + k + 1 > cap)
    {
        return 0;
    }
    memcpy(out + n, put, k);
    n += k;
    return len;
}

// The subject template with its placeholders replaced. The values are the
// gateway's own (event, ids, the EHLO name) and the sender's number - an
// alphanumeric sender is the SMS sender's text: every character is checked
// (subjectChar), the result is well-formed UTF-8 cut at a character
inline void expandSubject(const char *tpl, const char *event, const char *from, uint32_t id, const char *gateway,
                          char *out, size_t cap)
{
    if (!cap)
    {
        return;
    }
    out[0] = '\0';
    if (!tpl || !tpl[0])
    {
        tpl = DEFAULT_SUBJECT;
    }
    size_t n = 0;
    char idText[12];
    snprintf(idText, sizeof(idText), "%lu", (unsigned long)id);
    bool full = false;
    for (const char *p = tpl; *p && !full;)
    {
        const char *val = nullptr;
        size_t skip = 0;
        if (strncmp(p, "{event}", 7) == 0)
        {
            val = event;
            skip = 7;
        }
        else if (strncmp(p, "{from}", 6) == 0)
        {
            val = from;
            skip = 6;
        }
        else if (strncmp(p, "{id}", 4) == 0)
        {
            val = id ? idText : "";
            skip = 4;
        }
        else if (strncmp(p, "{gateway}", 9) == 0)
        {
            val = gateway;
            skip = 9;
        }
        if (val)
        {
            for (const char *v = val; *v;)
            {
                const size_t used = subjectChar(v, out, n, cap);
                if (!used)
                {
                    full = true;
                    break;
                }
                v += used;
            }
            p += skip;
            continue;
        }
        const size_t used = subjectChar(p, out, n, cap);
        if (!used)
        {
            break;
        }
        p += used;
    }
    out[n] = '\0';
    // Collapse what the empty placeholders left at the end
    while (n && out[n - 1] == ' ')
    {
        out[--n] = '\0';
    }
}

// The whole message (headers, blank line, encoded body; dot-stuffed).
// false = it did not fit (the caller shortens the body and tries again)
inline bool composeMail(const MailMeta &m, const char *body, size_t bodyLen, Out &o)
{
    char t[96];
    if (m.date)
    {
        rfc5322Date(m.date, t, sizeof(t));
        o.put("Date: ");
        o.put(t);
        o.crlf();
    }
    o.put("From: ");
    o.put(m.from);
    o.crlf();
    o.put("To: ");
    for (size_t i = 0; i < m.rcptCount; i++)
    {
        if (i)
        {
            o.put(",\r\n ");
        }
        o.put(m.rcpt[i]);
    }
    o.crlf();
    headerText(o, "Subject", m.subject);
    snprintf(t, sizeof(t), "Message-ID: <ev%lu.%08lx%08lx.%lu@", (unsigned long)m.eventId,
             (unsigned long)(m.instance >> 32), (unsigned long)(m.instance & 0xFFFFFFFF), (unsigned long)m.uniq);
    o.put(t);
    o.put(m.domain);
    o.put(">\r\n");
    o.put("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n");
    const size_t na = nonAscii(body, bodyLen);
    const size_t qp = bodyLen + 2 * na + bodyLen / 70 * 3;
    const bool b64 = base64Len(bodyLen) + bodyLen / 57 * 2 < qp;
    o.put(b64 ? "Content-Transfer-Encoding: base64\r\n" : "Content-Transfer-Encoding: quoted-printable\r\n");
    o.put("Auto-Submitted: auto-generated\r\n");
    o.put("X-SMS-Gateway-Event: ");
    o.put(m.event);
    o.crlf();
    snprintf(t, sizeof(t), "X-SMS-Gateway-Event-Id: %lu\r\n\r\n", (unsigned long)m.eventId);
    o.put(t);
    if (b64)
    {
        base64Body(o, body, bodyLen);
    }
    else
    {
        quotedPrintable(o, body, bodyLen);
    }
    if (!o.ok())
    {
        return false;
    }
    const size_t n = dotStuff(o.buf(), o.size(), o.cap());
    if (!n)
    {
        return false;
    }
    o.resize(n);
    return true;
}
} // namespace Notify
