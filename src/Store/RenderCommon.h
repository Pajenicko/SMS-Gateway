/**
 * SMS Gateway Pro
 *
 * RenderCommon - helpers shared by the JSON pages (StoreRender.h) and the
 * HTML pages of the admin interface (StoreHtml.h), both rendered in the
 * StoreTask from the message store. Pure C++.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstdio>

#include "MessageStore.h"

namespace Store
{
namespace detail
{
inline const char *alphabetName(Pdu::Alphabet a)
{
    return a == Pdu::Alphabet::Ucs2 ? "ucs2" : a == Pdu::Alphabet::Bit8 ? "binary" : "gsm7";
}

inline const char *reportName(uint8_t b)
{
    if (b == Report::NONE)
    {
        return "none";
    }
    if (b == Report::AWAITING)
    {
        return "awaiting";
    }
    if (b == Report::DROPPED)
    {
        return "dropped";
    }
    return Report::delivered(b) ? "delivered" : Report::pending(b) ? "pending" : "failed";
}

// Scans the records of one segment; fn(body, len, offset) returns false
// to stop. A damaged range is skipped (MessageStore::findRecord); false =
// the segment could not be read
template <class F> inline bool scan(MessageStore &s, Stream st, uint32_t seg, uint8_t *rec, F fn)
{
    char p[40];
    MessageStore::segPath(p, sizeof(p), st, seg);
    Fs &fs = s.fs();
    const long size = fs.size(p);
    const int h = size >= 0 ? fs.openRead(p) : -1;
    if (h < 0)
    {
        return false;
    }
    s.segments().acquire(seg);
    uint32_t off = 0;
    bool ok = true;
    MessageStore::ScanCtx ctx = s.startCtx(st, seg);
    for (;;)
    {
        RecHeader rh;
        uint32_t at = 0, skipped = 0;
        bool torn = false;
        const MessageStore::Scan r = s.findRecord(h, (uint32_t)size, off, rec, rh, at, skipped, torn, ctx);
        if (r != MessageStore::Scan::Ok)
        {
            ok = r == MessageStore::Scan::End;
            break;
        }
        if (!fn(rec + REC_HEADER, (size_t)rh.len, at))
        {
            break;
        }
        off = at + (uint32_t)rh.total();
    }
    s.segments().release(seg);
    fs.closeRead(h);
    return ok;
}

// The report byte shown for part i of message id: the pending table, else
// the sidecar (archived); a report still awaited that the table no longer
// holds is "dropped" (design 4.6)
inline uint8_t partReport(MessageStore &s, uint32_t id, size_t part, Part st, uint8_t flags, const SideEntry *side)
{
    if (st != Part::Sent || !(flags & OutEntry::F_REPORT))
    {
        return Report::NONE;
    }
    const RepEntry *r = const_cast<Reports &>(s.reports()).find(id, (uint8_t)part);
    uint8_t rep = r ? r->status : (side ? side->report[part] : Report::DROPPED);
    if (!r && (rep == Report::AWAITING || Report::pending(rep)))
    {
        rep = Report::DROPPED;
    }
    return rep;
}
} // namespace detail
} // namespace Store
