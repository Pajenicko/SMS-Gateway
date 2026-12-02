/**
 * SMS Gateway Pro
 *
 * Reports - the table of parts waiting for a status report (design 3.5:
 * 384 x 24 B) and the matching of a received STATUS-REPORT to one of
 * them. RAM is authoritative; it is rebuilt from the checkpoint and the
 * state log (Store/MessageStore.h): an entry is added by the "sent" record
 * of a part with a report asked, gets its segment + ordinal from the
 * "archived" record (a late report then rewrites exactly one sidecar
 * entry, no search), is removed by a final "report" record, by "segdrop"
 * (its out/ segment evicted) or when the full table drops the oldest.
 * Pure C++, unit-tested natively (test/test_store_units).
 *
 * Matching: MR + the normalised recipient (TP-RA may come in the national
 * format) + sent_at <= the report time <= report_deadline (sent_at +
 * validity + 1 h). Several candidates: the report's TP-SCTS (when the
 * SMSC received the submission) within +-2 min of the gateway's own
 * sent_at decides (the closest), otherwise the newest unmatched part.
 * Without a valid clock the window is not checked and the newest wins.
 * +CMGS returns only the MR, the gateway knows nothing else of the submit.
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
#include <cstring>

#include "Limits.h"
#include "MsgStatus.h"

namespace Store
{
// FNV-1a of a normalised number ("+420...")
inline uint32_t numberHash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; s && *s; s++)
    {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

struct RepEntry // 24 B
{
    uint32_t id = 0; // 0 = free
    uint32_t sentAt = 0; // wall clock (0 = no clock when sent)
    uint32_t recipHash = 0;
    uint32_t seg = 0;      // out/ segment of the snapshot (0 = not archived yet)
    uint16_t ordinal = 0;  // its entry in the segment's sidecar
    uint16_t validityMin = 0;
    uint8_t mr = 0;
    uint8_t part = 0;
    uint8_t status = Report::AWAITING; // AWAITING, a pending 0x20..0x3F, or a final one kept until archived
    uint8_t spare = 0;

    bool archived() const { return seg != 0; }
    bool finalStatus() const { return Report::delivered(status) || Report::failed(status); }
    uint32_t deadline() const { return sentAt ? sentAt + (uint32_t)validityMin * 60 + 3600 : 0; }
};
static_assert(sizeof(RepEntry) == 24, "report entry is 24 B (design 3.5)");

class Reports
{
public:
    static constexpr size_t CAPACITY = REPORTS_CAPACITY;
    static constexpr uint32_t SCTS_TOLERANCE_S = 120;
    // The report may come slightly before the gateway noted sent_at (the
    // result line is read after the SMSC answered): this much slack
    static constexpr uint32_t EARLY_SLACK_S = 60;

    RepEntry *find(uint32_t id, uint8_t part)
    {
        for (auto &e : e_)
        {
            if (e.id == id && e.part == part && id)
            {
                return &e;
            }
        }
        return nullptr;
    }

    // Adds a pending entry; a full table drops the oldest first (dropped
    // = it, id 0 when nothing was dropped)
    RepEntry *add(const RepEntry &n, RepEntry &dropped)
    {
        dropped = RepEntry();
        RepEntry *old = find(n.id, n.part);
        if (old)
        {
            *old = n;
            return old;
        }
        RepEntry *freeSlot = nullptr;
        RepEntry *oldest = nullptr;
        for (auto &e : e_)
        {
            if (e.id == 0)
            {
                if (!freeSlot)
                {
                    freeSlot = &e;
                }
                continue;
            }
            if (!oldest || older(e, *oldest))
            {
                oldest = &e;
            }
        }
        if (!freeSlot)
        {
            dropped = *oldest;
            freeSlot = oldest;
            n_--;
        }
        *freeSlot = n;
        n_++;
        return freeSlot;
    }

    void remove(RepEntry *e)
    {
        if (e && e->id)
        {
            *e = RepEntry();
            n_--;
        }
    }

    // Archived: the entries of id get their segment + ordinal
    void archived(uint32_t id, uint32_t seg, uint16_t ordinal)
    {
        for (auto &e : e_)
        {
            if (e.id == id)
            {
                e.seg = seg;
                e.ordinal = ordinal;
            }
        }
    }

    // Drops the entries of an evicted out/ segment; returns how many
    size_t dropSegment(uint32_t seg)
    {
        size_t k = 0;
        for (auto &e : e_)
        {
            if (e.id && e.seg == seg)
            {
                remove(&e);
                k++;
            }
        }
        return k;
    }

    // Drops the entries of a message (e.g. it could not be archived)
    size_t dropMessage(uint32_t id)
    {
        size_t k = 0;
        for (auto &e : e_)
        {
            if (e.id == id)
            {
                remove(&e);
                k++;
            }
        }
        return k;
    }

    struct Key
    {
        uint8_t mr = 0;
        uint32_t recipHash = 0;
        int64_t sctsUtc = 0; // 0 = invalid
        uint32_t now = 0;    // wall clock when the report came (0 = none)
    };

    // The entry the report belongs to (nullptr = none). Two passes over
    // the table, no candidate list (the StoreTask stack is 8 kB)
    RepEntry *match(const Key &k)
    {
        RepEntry *newest = nullptr, *closest = nullptr;
        int64_t bestDiff = 0;
        size_t n = 0;
        for (auto &e : e_)
        {
            if (!eligible(e, k))
            {
                continue;
            }
            n++;
            if (!newest || newer(e, *newest))
            {
                newest = &e;
            }
            if (k.sctsUtc > 0 && e.sentAt)
            {
                int64_t d = k.sctsUtc - (int64_t)e.sentAt;
                d = d < 0 ? -d : d;
                if (d <= (int64_t)SCTS_TOLERANCE_S && (!closest || d < bestDiff || (d == bestDiff && newer(e, *closest))))
                {
                    closest = &e;
                    bestDiff = d;
                }
            }
        }
        if (n <= 1 || !closest)
        {
            return newest;
        }
        return closest;
    }

    // Entries whose report_deadline is over (wall clock): the first, nullptr = none
    RepEntry *overdue(uint32_t now)
    {
        if (!now)
        {
            return nullptr;
        }
        for (auto &e : e_)
        {
            if (e.id && e.sentAt && e.archived() && !e.finalStatus() && now > e.deadline())
            {
                return &e;
            }
        }
        return nullptr;
    }

    size_t count() const { return n_; }
    RepEntry &slot(size_t i) { return e_[i]; }
    const RepEntry &slot(size_t i) const { return e_[i]; }
    void clear()
    {
        for (auto &e : e_)
        {
            e = RepEntry();
        }
        n_ = 0;
    }
    // After loading slots directly (checkpoint)
    void recount()
    {
        n_ = 0;
        for (const auto &e : e_)
        {
            n_ += e.id != 0;
        }
    }

private:
    static bool eligible(const RepEntry &e, const Key &k)
    {
        if (e.id == 0 || e.mr != k.mr || e.recipHash != k.recipHash || e.finalStatus())
        {
            return false;
        }
        if (k.now && e.sentAt && (k.now + EARLY_SLACK_S < e.sentAt || k.now > e.deadline()))
        {
            return false;
        }
        return true;
    }
    static bool older(const RepEntry &a, const RepEntry &b)
    {
        return a.id < b.id || (a.id == b.id && a.part < b.part);
    }
    static bool newer(const RepEntry &a, const RepEntry &b)
    {
        if (a.sentAt && b.sentAt && a.sentAt != b.sentAt)
        {
            return a.sentAt > b.sentAt;
        }
        return older(b, a);
    }
    RepEntry e_[CAPACITY];
    size_t n_ = 0;
};
} // namespace Store
