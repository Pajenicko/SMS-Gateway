/**
 * SMS Gateway Pro
 *
 * Segments - the RAM summaries of the archive segments (design 4.2:
 * 64 x 16 B: stream, min / max id, size, newest record day) and the
 * quota / retention / eviction decisions of design 4.4. Pure C++,
 * unit-tested natively (test/test_store_units).
 *
 * - Segment numbers are monotonic and never reused (one counter for both
 *   streams); the newest segment of a stream is the open one (appended
 *   to) and is never evicted.
 * - Quota by occupied blocks: LittleFS gives every file whole 4 kB blocks
 *   and a CTZ skip-list keeps a few pointers per block (4,088 B of data
 *   per block is a safe estimate; small files, e.g. a short sidecar, still
 *   count one block). Archive <= 3.5 MB incl. sidecars, in : out = 55 : 45
 *   (design 4.4 table) = 492 / 404 blocks.
 * - Eviction triggers: the stream's blocks over its quota, the oldest
 *   segment older than the retention (needs a valid clock), more than
 *   32,768 live ids in in/ (the ack bitmap), or the summary table full.
 *   Always the oldest segment of the stream, never the newest; a segment
 *   a reader holds (refcount) defers the eviction.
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

namespace Store
{
enum class Stream : uint8_t
{
    In = 0,
    Out = 1,
};

constexpr uint32_t BLOCK = 4096;
constexpr uint32_t BLOCK_DATA = 4088;
constexpr uint32_t SEGMENT_MAX = 65536;
constexpr uint32_t DAY0 = 1577836800; // 2020-01-01 UTC: day numbers count from it

inline uint32_t blocksFor(uint32_t bytes)
{
    return bytes == 0 ? 0 : (bytes + BLOCK_DATA - 1) / BLOCK_DATA;
}

inline uint16_t dayOf(uint32_t epoch)
{
    return epoch > DAY0 ? (uint16_t)((epoch - DAY0) / 86400 + 1) : 0;
}

struct SegSum // 16 B
{
    uint32_t seg = 0; // 0 = free
    uint32_t minId = 0, maxId = 0; // 0 / 0 = no id yet
    uint16_t newestDay = 0;        // dayOf() of the newest record (0 = unknown)
    uint16_t packed = 0;           // size / 64 (11 bits) | stream (bit 11) | sidecar blocks (bits 12-13)

    uint32_t size() const { return (uint32_t)(packed & 0x7FF) * 64; }
    Stream stream() const { return (packed & 0x800) ? Stream::Out : Stream::In; }
    uint8_t sidecarBlocks() const { return (packed >> 12) & 0x3; }
    void setSize(uint32_t bytes)
    {
        uint32_t u = (bytes + 63) / 64;
        u = u > 0x7FF ? 0x7FF : u;
        packed = (uint16_t)((packed & ~0x7FF) | u);
    }
    void setStream(Stream s) { packed = (uint16_t)((packed & ~0x800) | (s == Stream::Out ? 0x800 : 0)); }
    void setSidecarBlocks(uint32_t b)
    {
        b = b > 3 ? 3 : b;
        packed = (uint16_t)((packed & ~0x3000) | (b << 12));
    }
    uint32_t blocks() const { return blocksFor(size()) + sidecarBlocks(); }
    void addId(uint32_t id)
    {
        if (!id)
        {
            return;
        }
        if (!minId || id < minId)
        {
            minId = id;
        }
        if (id > maxId)
        {
            maxId = id;
        }
    }
};
static_assert(sizeof(SegSum) == 16, "segment summary is 16 B (design 4.2)");

struct Quota
{
    uint32_t inBlocks = 492;
    uint32_t outBlocks = 404;
    uint32_t retentionDays = 90;
    uint32_t maxLiveIn = 32768;
    uint32_t segmentBytes = SEGMENT_MAX; // smaller only in tests / on the bench (fast rotation)
};

enum class Evict : uint8_t
{
    None,
    Quota,
    Age,
    LiveIds,
    Table,
    Deferred, // needed, but the oldest segment is held by a reader
};

inline const char *evictName(Evict e)
{
    switch (e)
    {
    case Evict::None:
        return "none";
    case Evict::Quota:
        return "quota";
    case Evict::Age:
        return "age";
    case Evict::LiveIds:
        return "live ids";
    case Evict::Table:
        return "summary table";
    case Evict::Deferred:
        return "deferred (reader)";
    }
    return "?";
}

class Segments
{
public:
    // Full segments are >= 62 kB (a segment rotates only when the next
    // record does not fit): at the quotas (492 / 404 blocks, ~16 blocks a
    // segment, out/ + its sidecar) at most ~31 + 26 + the 2 open ones = 59;
    // the "table" trigger evicts at CAPACITY - 2 before that can overflow
    static constexpr size_t CAPACITY = 64;
    static constexpr size_t READERS = 6; // read jobs (4) + spare

    void clear()
    {
        for (auto &s : s_)
        {
            s = SegSum();
        }
        for (auto &r : refs_)
        {
            r = Ref();
        }
    }

    SegSum *find(uint32_t seg)
    {
        for (auto &s : s_)
        {
            if (s.seg == seg && seg)
            {
                return &s;
            }
        }
        return nullptr;
    }

    // nullptr = table full
    SegSum *add(uint32_t seg, Stream st)
    {
        SegSum *f = find(seg);
        if (f)
        {
            return f;
        }
        for (auto &s : s_)
        {
            if (s.seg == 0)
            {
                s = SegSum();
                s.seg = seg;
                s.setStream(st);
                return &s;
            }
        }
        return nullptr;
    }

    void remove(uint32_t seg)
    {
        SegSum *s = find(seg);
        if (s)
        {
            *s = SegSum();
        }
    }

    size_t count() const
    {
        size_t n = 0;
        for (const auto &s : s_)
        {
            n += s.seg != 0;
        }
        return n;
    }
    size_t count(Stream st) const
    {
        size_t n = 0;
        for (const auto &s : s_)
        {
            n += s.seg != 0 && s.stream() == st;
        }
        return n;
    }

    uint32_t blocks(Stream st) const
    {
        uint32_t b = 0;
        for (const auto &s : s_)
        {
            if (s.seg && s.stream() == st)
            {
                b += s.blocks();
            }
        }
        return b;
    }

    // Oldest / newest segment of a stream (nullptr = none)
    SegSum *oldest(Stream st)
    {
        SegSum *b = nullptr;
        for (auto &s : s_)
        {
            if (s.seg && s.stream() == st && (!b || s.seg < b->seg))
            {
                b = &s;
            }
        }
        return b;
    }
    SegSum *newest(Stream st)
    {
        SegSum *b = nullptr;
        for (auto &s : s_)
        {
            if (s.seg && s.stream() == st && (!b || s.seg > b->seg))
            {
                b = &s;
            }
        }
        return b;
    }

    // The next segment of the stream after seg (cursor order), nullptr = none
    SegSum *after(Stream st, uint32_t seg)
    {
        SegSum *b = nullptr;
        for (auto &s : s_)
        {
            if (s.seg && s.stream() == st && s.seg > seg && (!b || s.seg < b->seg))
            {
                b = &s;
            }
        }
        return b;
    }

    // in/: the segment holding id (ids grow with the segment number)
    SegSum *holding(Stream st, uint32_t id)
    {
        for (auto &s : s_)
        {
            if (s.seg && s.stream() == st && s.minId && s.minId <= id && id <= s.maxId)
            {
                return &s;
            }
        }
        return nullptr;
    }

    // Lowest live id of in/ (0 = none)
    uint32_t minLiveId(Stream st) const
    {
        uint32_t m = 0;
        for (const auto &s : s_)
        {
            if (s.seg && s.stream() == st && s.minId && (!m || s.minId < m))
            {
                m = s.minId;
            }
        }
        return m;
    }

    // Reader refcount: eviction defers a held segment
    bool acquire(uint32_t seg)
    {
        for (auto &r : refs_)
        {
            if (r.seg == seg && r.n)
            {
                r.n++;
                return true;
            }
        }
        for (auto &r : refs_)
        {
            if (r.n == 0)
            {
                r.seg = seg;
                r.n = 1;
                return true;
            }
        }
        return false;
    }
    void release(uint32_t seg)
    {
        for (auto &r : refs_)
        {
            if (r.seg == seg && r.n)
            {
                r.n--;
                return;
            }
        }
    }
    bool held(uint32_t seg) const
    {
        for (const auto &r : refs_)
        {
            if (r.seg == seg && r.n)
            {
                return true;
            }
        }
        return false;
    }

    // What should be evicted from stream st now (victim = the segment).
    // openSeg = the stream's open segment (never evicted); nextId = the
    // next id to assign in that stream; today = dayOf(now) (0 = no clock)
    Evict decide(Stream st, const Quota &q, uint32_t openSeg, uint32_t nextId, uint16_t today, uint32_t &victim)
    {
        victim = 0;
        SegSum *o = oldest(st);
        if (!o || o->seg == openSeg)
        {
            return Evict::None;
        }
        Evict why = Evict::None;
        if (blocks(st) > (st == Stream::In ? q.inBlocks : q.outBlocks))
        {
            why = Evict::Quota;
        }
        else if (today && o->newestDay && q.retentionDays && today > o->newestDay + q.retentionDays)
        {
            why = Evict::Age;
        }
        else if (st == Stream::In && minLiveId(st) && nextId - minLiveId(st) >= q.maxLiveIn)
        {
            // The lowest live id, wherever it is (an oldest segment holding
            // only status reports has none): the bitmap must never alias
            why = Evict::LiveIds;
        }
        else if (count() >= CAPACITY - 2)
        {
            why = Evict::Table;
        }
        if (why == Evict::None)
        {
            return why;
        }
        if (held(o->seg))
        {
            return Evict::Deferred;
        }
        victim = o->seg;
        return why;
    }

    SegSum &slot(size_t i) { return s_[i]; }

private:
    struct Ref
    {
        uint32_t seg = 0;
        uint16_t n = 0;
    };
    SegSum s_[CAPACITY];
    Ref refs_[READERS];
};
} // namespace Store
