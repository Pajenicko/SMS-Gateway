/**
 * SMS Gateway Pro
 *
 * Reasm - the index of the parts of multi-part messages waiting in reasm/
 * (design 3.4: one small file per part, at most 64). Parts are grouped by
 * (sender, reference, reference width, total); a complete group becomes
 * one snapshot in in/, then its part files are deleted. A group open for
 * TIMEOUT_S becomes an "incomplete" snapshot; a full directory closes the
 * oldest group the same way. Pure C++, unit-tested natively
 * (test/test_store_units).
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
// Group key: FNV-1a over the sender text, the reference, its width and the total
inline uint32_t groupKey(const char *sender, uint16_t ref, bool ref16, uint8_t total)
{
    uint32_t h = 2166136261u;
    auto mix = [&h](uint8_t b) {
        h ^= b;
        h *= 16777619u;
    };
    for (; sender && *sender; sender++)
    {
        mix((uint8_t)*sender);
    }
    mix(0);
    mix((uint8_t)ref);
    mix((uint8_t)(ref >> 8));
    mix(ref16 ? 1 : 0);
    mix(total);
    return h ? h : 1; // 0 = free slot
}

struct ReasmEntry // 16 B
{
    uint64_t hash = 0;  // dedup hash of the TPDU (also the file name)
    uint32_t group = 0; // 0 = free
    uint8_t seq = 0;
    uint8_t total = 0;
    uint8_t done = 0;   // archived already, only its file is left (deleting it failed): retried
    uint8_t spare = 0;
};
static_assert(sizeof(ReasmEntry) == 16, "reasm entry is 16 B (design 7)");

class Reasm
{
public:
    static constexpr size_t CAPACITY = 64;
    static constexpr uint32_t TIMEOUT_S = 3600;

    void clear()
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            e_[i] = ReasmEntry();
            since_[i] = 0;
        }
        n_ = 0;
    }

    size_t count() const { return n_; }
    bool full() const { return n_ >= CAPACITY; }
    const ReasmEntry &slot(size_t i) const { return e_[i]; }
    uint32_t since(size_t i) const { return since_[i]; }

    bool hasHash(uint64_t h) const
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group && e_[i].hash == h)
            {
                return true;
            }
        }
        return false;
    }

    // The slot holding (group, seq), -1 = none
    int find(uint32_t group, uint8_t seq) const
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group == group && !e_[i].done && e_[i].seq == seq)
            {
                return (int)i;
            }
        }
        return -1;
    }

    // Adds a part (uptimeS: when it arrived). -1 = full
    int add(uint64_t hash, uint32_t group, uint8_t seq, uint8_t total, uint32_t uptimeS)
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group == 0)
            {
                e_[i].hash = hash;
                e_[i].group = group;
                e_[i].seq = seq;
                e_[i].total = total;
                since_[i] = uptimeS;
                n_++;
                return (int)i;
            }
        }
        return -1;
    }

    // The part is in the archive; only deleting its file failed
    void markDone(size_t i)
    {
        if (i < CAPACITY && e_[i].group)
        {
            e_[i].done = 1;
        }
    }

    // A slot whose file is still to be deleted, -1 = none
    int nextDone() const
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group && e_[i].done)
            {
                return (int)i;
            }
        }
        return -1;
    }

    void removeSlot(size_t i)
    {
        if (i < CAPACITY && e_[i].group)
        {
            e_[i] = ReasmEntry();
            since_[i] = 0;
            n_--;
        }
    }

    // Distinct parts of the group present
    size_t partsOf(uint32_t group) const
    {
        size_t k = 0;
        for (size_t i = 0; i < CAPACITY; i++)
        {
            k += e_[i].group == group && !e_[i].done;
        }
        return k;
    }

    bool complete(uint32_t group, uint8_t total) const { return total > 0 && partsOf(group) >= total; }

    // Slots of the group ordered by seq into out (cap); returns the count
    size_t ordered(uint32_t group, uint8_t *out, size_t cap) const
    {
        size_t k = 0;
        for (unsigned seq = 0; seq <= 255 && k < cap; seq++)
        {
            for (size_t i = 0; i < CAPACITY && k < cap; i++)
            {
                if (e_[i].group == group && !e_[i].done && e_[i].seq == seq)
                {
                    out[k++] = (uint8_t)i;
                }
            }
        }
        return k;
    }

    // The group whose first part came first (0 = empty)
    uint32_t oldestGroup() const
    {
        int best = -1;
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group && !e_[i].done && (best < 0 || (int32_t)(since_[i] - since_[best]) < 0))
            {
                best = (int)i;
            }
        }
        return best < 0 ? 0 : e_[best].group;
    }

    // A group open for TIMEOUT_S (from its first part), 0 = none
    uint32_t timedOut(uint32_t uptimeS) const
    {
        for (size_t i = 0; i < CAPACITY; i++)
        {
            if (e_[i].group && !e_[i].done && uptimeS - since_[i] >= TIMEOUT_S)
            {
                return e_[i].group;
            }
        }
        return 0;
    }

private:
    ReasmEntry e_[CAPACITY];
    uint32_t since_[CAPACITY] = {}; // uptime s of arrival (RAM; restarted at boot)
    size_t n_ = 0;
};
} // namespace Store
