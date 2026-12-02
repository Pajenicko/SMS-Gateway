/**
 * SMS Gateway Pro
 *
 * Small RAM indexes of the message store (design 3.4, 4.3, 4.5, 5.3,
 * 6.3). Pure C++, unit-tested natively (test/test_store_units).
 *
 * - Dedup: the last 256 TPDU hashes (SHA-256, first 8 B) of the in/
 *   archive, rebuilt at boot from its tail; the parts in reasm/ are
 *   checked separately (Store/Reasm.h).
 * - Acks: the inbox acknowledgement bitmap, 32,768 bits over the live id
 *   range of in/ (bit = id mod 32,768; eviction keeps the live range
 *   within it). Persisted as the file "acks" (tmp + rename) together with
 *   the highest id it covers: bits of ids above that are cleared at load,
 *   and every newly assigned id clears its bit, so a stale bit of an
 *   evicted id never acknowledges a new message.
 * - Idem: the idempotency index (500 x 12 B, a ring: retention "the last
 *   N"; Api/StoreOps.h checks the 24 h window against the message's
 *   creation time).
 * - Cost: sent parts per hour and per day, globally and per API key
 *   (design 6.3; the limits are Api/Cost.h, checked by Api/StoreOps.h). Counted from the "sent"
 *   records of the state log, kept in the checkpoint.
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

namespace Store
{
class Dedup
{
public:
    static constexpr size_t CAPACITY = 256;

    void clear()
    {
        memset(h_, 0, sizeof(h_));
        head_ = 0;
        n_ = 0;
    }
    void add(uint64_t h)
    {
        h_[head_] = h;
        head_ = (head_ + 1) % CAPACITY;
        if (n_ < CAPACITY)
        {
            n_++;
        }
    }
    bool has(uint64_t h) const
    {
        for (size_t i = 0; i < n_; i++)
        {
            if (h_[i] == h)
            {
                return true;
            }
        }
        return false;
    }
    size_t count() const { return n_; }

private:
    uint64_t h_[CAPACITY] = {};
    size_t head_ = 0;
    size_t n_ = 0;
};

class Acks
{
public:
    static constexpr uint32_t BITS = 32768;
    static constexpr size_t BYTES = BITS / 8;

    void clear()
    {
        memset(b_, 0, sizeof(b_));
        upTo_ = 0;
    }
    bool acked(uint32_t id) const { return id && (b_[(id % BITS) / 8] >> (id % 8)) & 1; }
    void set(uint32_t id)
    {
        if (id)
        {
            b_[(id % BITS) / 8] |= (uint8_t)(1u << (id % 8));
        }
    }
    // A new id was assigned: its bit belonged to an evicted id
    void fresh(uint32_t id)
    {
        if (id)
        {
            b_[(id % BITS) / 8] &= (uint8_t) ~(1u << (id % 8));
        }
        if (id > upTo_)
        {
            upTo_ = id;
        }
    }
    // After loading the file: ids (fileUpTo, lastId] were assigned later -> unacked
    void loaded(uint32_t fileUpTo, uint32_t lastId)
    {
        upTo_ = fileUpTo;
        for (uint32_t id = fileUpTo + 1; id <= lastId && id - fileUpTo <= BITS; id++)
        {
            fresh(id);
        }
    }
    // Unacknowledged ids in [lo, hi] (hi - lo < BITS)
    uint32_t unacked(uint32_t lo, uint32_t hi) const
    {
        uint32_t k = 0;
        for (uint32_t id = lo; id && id <= hi && id - lo < BITS; id++)
        {
            k += !acked(id);
        }
        return k;
    }
    uint32_t upTo() const { return upTo_; }
    uint8_t *bits() { return b_; }
    const uint8_t *bits() const { return b_; }

private:
    uint8_t b_[BYTES] = {};
    uint32_t upTo_ = 0;
};

struct IdemEntry // 12 B
{
    uint32_t key = 0;  // hash of (key_id, Idempotency-Key); 0 = free
    uint32_t body = 0; // hash of the request body
    uint32_t id = 0;   // the message
};
static_assert(sizeof(IdemEntry) == 12, "idempotency entry is 12 B (design 5.3)");

class Idem
{
public:
    static constexpr size_t CAPACITY = IDEMPOTENCY_CAPACITY;

    void clear()
    {
        for (auto &e : e_)
        {
            e = IdemEntry();
        }
        head_ = 0;
    }
    void add(uint32_t key, uint32_t body, uint32_t id)
    {
        if (!key)
        {
            return;
        }
        e_[head_] = {key, body, id};
        head_ = (uint16_t)((head_ + 1) % CAPACITY);
    }
    // The newest entry of key, nullptr = none
    const IdemEntry *find(uint32_t key) const
    {
        if (!key)
        {
            return nullptr;
        }
        for (size_t k = 1; k <= CAPACITY; k++)
        {
            const IdemEntry &e = e_[(head_ + CAPACITY - k) % CAPACITY];
            if (e.key == key)
            {
                return &e;
            }
        }
        return nullptr;
    }
    size_t count() const
    {
        size_t n = 0;
        for (const auto &e : e_)
        {
            n += e.key != 0;
        }
        return n;
    }
    IdemEntry *raw() { return e_; }
    uint16_t &head() { return head_; }

private:
    IdemEntry e_[CAPACITY];
    uint16_t head_ = 0;
};

class Cost
{
public:
    static constexpr size_t KEYS = 4; // API keys (design 5.1); slot KEYS = global

    struct Counter
    {
        uint32_t hour = 0; // epoch / 3600 of the hour counted
        uint32_t day = 0;  // epoch / 86400
        uint16_t inHour = 0;
        uint16_t spare = 0;
        uint32_t inDay = 0;
    };

    void clear()
    {
        for (auto &c : c_)
        {
            c = Counter();
        }
    }
    // One sent part of key (KEYS or more = no key) at wall clock t (0 = the current buckets)
    void count(uint8_t key, uint32_t t)
    {
        bump(c_[KEYS], t);
        if (key < KEYS)
        {
            bump(c_[key], t);
        }
    }
    // Parts in the hour / day of t (0 = whatever is counted)
    uint32_t hour(uint8_t key, uint32_t t) const
    {
        const Counter &c = c_[key < KEYS ? key : KEYS];
        return (!t || c.hour == t / 3600) ? c.inHour : 0;
    }
    uint32_t day(uint8_t key, uint32_t t) const
    {
        const Counter &c = c_[key < KEYS ? key : KEYS];
        return (!t || c.day == t / 86400) ? c.inDay : 0;
    }
    Counter *raw() { return c_; }
    static constexpr size_t SLOTS = KEYS + 1;

private:
    static void bump(Counter &c, uint32_t t)
    {
        if (t)
        {
            if (c.hour != t / 3600)
            {
                c.hour = t / 3600;
                c.inHour = 0;
            }
            if (c.day != t / 86400)
            {
                c.day = t / 86400;
                c.inDay = 0;
            }
        }
        if (c.inHour < 0xFFFF)
        {
            c.inHour++;
        }
        c.inDay++;
    }
    Counter c_[SLOTS];
};
} // namespace Store
