/**
 * SMS Gateway Pro
 *
 * InboundPool - the received records between the modem task and the
 * StoreTask (design 3.4: store, then ack, then the modem deletes). Pure
 * C++ (std::atomic), unit-tested natively (test/test_inbound_pool).
 *
 * - offer() (modem task, never blocks): copies the record into a free slot;
 *   -1 when the pool is full or the store is not ready - the modem task
 *   then offers the record again at its next list (nothing is lost, the
 *   record stays in the modem).
 * - process() (StoreTask): stores the record; stored -> ack; an ack the
 *   modem's queue cannot take is retried (ACK_PENDING). Not stored (an I/O
 *   error) -> the slot stays, retried every RETRY_MS, never given up: the
 *   record is acknowledged only once it is stored, and a slot given up
 *   would leave it in the modem until a restart (its seen table keeps it
 *   "delivered"). A store that keeps failing fills the pool; offer() then
 *   refuses and the modem keeps the records.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace Store
{
template <size_t N, size_t MAX_TPDU> class InboundPool
{
public:
    static constexpr uint32_t RETRY_MS = 30000;
    static constexpr uint32_t ACK_RETRY_MS = 200;

    enum : uint8_t
    {
        FREE,
        FILLING,
        QUEUED,
        RETRY,       // not stored (I/O error): stored again later
        ACK_PENDING, // stored; the modem's ack queue was full
    };

    struct Slot
    {
        std::atomic<uint8_t> state{FREE};
        uint8_t storage = 0;
        uint16_t index = 0;
        uint32_t hash = 0;
        uint8_t len = 0;
        uint32_t tries = 0;
        uint32_t retryAt = 0;
        uint8_t tpdu[MAX_TPDU];
    };

    // Modem task: -1 = full / not ready / too long
    int offer(uint8_t storage, uint16_t index, uint32_t hash, const uint8_t *tpdu, size_t n, bool ready)
    {
        if (!ready || n == 0 || n > MAX_TPDU)
        {
            return -1;
        }
        for (size_t i = 0; i < N; i++)
        {
            uint8_t expect = FREE;
            if (!s_[i].state.compare_exchange_strong(expect, FILLING))
            {
                continue;
            }
            Slot &s = s_[i];
            s.storage = storage;
            s.index = index;
            s.hash = hash;
            s.len = (uint8_t)n;
            s.tries = 0;
            memcpy(s.tpdu, tpdu, n);
            s.state = QUEUED;
            return (int)i;
        }
        return -1;
    }

    // The queue post after offer() failed: the slot is free again
    void unclaim(int i)
    {
        if (i >= 0 && (size_t)i < N)
        {
            s_[i].state = FREE;
        }
    }

    // StoreTask: a queued slot. store(Slot&) -> true = durably stored (or a
    // duplicate); ack(Slot&) -> true = the modem took the ack
    template <class StoreFn, class AckFn> bool process(size_t i, uint32_t nowMs, StoreFn store, AckFn ack)
    {
        if (i >= N || s_[i].state.load() != QUEUED)
        {
            return false;
        }
        run(s_[i], nowMs, store, ack);
        return true;
    }

    // StoreTask: slots whose retry is due. true = something was done
    template <class StoreFn, class AckFn> bool retry(uint32_t nowMs, StoreFn store, AckFn ack)
    {
        bool did = false;
        for (auto &s : s_)
        {
            const uint8_t st = s.state.load();
            if ((st != RETRY && st != ACK_PENDING) || (int32_t)(nowMs - s.retryAt) < 0)
            {
                continue;
            }
            if (st == ACK_PENDING)
            {
                acked(s, nowMs, ack);
            }
            else
            {
                run(s, nowMs, store, ack);
            }
            did = true;
        }
        return did;
    }

    size_t used() const
    {
        size_t n = 0;
        for (const auto &s : s_)
        {
            n += s.state.load() != FREE;
        }
        return n;
    }
    Slot &slot(size_t i) { return s_[i]; }

    uint32_t ackRetries = 0, storeRetries = 0;

private:
    template <class StoreFn, class AckFn> void run(Slot &s, uint32_t nowMs, StoreFn store, AckFn ack)
    {
        if (store(s))
        {
            acked(s, nowMs, ack);
            return;
        }
        // Not stored: no ack (the record stays in the modem), nothing dropped
        s.tries++;
        storeRetries++;
        s.retryAt = nowMs + RETRY_MS;
        s.state = RETRY;
    }
    template <class AckFn> void acked(Slot &s, uint32_t nowMs, AckFn ack)
    {
        if (ack(s))
        {
            s.state = FREE;
            return;
        }
        ackRetries++;
        s.retryAt = nowMs + ACK_RETRY_MS;
        s.state = ACK_PENDING;
    }
    Slot s_[N];
};
} // namespace Store
