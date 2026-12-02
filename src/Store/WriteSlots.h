/**
 * SMS Gateway Pro
 *
 * WriteSlots - the write jobs of the REST API between the AsyncTCP task
 * (submits), the StoreTask (runs) and the loop task (answers), with the
 * hand-over of the request's body block (design 2, 7). Pure C++
 * (std::atomic), unit-tested natively with a counting allocator and
 * random schedules of all three sides (test/test_write_slots).
 *
 * States (compare-and-swap):
 *
 *   FREE -> CLAIMED (submit fills it) -> PENDING (queued)
 *   PENDING -> WRITING (the task took it)    PENDING -> CANCELLED (the caller)
 *   WRITING -> DONE (reply ready)            WRITING -> ABANDONED (the caller left)
 *   DONE -> FREE (the caller sent the reply or dropped it)
 *   CANCELLED -> FREE, ABANDONED -> FREE (the task, when it gets there)
 *
 * The body block (the request's own heap block, no second copy): the
 * caller owns it until submit() succeeds; from then the slot owns it and
 * only the task frees it - after the job ran (the store copied what it
 * keeps) or when it takes a cancelled slot off its queue. Every block is
 * freed exactly once, whatever the order of the three sides:
 * - cancel(): wins only while PENDING (nothing was or will be written);
 * - abandon(): the caller gives up in any state and never touches the
 *   slot again: PENDING -> CANCELLED, WRITING -> ABANDONED (the task
 *   frees the slot when the job ends; the write itself is never undone),
 *   DONE -> FREE; a slot is never lost (a failed park() whose
 *   cancel lost the race left the slot DONE with nobody to release it).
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

namespace Store
{
template <size_t N, class Params, class Reply, size_t REPLY_BYTES> class WriteSlots
{
public:
    using FreeFn = void (*)(void *);

    enum : uint8_t
    {
        FREE,
        CLAIMED,
        PENDING,
        WRITING,
        DONE,
        CANCELLED,
        ABANDONED,
    };

    struct Slot
    {
        std::atomic<uint8_t> state{FREE};
        Params p;
        void *block = nullptr; // owned by the slot from PENDING on (nullptr = no body)
        char *body = nullptr;
        size_t bodyLen = 0;
        Reply reply;
        size_t replyLen = 0;
        char out[REPLY_BYTES + 1];
    };

    explicit WriteSlots(FreeFn f) : free_(f) {}

    static constexpr size_t size() { return N; }
    Slot &slot(size_t i) { return s_[i]; }
    uint8_t state(int i) const { return valid(i) ? s_[i].state.load() : (uint8_t)FREE; }

    // --- the caller (AsyncTCP task) -------------------------------------------------------------
    // Claims a free slot and fills it: >= 0 = the slot owns block now
    // (PENDING; the caller queues the index for the task), -1 = all busy
    // (the caller still owns block)
    int submit(const Params &p, void *block, char *body, size_t len)
    {
        for (size_t i = 0; i < N; i++)
        {
            uint8_t expect = FREE;
            if (!s_[i].state.compare_exchange_strong(expect, CLAIMED))
            {
                continue;
            }
            Slot &w = s_[i];
            w.p = p;
            w.block = block;
            w.body = body;
            w.bodyLen = len;
            w.reply = Reply();
            w.replyLen = 0;
            w.out[0] = '\0';
            w.state.store(PENDING, std::memory_order_release);
            return (int)i;
        }
        return -1;
    }

    // The index could not be queued (cannot happen: the queue holds every
    // slot): the caller keeps the block, the slot is free again
    void unsubmit(int i)
    {
        if (!valid(i))
        {
            return;
        }
        uint8_t expect = PENDING;
        if (s_[i].state.compare_exchange_strong(expect, CLAIMED))
        {
            s_[i].block = nullptr;
            s_[i].body = nullptr;
            s_[i].state.store(FREE);
        }
    }

    // PENDING -> CANCELLED: true = won, nothing was or will be written
    bool cancel(int i)
    {
        if (!valid(i))
        {
            return false;
        }
        uint8_t expect = PENDING;
        return s_[i].state.compare_exchange_strong(expect, CANCELLED);
    }

    // The reply is ready (acquire: reply / out are complete)
    bool done(int i) const { return valid(i) && s_[i].state.load(std::memory_order_acquire) == DONE; }

    // DONE -> FREE (sent, or dropped because the client left)
    void release(int i)
    {
        if (!valid(i))
        {
            return;
        }
        uint8_t expect = DONE;
        s_[i].state.compare_exchange_strong(expect, FREE);
    }

    // The caller gives up in whatever state and never touches the slot again
    void abandon(int i)
    {
        if (!valid(i))
        {
            return;
        }
        for (;;)
        {
            uint8_t st = s_[i].state.load();
            uint8_t to;
            if (st == PENDING)
            {
                to = CANCELLED; // freed by the task when it takes it off the queue
            }
            else if (st == WRITING)
            {
                to = ABANDONED; // freed by the task when the job ends
            }
            else if (st == DONE)
            {
                to = FREE;
            }
            else
            {
                return; // FREE / CANCELLED / ABANDONED: nothing of the caller's left
            }
            if (s_[i].state.compare_exchange_strong(st, to))
            {
                return;
            }
        }
    }

    // --- the task -------------------------------------------------------------------------------
    // The queued index i: true = the job is the task's to run (WRITING);
    // false = it was cancelled (its block freed, the slot free) or is not pending
    bool begin(int i)
    {
        if (!valid(i))
        {
            return false;
        }
        Slot &w = s_[i];
        uint8_t expect = PENDING;
        if (w.state.compare_exchange_strong(expect, WRITING))
        {
            return true;
        }
        if (expect == CANCELLED)
        {
            dropBody(w);
            w.state.store(FREE);
        }
        return false;
    }

    // The body is used up (the store copied what it keeps): freed now
    void bodyDone(int i)
    {
        if (valid(i))
        {
            dropBody(s_[i]);
        }
    }

    // The job ran: the reply is in the slot. WRITING -> DONE, or the slot
    // is freed when the caller abandoned it meanwhile
    void finish(int i)
    {
        if (!valid(i))
        {
            return;
        }
        Slot &w = s_[i];
        dropBody(w);
        uint8_t expect = WRITING;
        if (!w.state.compare_exchange_strong(expect, DONE, std::memory_order_release))
        {
            w.state.store(FREE); // ABANDONED: nobody waits for the reply
        }
    }

private:
    bool valid(int i) const { return i >= 0 && i < (int)N; }
    void dropBody(Slot &w)
    {
        if (w.block)
        {
            free_(w.block);
        }
        w.block = nullptr;
        w.body = nullptr;
        w.bodyLen = 0;
    }

    Slot s_[N];
    FreeFn free_;
};
} // namespace Store
