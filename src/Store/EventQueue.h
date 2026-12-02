/**
 * SMS Gateway Pro
 *
 * EventQueue - the bounded queue of notification events shared by the
 * webhook and the e-mail channel (design 4.1 "whq", 5.5, 5.7). It holds
 * references only (type, the message id, a small aux value, the time it
 * happened); the payload is rendered when a channel sends it, so it shows
 * the state at that moment.
 *
 * - Every event gets the next event_id (monotonic, persisted: never
 *   reused, also across restarts). The queue holds the ids
 *   [head, head + count) in a ring of CAPACITY entries (12 B each).
 * - Each channel has its own cursor: the id of the next event it has not
 *   delivered (or given up / filtered out). A channel moves its cursor
 *   past a batch when the batch is done; an event leaves the queue only
 *   when every ENABLED channel's cursor is past it. A disabled channel
 *   holds nothing; a channel that is switched on starts at the next new
 *   event (no flood of old ones).
 * - Full: the oldest event is dropped (also an undelivered sms.received:
 *   the inbox can still be polled); every enabled channel that had not
 *   passed it counts it in dropped(c) and moves on (design 5.5).
 * - sms.status coalescing: a new sms.status of a message that still has
 *   an sms.status no channel has started on is not queued again - that
 *   one is rendered with the state at send time anyway. An event a
 *   channel has rendered into a batch in flight (inflight(), RAM) is not
 *   reused, so a change during a send always gets an event of its own.
 * - Persistence: the message store logs every add (WhqAdd: id, type, aux,
 *   ref, time), every cursor move and every change of the enabled
 *   channels (WhqDone) in the state log and writes the whole queue into
 *   the checkpoint; replaying the records rebuilds the same queue, the
 *   same drops included (add() and the trimming depend only on the
 *   records).
 *
 * Pure C++, unit-tested natively (test/test_notify_queue).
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

#include "../Notify/Events.h"
#include "Bytes.h"

namespace Store
{
struct QEvent // 12 B
{
    uint32_t ref = 0;  // inbox / outbox id (0 for system events)
    uint32_t time = 0; // epoch s when it happened (0 = no valid clock)
    uint8_t type = 0;  // Notify::Ev
    uint8_t aux = 0;
    uint16_t spare = 0;
};
static_assert(sizeof(QEvent) == 12, "event queue entry size");

class EventQueue
{
public:
    // Design 7: 256 x 12 B. A webhook down for hours with traffic fills it;
    // the oldest go first (dropped(c)), the inbox is always the full record
    static constexpr size_t CAPACITY = 256;
    static constexpr size_t CHANNELS = Notify::CHANNELS;
    // Checkpoint section without the entries
    static constexpr size_t STATE_BYTES = 4 + 4 + 2 + 1 + CHANNELS * 4 + CHANNELS * 4 + 4;

    EventQueue() { clear(); }

    void clear()
    {
        for (auto &e : ring_)
        {
            e = QEvent();
        }
        nextId_ = 1;
        headId_ = 1;
        count_ = 0;
        mask_ = 0;
        lastInId_ = 0;
        for (size_t c = 0; c < CHANNELS; c++)
        {
            cursor_[c] = 1;
            dropped_[c] = 0;
            inflight_[c] = 0;
            pendingDrop_[c] = 0;
        }
    }

    uint32_t nextId() const { return nextId_; }
    uint32_t headId() const { return headId_; }
    size_t count() const { return count_; }
    uint8_t channels() const { return mask_; }
    bool enabled(size_t c) const { return c < CHANNELS && (mask_ >> c) & 1; }
    uint32_t cursor(size_t c) const { return c < CHANNELS ? cursor_[c] : 0; }
    uint32_t dropped(size_t c) const { return c < CHANNELS ? dropped_[c] : 0; }
    // The highest inbox id an sms.received was queued (or decided) for
    uint32_t lastInId() const { return lastInId_; }
    void setLastInId(uint32_t id)
    {
        if (id > lastInId_)
        {
            lastInId_ = id;
        }
    }

    // Undelivered events of channel c (0 when disabled)
    uint32_t backlog(size_t c) const
    {
        if (!enabled(c))
        {
            return 0;
        }
        const uint32_t from = cursor_[c] > headId_ ? cursor_[c] : headId_;
        return nextId_ > from ? nextId_ - from : 0;
    }

    // The event with that id, nullptr = not (or no longer) queued
    const QEvent *get(uint32_t id) const
    {
        if (id < headId_ || id - headId_ >= count_)
        {
            return nullptr;
        }
        return &ring_[(headStart_ + (id - headId_)) % CAPACITY];
    }

    // The first event id >= from that is queued (nextId() = none)
    uint32_t firstAtOrAfter(uint32_t from) const { return from < headId_ ? headId_ : from; }

    // A new event with the id it gets (= nextId()). Replay passes the
    // logged id: ids skipped (never logged) are fine, older ones ignored
    uint32_t add(uint8_t type, uint32_t ref, uint8_t aux, uint32_t time, uint32_t id = 0)
    {
        if (id == 0)
        {
            id = nextId_;
        }
        if (id < nextId_)
        {
            return 0; // replayed twice / older: ignored
        }
        if (count_ == 0)
        {
            headId_ = id;
            headStart_ = 0;
        }
        else if (id != headId_ + count_)
        {
            // A gap (an id was handed out but its record never written):
            // the ring holds contiguous ids, so the gap gets empty entries
            // (skipped by the channels, never counted as dropped)
            if (id - (headId_ + count_) >= CAPACITY)
            {
                while (count_)
                {
                    dropOldest();
                }
                headId_ = id;
                headStart_ = 0;
            }
            while (count_ && headId_ + count_ < id)
            {
                pushRaw(QEvent());
            }
        }
        nextId_ = id + 1;
        QEvent e;
        e.ref = ref;
        e.time = time;
        e.type = type;
        e.aux = aux;
        pushRaw(e);
        trim();
        return id;
    }

    // An sms.status of ref that no enabled channel has started on yet
    bool pendingStatus(uint32_t ref) const
    {
        uint32_t from = headId_;
        for (size_t c = 0; c < CHANNELS; c++)
        {
            if (enabled(c))
            {
                uint32_t f = cursor_[c];
                if (inflight_[c] >= f)
                {
                    f = inflight_[c] + 1;
                }
                from = f > from ? f : from;
            }
        }
        for (uint32_t id = from; id < nextId_; id++)
        {
            const QEvent *e = get(id);
            if (e && e->type == (uint8_t)Notify::Ev::SmsStatus && e->ref == ref)
            {
                return true;
            }
        }
        return false;
    }

    // Channel c is done with every event below next (delivered, given up
    // or filtered out)
    void done(size_t c, uint32_t next)
    {
        if (c >= CHANNELS)
        {
            return;
        }
        if (next > nextId_)
        {
            next = nextId_;
        }
        if (next > cursor_[c])
        {
            cursor_[c] = next;
        }
        if (inflight_[c] && next > inflight_[c])
        {
            pendingDrop_[c] = 0; // the batch in flight was delivered
        }
        trim();
    }

    // The enabled channels (bit c). Returns the channels switched on by
    // this call: their cursors start at the next new event
    uint8_t setChannels(uint8_t mask)
    {
        mask &= (uint8_t)((1u << CHANNELS) - 1);
        const uint8_t on = (uint8_t)(mask & ~mask_);
        for (size_t c = 0; c < CHANNELS; c++)
        {
            if ((on >> c) & 1)
            {
                cursor_[c] = nextId_;
                inflight_[c] = 0;
            }
        }
        mask_ = mask;
        trim();
        return on;
    }

    // The next id is at least v (after a lost checkpoint: ids are never
    // reused). The queued events go when it jumps (cannot be contiguous)
    // countMask: the channels whose undelivered events count as dropped
    // (after a lost state the enabled mask may itself be lost)
    void raiseNextId(uint32_t v, uint8_t countMask)
    {
        if (v <= nextId_)
        {
            return;
        }
        while (count_)
        {
            if (ring_[headStart_].type)
            {
                for (size_t c = 0; c < CHANNELS; c++)
                {
                    if (((countMask >> c) & 1) && cursor_[c] <= headId_)
                    {
                        dropped_[c]++;
                    }
                }
            }
            pop();
        }
        nextId_ = headId_ = v;
        headStart_ = 0;
        for (size_t c = 0; c < CHANNELS; c++)
        {
            if (cursor_[c] < v)
            {
                cursor_[c] = v;
            }
        }
    }

    // RAM only: channel c rendered the events up to id into a batch it is
    // sending (0 = none)
    void setInflight(size_t c, uint32_t id)
    {
        if (c < CHANNELS)
        {
            if (id == 0)
            {
                dropped_[c] += pendingDrop_[c]; // the batch was not delivered
                pendingDrop_[c] = 0;
            }
            inflight_[c] = id;
        }
    }

    // --- checkpoint -----------------------------------------------------------------------------
    size_t encodedSize() const { return STATE_BYTES + count_ * sizeof(QEvent); }
    void encode(Put &p) const
    {
        p.u32(nextId_);
        p.u32(headId_);
        p.u16((uint16_t)count_);
        p.u8(mask_);
        for (size_t c = 0; c < CHANNELS; c++)
        {
            p.u32(cursor_[c]);
        }
        for (size_t c = 0; c < CHANNELS; c++)
        {
            p.u32(dropped_[c]);
        }
        p.u32(lastInId_);
    }
    // The entries follow the state, one at a time (the checkpoint writer streams them)
    const QEvent &entry(size_t i) const { return ring_[(headStart_ + i) % CAPACITY]; }

    // Decodes the state; then putEntry() count times
    bool decodeState(Get &g, size_t &entries)
    {
        clear();
        nextId_ = g.u32();
        headId_ = g.u32();
        const uint16_t n = g.u16();
        mask_ = (uint8_t)(g.u8() & ((1u << CHANNELS) - 1));
        for (size_t c = 0; c < CHANNELS; c++)
        {
            cursor_[c] = g.u32();
        }
        for (size_t c = 0; c < CHANNELS; c++)
        {
            dropped_[c] = g.u32();
        }
        lastInId_ = g.u32();
        if (!g.ok() || n > CAPACITY || nextId_ == 0 || headId_ == 0 || headId_ + n != nextId_)
        {
            clear();
            return false;
        }
        for (size_t c = 0; c < CHANNELS; c++)
        {
            if (cursor_[c] > nextId_)
            {
                cursor_[c] = nextId_;
            }
        }
        entries = n;
        count_ = 0;
        headStart_ = 0;
        return true;
    }
    void putEntry(const QEvent &e) { pushRaw(e); }

private:
    void pushRaw(const QEvent &e)
    {
        if (count_ == CAPACITY)
        {
            dropOldest();
        }
        ring_[(headStart_ + count_) % CAPACITY] = e;
        count_++;
    }

    void dropOldest()
    {
        if (!count_)
        {
            return;
        }
        const bool real = ring_[headStart_].type != 0;
        for (size_t c = 0; c < CHANNELS; c++)
        {
            if (enabled(c) && cursor_[c] <= headId_)
            {
                if (real)
                {
                    // An event of the batch in flight is counted only if
                    // that batch then fails (setInflight(c, 0) without done)
                    if (inflight_[c] >= headId_)
                    {
                        pendingDrop_[c]++;
                    }
                    else
                    {
                        dropped_[c]++;
                    }
                }
                cursor_[c] = headId_ + 1;
            }
        }
        pop();
    }

    void pop()
    {
        headStart_ = (headStart_ + 1) % CAPACITY;
        headId_++;
        count_--;
        if (!count_)
        {
            headId_ = nextId_;
            headStart_ = 0;
        }
    }

    // Removes the events every enabled channel is past (all of them when
    // no channel is enabled)
    void trim()
    {
        while (count_)
        {
            bool needed = false;
            for (size_t c = 0; c < CHANNELS; c++)
            {
                needed = needed || (enabled(c) && cursor_[c] <= headId_);
            }
            if (needed)
            {
                return;
            }
            pop();
        }
        headId_ = nextId_;
        headStart_ = 0;
    }

    QEvent ring_[CAPACITY];
    uint32_t nextId_ = 1;
    uint32_t headId_ = 1;
    size_t headStart_ = 0; // ring index of headId_
    size_t count_ = 0;
    uint8_t mask_ = 0;
    uint32_t cursor_[CHANNELS] = {};
    uint32_t dropped_[CHANNELS] = {};
    uint32_t inflight_[CHANNELS] = {};
    uint32_t pendingDrop_[CHANNELS] = {}; // RAM: dropped events of the batch in flight
    uint32_t lastInId_ = 0;
};
} // namespace Store
