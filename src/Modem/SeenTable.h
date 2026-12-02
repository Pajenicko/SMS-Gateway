/**
 * SMS Gateway Pro
 *
 * SeenTable - the records of the modem storage the modem task has already
 * handed to the sink (pure C++, unit-tested natively in
 * test/test_at_parse).
 *
 * M2 deletes nothing from the modem (the durable store comes in M3), so
 * every scan lists the same records again. A record is identified by its
 * storage, index and a hash of its PDU: the same index with another hash
 * is a new record (the index was reused after a deletion). A full scan of
 * a storage is authoritative: entries of that storage the scan did not
 * list are dropped (endScan), so the table never holds more than the
 * storages do (ME 180 + SM 15 places, M0). A full table drops its oldest
 * entry (counted).
 *
 * States: Delivered (handed to the sink, waiting for its ack), Acked (the
 * sink stored it), Deletable (acked, and a later complete list of that
 * storage showed the same record at that index: only now the modem task
 * deletes it), Failed (the PDU did not decode twice: not handed over, not
 * counted again). A listed record whose hash differs from the entry leaves
 * the entry alone (a garbled read must not look like a new record); a
 * complete list drops it at endScan if the index really holds another
 * record now, which is then handed over after its CMGR re-read.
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

class SeenTable
{
public:
    static constexpr size_t CAPACITY = 200; // ME 180 + SM 15 places (M0) + a margin

    enum class State : uint8_t
    {
        Free = 0,
        Delivered,
        Acked,
        Failed,
        Deletable,
    };

    struct Entry // 8 B
    {
        uint32_t hash;
        uint16_t index;
        uint8_t storage : 4; // caller's storage id (0 = ME, 1 = SM)
        uint8_t st : 4;      // State
        State state() const { return (State)st; }
        uint8_t mark; // scan generation that last listed it (the oldest is dropped first)
    };

    // FNV-1a over the PDU octets
    static uint32_t hashOf(const uint8_t *p, size_t n)
    {
        uint32_t h = 2166136261u;
        for (size_t i = 0; i < n; i++)
        {
            h ^= p[i];
            h *= 16777619u;
        }
        return h;
    }

    // Start of a full scan of storage
    void beginScan(uint8_t storage)
    {
        scanStorage = storage;
        generation++;
    }

    // A record listed by the scan in progress. Returns the entry's state
    // (Free = not known with this hash: the caller reads it again and
    // calls set()). Only a matching entry is marked as listed
    State seen(uint8_t storage, uint16_t index, uint32_t hash)
    {
        Entry *e = find(storage, index);
        if (e && e->hash == hash)
        {
            e->mark = generation;
            return e->state();
        }
        return State::Free;
    }

    // The state of a record without touching the table (Free = not known
    // with this hash)
    State known(uint8_t storage, uint16_t index, uint32_t hash)
    {
        Entry *e = find(storage, index);
        return e && e->hash == hash ? e->state() : State::Free;
    }

    // Records the outcome for a record (inserts or updates)
    void set(uint8_t storage, uint16_t index, uint32_t hash, State state)
    {
        Entry *e = find(storage, index);
        if (!e)
        {
            e = freeSlot();
        }
        e->storage = storage & 0x0F;
        e->index = index;
        e->hash = hash;
        e->st = (uint8_t)state;
        e->mark = generation;
    }

    // The sink acknowledged a record: true when it is still the one at
    // that index (then it may be deleted from the modem)
    bool ack(uint8_t storage, uint16_t index, uint32_t hash)
    {
        Entry *e = find(storage, index);
        if (!e || e->hash != hash || e->state() != State::Delivered)
        {
            return false;
        }
        e->st = (uint8_t)State::Acked;
        return true;
    }

    // The record was deleted from the modem
    void remove(uint8_t storage, uint16_t index)
    {
        Entry *e = find(storage, index);
        if (e)
        {
            e->st = (uint8_t)State::Free;
        }
    }

    // End of a complete, clean scan of storage: entries it did not list
    // are gone from the modem; acked entries it listed with the same hash
    // become Deletable. Returns how many were dropped
    size_t endScan(uint8_t storage)
    {
        size_t dropped = 0;
        for (Entry &e : entries)
        {
            if (e.state() == State::Free || e.storage != storage)
            {
                continue;
            }
            if (e.mark != generation)
            {
                e.st = (uint8_t)State::Free;
                dropped++;
            }
            else if (e.state() == State::Acked)
            {
                e.st = (uint8_t)State::Deletable; // confirmed by this complete list
            }
        }
        (void)scanStorage;
        return dropped;
    }

    // Entries of a state (all storages); state Free = used entries
    size_t count(State state) const
    {
        size_t n = 0;
        for (const Entry &e : entries)
        {
            if (state == State::Free ? e.state() != State::Free : e.state() == state)
            {
                n++;
            }
        }
        return n;
    }

    uint32_t evicted() const { return evictions; }

    // Next entry of storage to delete: acked and confirmed by a complete
    // list since (false = none)
    bool nextDeletable(uint8_t storage, uint16_t &index, uint32_t &hash) const
    {
        for (const Entry &e : entries)
        {
            if (e.state() == State::Deletable && e.storage == storage)
            {
                index = e.index;
                hash = e.hash;
                return true;
            }
        }
        return false;
    }

    void clear()
    {
        for (Entry &e : entries)
        {
            e.st = (uint8_t)State::Free;
        }
    }

private:
    Entry entries[CAPACITY] = {};
    uint32_t evictions = 0;
    uint8_t generation = 0;
    uint8_t scanStorage = 0;

    Entry *find(uint8_t storage, uint16_t index)
    {
        for (Entry &e : entries)
        {
            if (e.state() != State::Free && e.storage == storage && e.index == index)
            {
                return &e;
            }
        }
        return nullptr;
    }

    Entry *freeSlot()
    {
        Entry *oldest = &entries[0];
        for (Entry &e : entries)
        {
            if (e.state() == State::Free)
            {
                return &e;
            }
            if ((uint8_t)(generation - e.mark) > (uint8_t)(generation - oldest->mark))
            {
                oldest = &e;
            }
        }
        evictions++;
        return oldest;
    }
};
