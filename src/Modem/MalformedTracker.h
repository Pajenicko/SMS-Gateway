/**
 * SMS Gateway Pro
 *
 * MalformedTracker - modem storage entries that the list (AT+CMGL=4) shows
 * malformed again and again (pure C++, unit-tested natively in
 * test/test_at_parse).
 *
 * Only a complete, clean list is authoritative (ModemTask: the first drain
 * before sending, deletions, acks). A single entry the modem itself keeps
 * listing in a broken form (a header with length 0, an empty or non-hex
 * PDU line) would make every list incomplete for ever and block sending.
 * So: an entry malformed in STRIKES consecutive CLEAN lists (final OK, no
 * UART error) is "failed": counted, shown on the status page (index only,
 * never content), excluded from completeness, never deleted
 * automatically. An entry that lists fine again is forgotten. Lines that
 * cannot be attributed to an index are tracked as one pseudo entry
 * (UNATTRIBUTED) per storage. A list with a UART error changes nothing.
 * More malformed entries than CAPACITY: once the tracked ones are failed,
 * the rest must not block sending for ever - Overflow (an alarm; the list
 * still never confirms a deletion).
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

class MalformedTracker
{
public:
    static constexpr size_t CAPACITY = 8;
    static constexpr uint8_t STRIKES = 3;
    static constexpr uint16_t UNATTRIBUTED = 0xFFFF;

    enum class Result : uint8_t
    {
        Incomplete, // a malformed entry is not excluded (yet), or the list was not clean
        Complete,   // every malformed entry is excluded (failed)
        Overflow,   // ... except entries the table had no room for: sending may go on
                    // (alarm), but the list is not authoritative for deletions
    };

    // After a list of storage: bad = the entries malformed in it (indexes,
    // UNATTRIBUTED). A list that was not clean changes nothing
    Result endList(uint8_t storage, bool clean, const uint16_t *bad, size_t n)
    {
        overflowNow_ = false;
        if (!clean)
        {
            return Result::Incomplete;
        }
        // Entries of this storage that listed fine this time: forgotten
        for (Entry &e : entries_)
        {
            if (e.used && e.storage == storage && !contains(bad, n, e.index))
            {
                e.used = false;
            }
        }
        bool all = true, untracked = false;
        for (size_t k = 0; k < n; k++)
        {
            Entry *e = find(storage, bad[k]);
            if (!e)
            {
                e = freeSlot();
                if (!e)
                {
                    overflow_++;
                    untracked = true;
                    continue;
                }
                *e = Entry{true, storage, bad[k], 0};
            }
            if (e->strikes < STRIKES)
            {
                e->strikes++;
                if (e->strikes == STRIKES)
                {
                    newlyFailed_++;
                }
            }
            all = all && e->strikes >= STRIKES;
        }
        if (!all)
        {
            return Result::Incomplete;
        }
        overflowNow_ = untracked;
        return untracked ? Result::Overflow : Result::Complete;
    }

    // The last list had more malformed entries than the table holds
    bool overflowing() const { return overflowNow_; }

    bool failed(uint8_t storage, uint16_t index) const
    {
        const Entry *e = find(storage, index);
        return e && e->strikes >= STRIKES;
    }

    // Failed entries now; the first one (for the status page)
    size_t failedCount(uint8_t *storage = nullptr, uint16_t *index = nullptr) const
    {
        size_t n = 0;
        for (const Entry &e : entries_)
        {
            if (e.used && e.strikes >= STRIKES)
            {
                if (n == 0 && storage && index)
                {
                    *storage = e.storage;
                    *index = e.index;
                }
                n++;
            }
        }
        return n;
    }

    // Entries that became failed since the last call (for the log)
    uint32_t takeNewlyFailed()
    {
        const uint32_t n = newlyFailed_;
        newlyFailed_ = 0;
        return n;
    }

    uint32_t overflow() const { return overflow_; }

private:
    struct Entry
    {
        bool used;
        uint8_t storage;
        uint16_t index;
        uint8_t strikes;
    };
    Entry entries_[CAPACITY] = {};
    uint32_t newlyFailed_ = 0;
    uint32_t overflow_ = 0;
    bool overflowNow_ = false;

    static bool contains(const uint16_t *bad, size_t n, uint16_t v)
    {
        for (size_t k = 0; k < n; k++)
        {
            if (bad[k] == v)
            {
                return true;
            }
        }
        return false;
    }

    Entry *find(uint8_t storage, uint16_t index)
    {
        for (Entry &e : entries_)
        {
            if (e.used && e.storage == storage && e.index == index)
            {
                return &e;
            }
        }
        return nullptr;
    }

    const Entry *find(uint8_t storage, uint16_t index) const
    {
        for (const Entry &e : entries_)
        {
            if (e.used && e.storage == storage && e.index == index)
            {
                return &e;
            }
        }
        return nullptr;
    }

    Entry *freeSlot()
    {
        for (Entry &e : entries_)
        {
            if (!e.used)
            {
                return &e;
            }
        }
        return nullptr;
    }
};
