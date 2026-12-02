/**
 * SMS Gateway Pro
 *
 * LoginThrottle - the wrong-password throttle of the web login (Web/WebAuth),
 * pure C++ with the time passed in (native tests: test/test_login_throttle).
 *
 * - Per client address: MAX_FAILURES wrong passwords lock the address for
 *   LOCK_MS; failures older than LOCK_MS are forgotten.
 * - The table holds MAX_CLIENTS addresses; an entry with recent failures or
 *   a running lock is never evicted (rotating addresses cannot reset their
 *   counters). A new address with the table full of such entries gets only
 *   the global 1 s spacing.
 * - All clients together: more than GLOBAL_LIMIT failures within a minute
 *   (an attack from changing addresses) space every attempt 1 s apart.
 *
 * Taken over from the expLORA gateway firmware (WebAuth), made testable.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

class LoginThrottle
{
public:
    static constexpr size_t MAX_CLIENTS = 8;
    static constexpr uint8_t MAX_FAILURES = 5;
    static constexpr uint64_t LOCK_MS = 60000;
    static constexpr uint8_t GLOBAL_LIMIT = 10;
    static constexpr uint64_t GLOBAL_WINDOW_MS = 60000;
    static constexpr uint64_t SPACING_MS = 1000;

    // Seconds until this address may try again, 0 = allowed
    uint32_t lockedFor(uint32_t ip, uint64_t now)
    {
        if (globalFailures >= GLOBAL_LIMIT && now - globalWindowStart < GLOBAL_WINDOW_MS &&
            now - lastFailure < SPACING_MS)
        {
            return 1;
        }
        Entry *a = entryFor(ip, now);
        if (!a)
        {
            return now - lastFailure < SPACING_MS ? 1 : 0;
        }
        return ownLock(*a, now);
    }

    enum class Failure : uint8_t
    {
        First,  // the first failure of this address (worth a log line)
        Again,  // another one
        Locked, // this one locked the address
    };

    Failure recordFailure(uint32_t ip, uint64_t now)
    {
        lastFailure = now;
        if (now - globalWindowStart >= GLOBAL_WINDOW_MS)
        {
            globalWindowStart = now;
            globalFailures = 0;
        }
        if (globalFailures < 255)
        {
            globalFailures++;
        }
        Entry *e = entryFor(ip, now);
        if (!e)
        {
            return Failure::Again;
        }
        if (e->failures > 0 && now - e->lastFailureAt > LOCK_MS)
        {
            e->failures = 0; // old failures expired
        }
        e->lastFailureAt = now;
        if (++e->failures >= MAX_FAILURES)
        {
            e->failures = 0;
            e->lockedUntil = now + LOCK_MS;
            return Failure::Locked;
        }
        return e->failures == 1 ? Failure::First : Failure::Again;
    }

    // The address's own lock (not the global spacing), seconds
    uint32_t ownLockFor(uint32_t ip, uint64_t now)
    {
        Entry *e = entryFor(ip, now);
        return e ? ownLock(*e, now) : 0;
    }

    void success(uint32_t ip, uint64_t now)
    {
        Entry *e = entryFor(ip, now);
        if (e)
        {
            *e = Entry{ip, 0, 0, 0};
        }
    }

private:
    struct Entry
    {
        uint32_t ip;
        uint8_t failures;
        uint64_t lockedUntil;
        uint64_t lastFailureAt;
    };
    Entry entries[MAX_CLIENTS] = {};
    uint64_t lastFailure = 0;
    uint64_t globalWindowStart = 0;
    uint8_t globalFailures = 0;

    static uint32_t ownLock(const Entry &e, uint64_t now)
    {
        return e.lockedUntil > now ? (uint32_t)((e.lockedUntil - now) / 1000 + 1) : 0;
    }

    // The address's entry; a new address takes a free or clean entry (no
    // recent failures, no running lock); nullptr when none is clean
    Entry *entryFor(uint32_t ip, uint64_t now)
    {
        Entry *clean = nullptr;
        for (Entry &a : entries)
        {
            if (a.ip == ip)
            {
                return &a;
            }
            const bool expired = a.failures == 0 || now - a.lastFailureAt > LOCK_MS;
            if (!clean && (a.ip == 0 || (expired && a.lockedUntil <= now)))
            {
                clean = &a;
            }
        }
        if (clean)
        {
            *clean = Entry{ip, 0, 0, 0};
        }
        return clean;
    }
};
