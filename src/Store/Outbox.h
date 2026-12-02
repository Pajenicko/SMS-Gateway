/**
 * SMS Gateway Pro
 *
 * Outbox - the RAM index of the outgoing messages not archived yet
 * (design 3.5, 4.1: 150 x 64 B; the message data is in ob/<id>) and the
 * pure rules on it: part state transitions (the same functions run live
 * and when the state log is replayed), the scheduler (highest priority,
 * then oldest, among the messages that are ready: a part in retry backoff
 * does not block the head of the queue), retry / backoff per CMS class,
 * TTL expiry, cancel. Pure C++, unit-tested natively (test/test_store_units).
 *
 * Times: createdAt is the wall clock (epoch seconds) when one was valid
 * at creation; otherwise it is the uptime in seconds and TIME_UPTIME is
 * set (rebased to the wall clock once a clock is valid; after a restart
 * without a clock the TTL starts again from the boot - longer, never
 * shorter). Backoff deadlines are uptime seconds and live in RAM only (a
 * restart retries at once).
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

#include "../Sms/CmsClass.h"
#include "Limits.h"
#include "MsgStatus.h"

namespace Store
{
constexpr size_t MAX_PARTS = 10;

// Wall clock and uptime as the store sees them (epoch 0 = no valid clock)
struct Clock
{
    uint32_t epoch = 0;
    uint32_t uptimeS = 0;
    bool valid() const { return epoch != 0; }
};

struct OutEntry // 64 B (static_assert below)
{
    uint32_t id = 0; // 0 = free slot
    uint32_t createdAt = 0;
    uint32_t nextTryUp = 0;  // uptime s: not before (backoff; RAM only)
    uint16_t ttlMin = 0;
    uint16_t validityMin = 0;
    uint16_t lastError = 0;  // last +CMS / +CME code of a part (0 = none)
    uint8_t parts = 0;
    uint8_t flags = 0;
    uint8_t keyId = 0;
    uint8_t spare = 0;
    uint8_t st[MAX_PARTS] = {};  // Part (low 4 bits) | attempts (high 4 bits)
    uint8_t mr[MAX_PARTS] = {};
    uint16_t sentOff[MAX_PARTS] = {}; // (sent_at - createdAt) / 4 s; NO_TIME = unknown

    static constexpr uint8_t F_HIGH = 0x01;        // priority "high"
    static constexpr uint8_t F_REPORT = 0x02;      // status reports asked
    static constexpr uint8_t F_TIME_UPTIME = 0x04; // createdAt is uptime seconds
    static constexpr uint8_t F_NO_CONTENT = 0x08;  // ob/<id> was missing at boot (storage error)
    static constexpr uint16_t NO_TIME = 0xFFFF;

    Part part(size_t i) const { return (Part)(st[i] & 0x0F); }
    uint8_t attempts(size_t i) const { return st[i] >> 4; }
    void set(size_t i, Part p, uint8_t attempts) { st[i] = (uint8_t)((uint8_t)p | (attempts > 15 ? 15 : attempts) << 4); }
    bool high() const { return flags & F_HIGH; }
    bool report() const { return flags & F_REPORT; }

    // Wall clock of the creation, 0 = unknown
    uint32_t createdEpoch() const { return (flags & F_TIME_UPTIME) ? 0 : createdAt; }
    // Wall clock of a part's sent_at, 0 = unknown
    uint32_t sentAt(size_t i) const
    {
        const uint32_t c = createdEpoch();
        return (c && sentOff[i] != NO_TIME) ? c + 4u * sentOff[i] : 0;
    }

    void partStates(Part *out) const
    {
        for (size_t i = 0; i < parts; i++)
        {
            out[i] = part(i);
        }
    }

    // No part queued or sending: ready for the archive
    bool final() const
    {
        for (size_t i = 0; i < parts; i++)
        {
            const Part p = part(i);
            if (p == Part::Queued || p == Part::Sending)
            {
                return false;
            }
        }
        return true;
    }

    int sendingPart() const
    {
        for (size_t i = 0; i < parts; i++)
        {
            if (part(i) == Part::Sending)
            {
                return (int)i;
            }
        }
        return -1;
    }

    // The next part to send: the first queued one (parts go in order; a
    // part that is not sent stops the rest)
    int nextPart() const
    {
        for (size_t i = 0; i < parts; i++)
        {
            const Part p = part(i);
            if (p == Part::Queued)
            {
                return (int)i;
            }
            if (p != Part::Sent)
            {
                return -1;
            }
        }
        return -1;
    }

    bool anySent() const
    {
        for (size_t i = 0; i < parts; i++)
        {
            if (part(i) == Part::Sent || part(i) == Part::Sending || part(i) == Part::Unknown)
            {
                return true;
            }
        }
        return false;
    }
};
static_assert(sizeof(OutEntry) == 64, "outbox entry is 64 B (design 7)");

// --- transitions (live and replay) ------------------------------------------------------------

// A part's new state; failed / expired / unknown stop the rest (skipped)
inline void applyPart(OutEntry &e, size_t i, Part p, uint8_t attempts, uint8_t mr, uint16_t err, uint16_t sentOff)
{
    if (i >= e.parts)
    {
        return;
    }
    e.set(i, p, attempts);
    if (p == Part::Sent)
    {
        e.mr[i] = mr;
        e.sentOff[i] = sentOff;
    }
    if (err)
    {
        e.lastError = err;
    }
    if (p == Part::Failed || p == Part::Expired || p == Part::Unknown)
    {
        for (size_t k = i + 1; k < e.parts; k++)
        {
            if (e.part(k) == Part::Queued)
            {
                e.set(k, Part::Skipped, e.attempts(k));
            }
        }
    }
}

// TTL over: the first queued part expires, the rest is skipped
inline bool applyExpire(OutEntry &e)
{
    for (size_t i = 0; i < e.parts; i++)
    {
        if (e.part(i) == Part::Queued)
        {
            applyPart(e, i, Part::Expired, e.attempts(i), 0, 0, 0);
            return true;
        }
    }
    return false;
}

enum class CancelCheck : uint8_t
{
    Ok,       // queued parts present, none sending
    Conflict, // nothing queued any more, or a part is being sent
};

inline CancelCheck canCancel(const OutEntry &e)
{
    if (e.sendingPart() >= 0)
    {
        return CancelCheck::Conflict;
    }
    for (size_t i = 0; i < e.parts; i++)
    {
        if (e.part(i) == Part::Queued)
        {
            return CancelCheck::Ok;
        }
    }
    return CancelCheck::Conflict;
}

inline void applyCancel(OutEntry &e)
{
    for (size_t i = 0; i < e.parts; i++)
    {
        if (e.part(i) == Part::Queued)
        {
            e.set(i, Part::Canceled, e.attempts(i));
        }
    }
}

// Restart while a part was sending: unknown (design 3.5)
inline bool applyRestart(OutEntry &e)
{
    const int s = e.sendingPart();
    if (s < 0)
    {
        return false;
    }
    applyPart(e, (size_t)s, Part::Unknown, e.attempts((size_t)s), 0, 0, 0);
    return true;
}

// --- send results -----------------------------------------------------------------------------

// What the modem task reported for one part (Modem::SendJob::Outcome)
struct SendOutcome
{
    bool attempted = false;    // false: the task did not try (modem not ready, ...)
    CmsClass::Result result = CmsClass::Result::NotSentRetry;
    bool beforePrompt = false; // refused before the PDU was written
    int mr = -1;
    int cms = -1;
    int cme = -1;
};

struct PartDecision
{
    Part state;
    uint8_t attempts;
    uint16_t error;   // code kept (0 = none)
    uint32_t backoffS; // when queued again: not before this many seconds
};

constexpr uint32_t BACKOFF_BASE_S = 15;
constexpr uint32_t BACKOFF_MAX_S = 900;
constexpr uint32_t NOT_ATTEMPTED_RETRY_S = 10; // the modem refused before the PDU / was not ready

inline uint32_t backoffFor(uint8_t attempts)
{
    uint32_t s = BACKOFF_BASE_S;
    for (uint8_t i = 1; i < attempts && s < BACKOFF_MAX_S; i++)
    {
        s *= 2;
    }
    return s > BACKOFF_MAX_S ? BACKOFF_MAX_S : s;
}

// attempts = the part's attempts before this send (PDUs written so far).
// Retry per CMS class (CmsClass.h): 38 at most 2 attempts in all, other
// retryable codes 5; permanent -> failed; ambiguous -> unknown (never
// again). Not attempted / refused before the PDU with a retryable code:
// queued again, no attempt counted (no network: the queue waits)
inline PartDecision decide(const SendOutcome &o, uint8_t attempts)
{
    const int code = o.cms >= 0 ? o.cms : (o.cme >= 0 ? o.cme : 0);
    const uint16_t err = (uint16_t)(code > 0 && code < 65536 ? code : 0);
    if (!o.attempted)
    {
        return {Part::Queued, attempts, 0, NOT_ATTEMPTED_RETRY_S};
    }
    switch (o.result)
    {
    case CmsClass::Result::Sent:
        return {Part::Sent, (uint8_t)(attempts + 1), 0, 0};
    case CmsClass::Result::NotSentPermanent:
        return {Part::Failed, (uint8_t)(attempts + (o.beforePrompt ? 0 : 1)), err, 0};
    case CmsClass::Result::Ambiguous:
        return {Part::Unknown, (uint8_t)(attempts + (o.beforePrompt ? 0 : 1)), err, 0};
    case CmsClass::Result::NotSentRetry:
    default:
        break;
    }
    if (o.beforePrompt)
    {
        return {Part::Queued, attempts, err, NOT_ATTEMPTED_RETRY_S};
    }
    const uint8_t now = (uint8_t)(attempts + 1);
    if (now >= CmsClass::maxAttempts(o.cms))
    {
        return {Part::Failed, now, err, 0};
    }
    return {Part::Queued, now, err, backoffFor(now)};
}

// --- the index -------------------------------------------------------------------------------

class Outbox
{
public:
    static constexpr size_t CAPACITY = OUTBOX_CAPACITY;

    OutEntry *find(uint32_t id)
    {
        if (id == 0)
        {
            return nullptr;
        }
        for (auto &e : e_)
        {
            if (e.id == id)
            {
                return &e;
            }
        }
        return nullptr;
    }
    const OutEntry *find(uint32_t id) const { return const_cast<Outbox *>(this)->find(id); }

    // A free slot (nullptr = full)
    OutEntry *add(uint32_t id)
    {
        if (id == 0 || find(id))
        {
            return nullptr;
        }
        for (auto &e : e_)
        {
            if (e.id == 0)
            {
                e = OutEntry();
                e.id = id;
                n_++;
                return &e;
            }
        }
        return nullptr;
    }

    void remove(uint32_t id)
    {
        OutEntry *e = find(id);
        if (e)
        {
            *e = OutEntry();
            n_--;
        }
    }

    void clear()
    {
        for (auto &e : e_)
        {
            e = OutEntry();
        }
        n_ = 0;
    }

    size_t count() const { return n_; }
    bool full() const { return n_ >= CAPACITY; }
    OutEntry &slot(size_t i) { return e_[i]; }
    const OutEntry &slot(size_t i) const { return e_[i]; }

    uint32_t maxId() const
    {
        uint32_t m = 0;
        for (const auto &e : e_)
        {
            m = e.id > m ? e.id : m;
        }
        return m;
    }

    // The part to send now: highest priority, then oldest (lowest id),
    // among the messages that are ready (not in backoff, not expired,
    // nothing in flight). nullptr = none
    OutEntry *pick(const Clock &now, int &part)
    {
        OutEntry *best = nullptr;
        for (auto &e : e_)
        {
            if (e.id == 0 || e.sendingPart() >= 0)
            {
                continue;
            }
            const int p = e.nextPart();
            if (p < 0 || (int32_t)(now.uptimeS - e.nextTryUp) < 0 || isExpired(e, now))
            {
                continue;
            }
            if (!best || (e.high() && !best->high()) || (e.high() == best->high() && e.id < best->id))
            {
                best = &e;
                part = p;
            }
        }
        return best;
    }

    // Messages whose TTL is over (unsent parts left): first match, nullptr = none
    OutEntry *expired(const Clock &now)
    {
        for (auto &e : e_)
        {
            if (e.id == 0 || e.nextPart() < 0 || e.sendingPart() >= 0)
            {
                continue;
            }
            if (isExpired(e, now))
            {
                return &e;
            }
        }
        return nullptr;
    }

    static bool isExpired(const OutEntry &e, const Clock &now)
    {
        const uint32_t ttlS = (uint32_t)e.ttlMin * 60;
        if (e.flags & OutEntry::F_TIME_UPTIME)
        {
            return now.uptimeS - e.createdAt >= ttlS;
        }
        if (!now.valid())
        {
            return false; // no clock now: decided once it is back
        }
        return (int64_t)now.epoch - (int64_t)e.createdAt >= (int64_t)ttlS;
    }

    // A valid clock appeared: uptime-based creation times become wall clock
    void rebase(const Clock &now)
    {
        if (!now.valid())
        {
            return;
        }
        for (auto &e : e_)
        {
            if (e.id && (e.flags & OutEntry::F_TIME_UPTIME))
            {
                const uint32_t age = now.uptimeS - e.createdAt;
                // its parts' sentOff stayed NO_TIME (no wall clock when sent)
                e.createdAt = now.epoch - age;
                e.flags &= (uint8_t)~OutEntry::F_TIME_UPTIME;
            }
        }
    }

private:
    OutEntry e_[CAPACITY];
    size_t n_ = 0;
};
} // namespace Store
