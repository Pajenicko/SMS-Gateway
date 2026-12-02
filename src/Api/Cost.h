/**
 * SMS Gateway Pro
 *
 * Cost - cost protection of the REST API (design 6.3), deny by default:
 *
 * 1. Destination numbers. The API takes international numbers only
 *    (E.164 "+" and 8..15 digits; "00" for "+" and the separators
 *    space - . ( ) are accepted and removed). PduSubmit encodes
 *    international numbers only (TOA 0x91), so a short code without "+"
 *    (premium SMS short codes such as 90xxx) can never be sent.
 *    a) The number must start with an allowed prefix (default "+420").
 *    b) Under +420 an allow-list (Czech numbering plan, national
 *       significant number of 9 digits): only numbers starting 2 - 5
 *       (geographic) or 6 / 7 (mobile and ordinary non-geographic) are
 *       ordinary. Everything else is refused unless the number starts
 *       with an entry of the explicit exceptions (admin; empty by
 *       default):
 *       - a national number that is not 9 digits (short / incomplete);
 *       - 0xx (invalid), 1xx (special and short services);
 *       - 8xx (freephone, shared cost and the other special ranges);
 *       - 9xx (premium rate 90x, 976 and every other 9 range: VoIP 910,
 *         private networks 95x / 97x - none of them is an SMS subscriber
 *         a business needs by default; an exception opens one);
 *       - 700 (personal numbers: forwarded wherever the holder chooses,
 *         possibly at a special rate).
 *       Other prefixes the admin allows get only the length check: there
 *       is no premium protection under them (the API page and docs/api.md
 *       say so).
 * 2. Sending limits per part: global and per key, per hour and per day.
 *    A message is refused (429 + Retry-After) when the parts already sent
 *    in this hour / day (the store's cost counters, persisted in the state
 *    log and checkpoint, design 4.5) plus the parts still waiting in the
 *    outbox plus the new message's parts would exceed a limit - a burst of
 *    queued messages cannot overrun it. Without a valid clock the counters
 *    do not roll over (they count since the clock was last valid) - the
 *    safe direction.
 *
 * Pure C++, unit-tested natively (test/test_api_units).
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

namespace Api
{
constexpr size_t NUMBER_MAX = 16; // "+" and 15 digits
constexpr size_t MAX_PREFIXES = 8;
constexpr size_t PREFIX_MAX = 8;  // "+420" .. "+4207777"
constexpr size_t MAX_EXCEPTIONS = 8;
constexpr size_t EXCEPTION_MAX = 16; // a prefix or a whole number

struct CostSettings
{
    char prefixes[MAX_PREFIXES][PREFIX_MAX + 1] = {"+420"};
    char exceptions[MAX_EXCEPTIONS][EXCEPTION_MAX + 1] = {};
    // Parts; 0 = no limit of that kind. Defaults: a small business
    // gateway (~1 part / s is the modem's own limit)
    uint32_t globalHour = 200;
    uint32_t globalDay = 1000;
};

// E.164 form of a destination: removes space - . ( ), turns a leading
// "00" into "+"; then "+" and 8..15 digits. false = not an international number
inline bool normalizeNumber(const char *in, char out[NUMBER_MAX + 1])
{
    out[0] = '\0';
    if (!in)
    {
        return false;
    }
    char t[40];
    size_t n = 0;
    for (const char *p = in; *p; p++)
    {
        const char c = *p;
        if (c == ' ' || c == '-' || c == '.' || c == '(' || c == ')')
        {
            continue;
        }
        if (n + 1 >= sizeof(t))
        {
            return false;
        }
        t[n++] = c;
    }
    t[n] = '\0';
    const char *d;
    if (t[0] == '+')
    {
        d = t + 1;
    }
    else if (t[0] == '0' && t[1] == '0')
    {
        d = t + 2;
    }
    else
    {
        return false; // national / short: not sent by the API
    }
    const size_t k = strlen(d);
    if (k < 8 || k > 15 || d[0] == '0')
    {
        return false;
    }
    for (size_t i = 0; i < k; i++)
    {
        if (d[i] < '0' || d[i] > '9')
        {
            return false;
        }
    }
    out[0] = '+';
    memcpy(out + 1, d, k + 1);
    return true;
}

// A prefix / exception entry: "+" and 1..15 digits
inline bool validPrefix(const char *p, size_t maxLen)
{
    if (!p || p[0] != '+' || !p[1])
    {
        return false;
    }
    const size_t n = strlen(p);
    if (n > maxLen)
    {
        return false;
    }
    for (size_t i = 1; i < n; i++)
    {
        if (p[i] < '0' || p[i] > '9')
        {
            return false;
        }
    }
    return true;
}

enum class NumberCheck : uint8_t
{
    Ok,
    PrefixNotAllowed, // under no allowed prefix
    Premium,          // a premium / special rate range
    Short,            // a short or incomplete number
};

inline const char *numberCheckText(NumberCheck c)
{
    switch (c)
    {
    case NumberCheck::Ok:
        return "allowed";
    case NumberCheck::PrefixNotAllowed:
        return "the number's country / prefix is not allowed (cost protection; the admin sets the allowed prefixes)";
    case NumberCheck::Premium:
        return "premium-rate, special-rate and other non-subscriber numbers are blocked (cost protection; the admin can "
               "allow one explicitly)";
    case NumberCheck::Short:
        return "short or incomplete numbers are blocked (cost protection; the admin can allow one explicitly)";
    }
    return "?";
}

inline bool startsWith(const char *s, const char *p)
{
    return p[0] && strncmp(s, p, strlen(p)) == 0;
}

// Premium / short classification of a normalised number (the built-in
// ranges: +420 only, see the top of this file)
inline NumberCheck classify(const char *e164)
{
    if (startsWith(e164, "+420"))
    {
        const char *nsn = e164 + 4;
        if (strlen(nsn) != 9 || nsn[0] == '0' || nsn[0] == '1')
        {
            return NumberCheck::Short;
        }
        if (strncmp(nsn, "700", 3) == 0)
        {
            // Personal numbers: forwarded to a number the
            // holder picks, possibly at a special rate - blocked like the
            // other special ranges unless excepted
            return NumberCheck::Premium;
        }
        if (nsn[0] >= '2' && nsn[0] <= '7')
        {
            return NumberCheck::Ok; // geographic 2-5, mobile / ordinary 6-7
        }
        return NumberCheck::Premium; // 8xx, 9xx
    }
    return NumberCheck::Ok;
}

// The whole number rule (e164 normalised)
inline NumberCheck checkNumber(const CostSettings &s, const char *e164)
{
    bool allowed = false;
    for (const auto &p : s.prefixes)
    {
        allowed = allowed || (p[0] && startsWith(e164, p));
    }
    if (!allowed)
    {
        return NumberCheck::PrefixNotAllowed;
    }
    const NumberCheck c = classify(e164);
    if (c == NumberCheck::Ok)
    {
        return c;
    }
    for (const auto &e : s.exceptions)
    {
        if (e[0] && startsWith(e164, e))
        {
            return NumberCheck::Ok; // explicitly allowed by the admin
        }
    }
    return c;
}

// --- sending limits ------------------------------------------------------------------------

struct LimitInput
{
    uint32_t epoch = 0; // 0 = no valid clock
    uint32_t newParts = 0;
    // parts sent in the current hour / day (the store's counters) and
    // parts still queued / sending in the outbox
    uint32_t keySentHour = 0, keySentDay = 0, keyPending = 0;
    uint32_t allSentHour = 0, allSentDay = 0, allPending = 0;
    uint32_t keyHourLimit = 0, keyDayLimit = 0; // 0 = none
    uint32_t globalHourLimit = 0, globalDayLimit = 0;
};

struct LimitResult
{
    bool ok = true;
    uint32_t retryAfterS = 0;
    const char *which = ""; // "key hourly" ...
};

inline uint32_t untilNextHour(uint32_t epoch)
{
    return epoch ? 3600 - epoch % 3600 : 3600;
}
inline uint32_t untilNextDay(uint32_t epoch)
{
    return epoch ? 86400 - epoch % 86400 : 3600; // without a clock: ask again in an hour
}

inline LimitResult checkLimits(const LimitInput &in)
{
    LimitResult r;
    struct L
    {
        uint32_t limit, used;
        bool day;
        const char *name;
    } ls[] = {
        {in.globalDayLimit, in.allSentDay + in.allPending, true, "global daily"},
        {in.keyDayLimit, in.keySentDay + in.keyPending, true, "key daily"},
        {in.globalHourLimit, in.allSentHour + in.allPending, false, "global hourly"},
        {in.keyHourLimit, in.keySentHour + in.keyPending, false, "key hourly"},
    };
    for (const L &l : ls)
    {
        if (l.limit && (uint64_t)l.used + in.newParts > l.limit)
        {
            const uint32_t wait = l.day ? untilNextDay(in.epoch) : untilNextHour(in.epoch);
            if (r.ok || wait > r.retryAfterS)
            {
                r.retryAfterS = wait;
                r.which = l.name;
            }
            r.ok = false;
        }
    }
    return r;
}
} // namespace Api
