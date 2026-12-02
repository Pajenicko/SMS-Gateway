/**
 * SMS Gateway Pro
 *
 * Throttle - the throttle of failed API tokens (design 5.1): one global
 * token bucket. Every request without a valid token takes a token; with
 * the bucket empty it is answered 429 + Retry-After instead of 401. A
 * request with a valid token never looks at the bucket, so clients behind
 * one proxy address are never locked out by someone else's failures.
 * Guessing a 128-bit token is hopeless anyway; the bucket bounds the
 * work (a SHA-256 per attempt) and the log noise of a token scan.
 *
 * Pure C++ (times in ms on a 64-bit clock), unit-tested natively.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstdint>

namespace Api
{
class Throttle
{
public:
    static constexpr uint32_t CAPACITY = 10;        // failures in a burst
    static constexpr uint64_t REFILL_MS = 2000;      // one more every 2 s (30 a minute)

    // A failed token at now: true = answer 401, false = throttled (429);
    // retryAfterS = seconds until the next failure would be answered 401
    bool fail(uint64_t now, uint32_t &retryAfterS)
    {
        refill(now);
        if (tokens_ > 0)
        {
            tokens_--;
            retryAfterS = 0;
            return true;
        }
        throttled_++;
        const uint64_t wait = REFILL_MS - (now - last_);
        retryAfterS = (uint32_t)((wait + 999) / 1000);
        if (retryAfterS == 0)
        {
            retryAfterS = 1;
        }
        return false;
    }

    uint32_t available(uint64_t now)
    {
        refill(now);
        return tokens_;
    }
    uint32_t throttled() const { return throttled_; }

private:
    void refill(uint64_t now)
    {
        if (!started_)
        {
            started_ = true;
            last_ = now;
            return;
        }
        if (now < last_)
        {
            last_ = now; // the clock never goes back (64-bit uptime); defensive
            return;
        }
        if (tokens_ >= CAPACITY)
        {
            last_ = now; // a full bucket earns nothing: the refill clock starts at the next failure
            return;
        }
        const uint64_t steps = (now - last_) / REFILL_MS;
        if (steps)
        {
            const uint64_t t = tokens_ + steps;
            tokens_ = t > CAPACITY ? CAPACITY : (uint32_t)t;
            last_ = tokens_ == CAPACITY ? now : last_ + steps * REFILL_MS;
        }
    }

    uint32_t tokens_ = CAPACITY;
    uint64_t last_ = 0;
    bool started_ = false;
    uint32_t throttled_ = 0;
};
} // namespace Api
