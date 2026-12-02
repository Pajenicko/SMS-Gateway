/**
 * SMS Gateway Pro
 *
 * Backoff - the retry state of one notification channel (design 5.5,
 * 5.7): after a failed attempt the next waits BASE_S, then twice as long
 * each time, at most CAP_S; a success clears it. The batch at the head of
 * a channel is given up once it has failed for GIVE_UP_S (24 h) without
 * a success - counted, and the channel goes on with the next events.
 *
 * Times are uptime seconds (no wall clock needed); a restart starts the
 * 24 h again (documented: the queue itself survives).
 *
 * Pure C++, unit-tested natively (test/test_notify_units).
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

namespace Notify
{
class Backoff
{
public:
    static constexpr uint32_t BASE_S = 10;
    static constexpr uint32_t CAP_S = 900;         // 15 min between attempts at most
    static constexpr uint32_t GIVE_UP_S = 24 * 3600; // design 5.5: retried for up to 24 h

    // Not before this uptime (s)
    bool due(uint32_t nowS) const { return failures_ == 0 || (int32_t)(nowS - nextS_) >= 0; }
    uint32_t failures() const { return failures_; }
    uint32_t nextS() const { return nextS_; }
    // Seconds until the next attempt (0 = now)
    uint32_t waitS(uint32_t nowS) const { return due(nowS) ? 0 : nextS_ - nowS; }

    // A failed attempt at nowS: returns the delay before the next one
    uint32_t fail(uint32_t nowS)
    {
        if (failures_ == 0)
        {
            firstS_ = nowS;
        }
        if (failures_ < 255)
        {
            failures_++;
        }
        uint32_t d = BASE_S;
        for (uint32_t i = 1; i < failures_ && d < CAP_S; i++)
        {
            d *= 2;
        }
        if (d > CAP_S)
        {
            d = CAP_S;
        }
        nextS_ = nowS + d;
        return d;
    }

    // The head has failed for GIVE_UP_S: give it up
    bool expired(uint32_t nowS) const { return failures_ > 0 && nowS - firstS_ >= GIVE_UP_S; }

    void reset()
    {
        failures_ = 0;
        firstS_ = 0;
        nextS_ = 0;
    }

private:
    uint32_t failures_ = 0;
    uint32_t firstS_ = 0;
    uint32_t nextS_ = 0;
};

// Hourly limit of the e-mail channel: a fixed window of an hour of uptime
// from the first mail in it. 0 = no limit
class HourlyLimit
{
public:
    explicit HourlyLimit(uint32_t perHour = 0) : limit_(perHour) {}
    void setLimit(uint32_t perHour) { limit_ = perHour; }
    uint32_t limit() const { return limit_; }

    // Room for one more now (does not count it)
    bool allows(uint32_t nowS)
    {
        roll(nowS);
        return limit_ == 0 || used_ < limit_;
    }
    void count(uint32_t nowS)
    {
        roll(nowS);
        used_++;
    }
    uint32_t used(uint32_t nowS)
    {
        roll(nowS);
        return used_;
    }
    // Seconds until the window ends (0 = none running)
    uint32_t resetInS(uint32_t nowS) const { return started_ ? (nowS - startS_ >= 3600 ? 0 : 3600 - (nowS - startS_)) : 0; }

private:
    void roll(uint32_t nowS)
    {
        if (!started_ || nowS - startS_ >= 3600)
        {
            started_ = true;
            startS_ = nowS;
            used_ = 0;
        }
    }
    uint32_t limit_ = 0;
    uint32_t used_ = 0;
    uint32_t startS_ = 0;
    bool started_ = false;
};
} // namespace Notify
