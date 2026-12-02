/**
 * SMS Gateway Pro
 *
 * Hold - "not before" a deadline on a wrapping 32-bit millisecond clock
 * (pure C++, unit-tested natively in test/test_at_parse).
 *
 * A bare deadline compared as (int32_t)(now - deadline) < 0 is wrong when
 * the deadline was never set (0 compared with a clock past 2^31 ms, 24.8
 * days, reads as "in the future" until the clock wraps) or has long passed
 * (after 2^31 ms more it reads as future again). A Hold is active only
 * after start() and only until its deadline passes once; active() then
 * clears it. Call active() regularly (the owner's loop) so a passed hold is
 * retired; holds are much shorter than 24.8 days.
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

class Hold
{
public:
    // Active for ms from now (ms < 2^31)
    void start(uint32_t now, uint32_t ms)
    {
        on_ = true;
        until_ = now + ms;
    }

    // Still before the deadline? Clears the hold once it passed
    bool active(uint32_t now)
    {
        if (on_ && (int32_t)(now - until_) < 0)
        {
            return true;
        }
        on_ = false;
        return false;
    }

    void clear() { on_ = false; }

private:
    bool on_ = false;
    uint32_t until_ = 0;
};
