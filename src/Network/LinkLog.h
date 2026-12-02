/**
 * SMS Gateway Pro
 *
 * LinkLog - which Ethernet link transitions get their own log line (M7).
 *
 * Every real link transition is evidence (a link that never comes back
 * after a cable is plugged in, a PHY reset that did not help): none is
 * ever left out because of a recovery streak or a quiet period. Only a
 * flapping link is rate-limited, to at most BURST own lines in any
 * WINDOW_MS (a sliding window) plus one summary line per WINDOW_MS:
 *   - a transition gets its own line while fewer than BURST transitions
 *     (own or summed) happened in the WINDOW_MS before it;
 *   - the first one over that starts the flapping: from then on the
 *     transitions are counted, and one summary line per WINDOW_MS gives the
 *     count (a steady flap of 6 or more per minute is summed up);
 *   - the flapping ends as soon as the rate is back under the limit and
 *     the pending count has been reported (the next such transition gets
 *     its own line again), or after WINDOW_MS without any transition
 *     (checked by poll(), every loop pass, so a long quiet time is never
 *     misread when the millisecond clock wraps).
 * A steady rate of exactly BURST per minute is never summed: up to 300
 * link lines per hour, the most this allows.
 * The caller calls poll() before transition() in each pass: a pending
 * count is reported before the next own line.
 * The recovery's PHY resets normally stay below the limit: two
 * transitions per reset, resets at least 30 s apart (the fast phase), so
 * five in a minute at most - with a margin of only the down -> up time of
 * a reset (about 2 s; a reset that bounces more, or a loop pass that
 * notices a down late by more than that, makes a sixth). That one and
 * those until its summary a minute later are summed (counted, with the
 * state after the last), then they are logged one by one again. At the
 * 10 min cadence two per 10 min.
 *
 * Pure C++ (native tests: test/test_link_log).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <stdint.h>

class LinkLog
{
public:
    static constexpr uint32_t BURST = 5;          // own lines in any WINDOW_MS
    static constexpr uint32_t WINDOW_MS = 60000;  // the window, the summary period, the quiet gap

    struct Summary
    {
        uint32_t count = 0;   // transitions not logged one by one (0 = no summary now)
        uint32_t spanMs = 0;  // from the first of them to now
    };

    // Every loop pass, before transition(): a summary when one is due (at
    // most one per WINDOW_MS), and the end of a flapping after a quiet window
    Summary poll(uint32_t now)
    {
        Summary s;
        if (suppressed_ && now - summaryFrom_ >= WINDOW_MS)
        {
            s.count = suppressed_;
            s.spanMs = now - summaryFrom_;
            suppressed_ = 0;
        }
        if (n_ && !suppressed_ && now - lastAt_ >= WINDOW_MS)
        {
            flapping_ = false;
            n_ = 0;
            head_ = 0;
        }
        return s;
    }

    // At each transition: true = log its own line
    bool transition(uint32_t now)
    {
        // Under the limit: fewer than BURST transitions in the WINDOW_MS
        // before this one. Back under it with nothing pending (a summary
        // already reported the count), the flapping ends at once
        const bool under = n_ < BURST || now - times_[head_] >= WINDOW_MS;
        if (flapping_ && !suppressed_ && under)
        {
            flapping_ = false;
        }
        const bool own = !flapping_ && under;
        if (n_ < BURST)
        {
            times_[(head_ + n_) % BURST] = now;
            n_++;
        }
        else
        {
            times_[head_] = now; // the oldest of the last BURST
            head_ = (head_ + 1) % BURST;
        }
        lastAt_ = now;
        if (own)
        {
            return true;
        }
        flapping_ = true;
        if (suppressed_ == 0)
        {
            summaryFrom_ = now;
        }
        suppressed_++;
        return false;
    }

    bool flapping() const { return flapping_; }
    uint32_t pending() const { return suppressed_; }

private:
    uint32_t times_[BURST] = {};  // the last BURST transitions (own or summed)
    uint32_t head_ = 0, n_ = 0;   // the oldest of them, how many
    bool flapping_ = false;
    uint32_t lastAt_ = 0;
    uint32_t suppressed_ = 0;
    uint32_t summaryFrom_ = 0;
};
