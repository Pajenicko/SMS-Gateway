/**
 * SMS Gateway Pro
 *
 * HeapWatch - restart on a heap that stays fragmented (pure state machine,
 * the time passed in; native tests: test/test_heap_watch).
 *
 * The web server refuses pages while the largest 8-bit block is below their
 * size; if fragmentation keeps it under LOW_BLOCK for LOW_FOR_MS, restart
 * rather than stay unmanageable - at most MAX_RESTARTS times in a row (the
 * counter lives in RTC memory, main.cpp); then give up until the heap has
 * been healthy for CLEAR_AFTER_MS, which also clears the counter.
 *
 * Taken over from the expLORA gateway firmware (main.cpp), made testable.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2025
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

class HeapWatch
{
public:
    static constexpr size_t LOW_BLOCK = 8192;
    static constexpr uint32_t LOW_FOR_MS = 15UL * 60 * 1000;
    static constexpr uint32_t CLEAR_AFTER_MS = 60UL * 60 * 1000;
    static constexpr uint32_t MAX_RESTARTS = 3;

    enum class Action : uint8_t
    {
        None,
        WentLow,  // the block just fell below LOW_BLOCK (log it)
        Restart,  // restart now (the caller counts it in restarts)
        GiveUp,   // MAX_RESTARTS reached: no more restarts (log once)
        Cleared,  // healthy for an hour: the caller clears restarts
    };

    // One loop pass. restarts: fragmentation restarts in a row so far
    Action step(size_t largest, uint32_t now, uint32_t restarts)
    {
        if (largest < LOW_BLOCK)
        {
            healthySince = 0;
            if (lowSince == 0)
            {
                lowSince = now | 1;
                return Action::WentLow;
            }
            if (now - lowSince <= LOW_FOR_MS)
            {
                return Action::None;
            }
            if (restarts < MAX_RESTARTS)
            {
                return Action::Restart;
            }
            if (!gaveUp)
            {
                gaveUp = true;
                return Action::GiveUp;
            }
            return Action::None;
        }
        lowSince = 0;
        if (healthySince == 0)
        {
            healthySince = now | 1;
            return Action::None;
        }
        if (restarts > 0 && now - healthySince > CLEAR_AFTER_MS)
        {
            gaveUp = false;
            return Action::Cleared;
        }
        return Action::None;
    }

private:
    uint32_t lowSince = 0;
    uint32_t healthySince = 0;
    bool gaveUp = false;
};
