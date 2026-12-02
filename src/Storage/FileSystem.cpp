/**
 * SMS Gateway Pro
 *
 * FileSystem - see FileSystem.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "FileSystem.h"

#include <LittleFS.h>
#include <atomic>

#include "../Hardware/FlashPermit.h"

namespace FileSystem
{
namespace
{
std::atomic<bool> isMounted{false};
std::atomic<uint32_t> usedKb{0};
std::atomic<uint32_t> totalKb{0};
} // namespace

std::atomic<uint32_t> refreshMax{0};

void refresh()
{
    if (isMounted)
    {
        // usedBytes() walks the whole file system (M3: measured with a full message store)
        const uint32_t t0 = millis();
        usedKb = (uint32_t)(LittleFS.usedBytes() / 1024);
        totalKb = (uint32_t)(LittleFS.totalBytes() / 1024);
        const uint32_t dt = millis() - t0;
        if (dt > refreshMax)
        {
            refreshMax = dt;
        }
    }
}

uint32_t refreshMaxMs()
{
    return refreshMax;
}

bool mount()
{
    for (int attempt = 0; attempt < 3 && !isMounted; attempt++)
    {
        if (attempt > 0)
        {
            delay(500);
        }
        isMounted = LittleFS.begin(false);
    }
    refresh();
    return isMounted;
}

bool mounted()
{
    return isMounted;
}

bool format()
{
    FlashWriteGuard guard;
    if (isMounted)
    {
        LittleFS.end();
        isMounted = false;
    }
    if (!LittleFS.format())
    {
        return false;
    }
    isMounted = LittleFS.begin(false);
    refresh();
    return isMounted;
}

String stateText()
{
    if (!isMounted)
    {
        return "NOT MOUNTED - nothing can be saved; format it on the System page (erases the partition)";
    }
    char t[64];
    snprintf(t, sizeof(t), "mounted, %u kB of %u kB used", (unsigned)usedKb.load(), (unsigned)totalKb.load());
    return String(t);
}
uint32_t usedPercent()
{
    const uint32_t t = totalKb.load();
    return t ? (uint32_t)((uint64_t)usedKb.load() * 100 / t) : 0;
}
} // namespace FileSystem
