/**
 * SMS Gateway Pro
 *
 * BenchFsTest - see BenchFsTest.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#if defined(SMSGW_BENCH_TESTS)

#include "BenchFsTest.h"

#include <LittleFS.h>
#include <atomic>
#include <esp_timer.h>

#include "../Hardware/FlashPermit.h"
#include "FileSystem.h"

namespace BenchFsTest
{
namespace
{
enum Phase : uint8_t
{
    Idle,
    Create64,
    Create500,
    Rewrite64,
    Rewrite500,
    Append,
    Cleanup,
    Done,
};

struct Stat
{
    uint32_t count = 0;
    uint64_t totalUs = 0;
    uint32_t maxUs = 0;
    void add(uint32_t us)
    {
        count++;
        totalUs += us;
        maxUs = us > maxUs ? us : maxUs;
    }
};

constexpr size_t SIZE64 = 64 * 1024;
constexpr size_t SIZE500 = 500 * 1024;
constexpr uint32_t REWRITE_MS = 120000;
constexpr uint32_t APPEND_MS = 60000;

std::atomic<uint8_t> phase{Idle};
std::atomic<bool> requested{false};
uint32_t phaseStart = 0;
size_t created = 0;
Stat create, rewrite64, rewrite500, append, reopen;
File log;
uint32_t appended = 0;
uint32_t failures = 0;

uint32_t nowUs()
{
    return (uint32_t)esp_timer_get_time();
}

bool createStep(const char *path, size_t size)
{
    uint8_t chunk[1024];
    for (size_t i = 0; i < sizeof(chunk); i++)
    {
        chunk[i] = (uint8_t)(i * 7 + created);
    }
    FlashWriteGuard guard;
    const uint32_t t0 = nowUs();
    File f = LittleFS.open(path, created == 0 ? "w" : "a");
    // 4 kB per pass
    for (int k = 0; k < 4 && created < size; k++)
    {
        if (!f || f.write(chunk, sizeof(chunk)) != sizeof(chunk))
        {
            failures++;
        }
        created += sizeof(chunk);
    }
    f.close();
    create.add(nowUs() - t0);
    if (created >= size)
    {
        created = 0;
        return true;
    }
    return false;
}

void rewriteStep(const char *path, size_t size, Stat &st)
{
    uint8_t rec[16];
    for (size_t i = 0; i < sizeof(rec); i++)
    {
        rec[i] = (uint8_t)(st.count + i);
    }
    FlashWriteGuard guard;
    const uint32_t t0 = nowUs();
    File f = LittleFS.open(path, "r+");
    if (!f || !f.seek(size / 2) || f.write(rec, sizeof(rec)) != sizeof(rec))
    {
        failures++;
    }
    f.close();
    st.add(nowUs() - t0);
}

void appendStep()
{
    uint8_t rec[24];
    memset(rec, (uint8_t)appended, sizeof(rec));
    FlashWriteGuard guard;
    if (appended % 10 == 9)
    {
        const uint32_t t0 = nowUs();
        log.close();
        log = LittleFS.open("/bench/log", "a");
        reopen.add(nowUs() - t0);
    }
    const uint32_t t0 = nowUs();
    if (!log || log.write(rec, sizeof(rec)) != sizeof(rec))
    {
        failures++;
    }
    log.flush();
    append.add(nowUs() - t0);
    appended++;
}

void next(Phase p)
{
    phase = p;
    phaseStart = millis();
}

void stat(Print &out, const char *name, const Stat &s, bool comma = true)
{
    out.printf("\"%s\":{\"count\":%lu,\"avgUs\":%lu,\"maxUs\":%lu}%s", name, (unsigned long)s.count,
               (unsigned long)(s.count ? s.totalUs / s.count : 0), (unsigned long)s.maxUs, comma ? "," : "");
}
} // namespace

bool start()
{
    if (!FileSystem::mounted() || (phase != Idle && phase != Done))
    {
        return false;
    }
    requested = true;
    return true;
}

void process()
{
    if (requested.exchange(false))
    {
        create = rewrite64 = rewrite500 = append = reopen = Stat();
        failures = 0;
        appended = 0;
        created = 0;
        FlashWriteGuard guard;
        LittleFS.mkdir("/bench");
        next(Create64);
    }
    switch (phase)
    {
    case Create64:
        if (createStep("/bench/f64", SIZE64))
        {
            next(Create500);
        }
        break;
    case Create500:
        if (createStep("/bench/f500", SIZE500))
        {
            next(Rewrite64);
        }
        break;
    case Rewrite64:
        rewriteStep("/bench/f64", SIZE64, rewrite64);
        if (millis() - phaseStart > REWRITE_MS)
        {
            next(Rewrite500);
        }
        break;
    case Rewrite500:
        rewriteStep("/bench/f500", SIZE500, rewrite500);
        if (millis() - phaseStart > REWRITE_MS)
        {
            FlashWriteGuard guard;
            log = LittleFS.open("/bench/log", "w");
            next(Append);
        }
        break;
    case Append:
        appendStep();
        if (millis() - phaseStart > APPEND_MS)
        {
            log.close();
            next(Cleanup);
        }
        break;
    case Cleanup:
    {
        FlashWriteGuard guard;
        LittleFS.remove("/bench/f64");
        LittleFS.remove("/bench/f500");
        LittleFS.remove("/bench/log");
        LittleFS.rmdir("/bench");
        next(Done);
        break;
    }
    default:
        break;
    }
}

void printJson(Print &out)
{
    static const char *const NAMES[] = {"idle", "create64", "create500", "rewrite64", "rewrite500",
                                        "append", "cleanup", "done"};
    out.printf("{\"phase\":\"%s\",\"failures\":%lu,", NAMES[phase.load()], (unsigned long)failures);
    stat(out, "create4kB", create);
    stat(out, "rewrite16BIn64kB", rewrite64);
    stat(out, "rewrite16BIn500kB", rewrite500);
    stat(out, "append24BFlush", append);
    stat(out, "closeReopen", reopen, false);
    out.print("}");
}
} // namespace BenchFsTest

#endif
