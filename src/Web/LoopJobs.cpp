/**
 * SMS Gateway Pro
 *
 * LoopJobs - see LoopJobs.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "LoopJobs.h"

#include <mutex>

extern uint32_t gwLoopStep; // src/main.cpp

namespace LoopJobs
{
namespace
{
// Held only to swap pointers (never across the work)
std::mutex mtx;
std::shared_ptr<LoopJob> queued[SLOTS];
std::atomic<uint32_t> refusedCount{0};
} // namespace

bool submit(const std::shared_ptr<LoopJob> &job)
{
    std::lock_guard<std::mutex> lock(mtx);
    for (auto &slot : queued)
    {
        if (!slot)
        {
            slot = job;
            return true;
        }
    }
    refusedCount++;
    return false;
}

void process()
{
    for (size_t i = 0; i < SLOTS; i++)
    {
        std::shared_ptr<LoopJob> job;
        {
            std::lock_guard<std::mutex> lock(mtx);
            job = queued[i];
        }
        if (!job)
        {
            continue;
        }
        if (job->work)
        {
            gwLoopStep = 41; // a web job (src/main.cpp breadcrumb)
            job->work(*job);
            gwLoopStep = 42;
        }
        job->done.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(mtx);
            queued[i].reset(); // the response may still hold it
        }
    }
}

uint32_t refused()
{
    return refusedCount.load();
}
} // namespace LoopJobs
