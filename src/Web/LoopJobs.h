/**
 * SMS Gateway Pro
 *
 * LoopJobs - work a web handler hands over to the loop task (design 2: the
 * AsyncTCP task never writes flash and never takes the flash permit; web
 * settings are saved by the loop task).
 *
 * The handler validates the request, fills a job (the work as a function and
 * the data it needs, copied) and answers with a response whose body is
 * produced only when the job is done: the body callback returns
 * RESPONSE_TRY_AGAIN until then, and the library asks again from the
 * connection's poll (~0.5 s) in the AsyncTCP task - the response is never
 * sent from the loop task and never touches a request that may be gone. The
 * job is shared (std::shared_ptr) by the queue and the response; a client
 * that disconnects only drops its reference, the work still runs.
 *
 * At most SLOTS jobs wait at once; a full queue is answered 503 at once.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>
#include <atomic>
#include <functional>
#include <memory>

struct LoopJob
{
    // Runs in the loop task; fills the result fields below
    std::function<void(LoopJob &)> work;
    // Result (written by the loop task before done is set, read after it)
    bool ok = false;
    String title;    // page title
    String message;  // plain text (escaped when shown)
    String back;     // link / refresh target (a local path)
    uint16_t refreshS = 0; // refresh to back after this many seconds (0 = no refresh)
    String extraHtml; // trusted HTML from the work (built with HtmlEscape), e.g. a confirm form
    std::atomic<bool> done{false};
};

namespace LoopJobs
{
constexpr size_t SLOTS = 2;

// Any task. false = the queue is full (answer 503)
bool submit(const std::shared_ptr<LoopJob> &job);

// Loop task, every pass: runs the queued jobs
void process();

// Jobs refused because the queue was full (/diag/heap)
uint32_t refused();
} // namespace LoopJobs
