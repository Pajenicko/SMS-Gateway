/**
 * SMS Gateway Pro
 *
 * NotifyTask - the webhook and the e-mail channel (design 5.5, 5.7): one
 * FreeRTOS task with its own small stack and ONE static 4 kB body buffer;
 * it serves the two channels one after the other, so they never send at
 * the same time and never stall the StoreTask, the AsyncTCP task or the
 * loop task (every network step has its own timeout, all in this task).
 *
 * - The events wait in the store's event queue (Store/EventQueue.h,
 *   persisted in the state log); each channel has its own cursor. A
 *   channel asks the StoreTask to render its next batch / mail into the
 *   body buffer (StoreTask::submitNotify: the payload shows the state at
 *   send time), sends it, and on success (webhook 2xx, SMTP 250 after the
 *   message) asks it to move the cursor past it (at-least-once: a restart
 *   between the delivery and the cursor record sends it again - receivers
 *   deduplicate by event_id).
 * - Failure: retried with exponential backoff (Notify/Backoff.h, 10 s ..
 *   15 min); a batch failing for 24 h is given up (counted). SMTP 5xx is
 *   permanent: the mail is given up at once (counted, the error kept).
 * - Webhook: HTTP/1.1 POST, Content-Type application/json, X-Timestamp
 *   (epoch s, "0" + X-Time-Valid: false without a valid clock) and
 *   X-Signature = hex HMAC-SHA256(secret, timestamp "." body); redirects
 *   are not followed (a 3xx is a failure); connect 5 s, send 10 s, the
 *   response status line 10 s. https:// (TLS evaluation): the session of
 *   Notify/TlsClient.h, admitted by tlsFits() (one at a time).
 * - E-mail: plain SMTP (Notify/Smtp.h) to an internal relay, one mail per
 *   event, an hourly limit (events over it are skipped and counted, the
 *   next mail says how many), each step 30 s.
 * - Heartbeat (webhook, optional, every N minutes while nothing else was
 *   delivered) and the test buttons: event_id 0, not queued, not retried.
 * - Never logs an SMS text; numbers only masked (the settings decide what
 *   the mail shows).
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

#include "../Data/Logging.h"
#include "Config.h"

namespace NotifyTask
{
constexpr size_t BODY_BUFFER = 4096; // design 5.5 / 7: the one static body buffer

// setup(), after the file system is mounted and BEFORE StoreTask::begin
// (the store needs the channels' wishes when it opens): loads
// /notify.bin, creates the task
void begin(Logger &logger);

// --- settings (any task: a copy) ----------------------------------------------------------------
Notify::Config settings();
// The same into the caller's storage (the settings are ~1.8 kB: no copy on
// the caller's stack - the loop and AsyncTCP tasks use this)
void settings(Notify::Config &out);
// Loop task (web UI job): validated, written (tmp + rename under the flash
// permit), then applied. nullptr = saved, else the reason. *appliedNow =
// the task takes it over now (false: no memory for its copy - saved, the
// next start applies it; the store's channel wishes change at once)
const char *save(const Notify::Config &c, bool *appliedNow = nullptr);
// A new random webhook secret ("whsec_" + 40 hex digits) into out (cap >= 47)
bool newSecret(char *out, size_t cap);

// Loop task (web UI job): the channel's CA certificate (PEM, checked and
// parsed) stored as its CA file, the settings' caLen updated and saved;
// nullptr = saved, else the reason. clearCa: removed (refused while the
// channel's verification is "ca")
const char *saveCa(uint8_t channel, const char *pem, size_t len);
const char *clearCa(uint8_t channel);

// --- test buttons (any task) ---------------------------------------------------------------------
// The task sends a test event / mail soon; the result shows in view()
bool requestTest(uint8_t channel);

// --- status ----------------------------------------------------------------------------------------
struct ChannelView
{
    bool enabled = false;
    char state[48] = "disabled"; // idle, sending, retrying in 40 s, no network, ...
    uint32_t backlog = 0;
    uint32_t delivered = 0;  // events delivered since boot
    uint32_t failed = 0;     // attempts that failed since boot
    uint32_t givenUp = 0;    // events given up (24 h of failures; SMTP 5xx)
    uint32_t dropped = 0;    // events dropped by the full queue (persisted)
    uint32_t skipped = 0;    // e-mail: events over the hourly limit
    int lastStatus = 0;      // the last HTTP status / SMTP reply code (0 = none / a connection error)
    char lastError[96] = "";
    uint32_t lastSuccess = 0;   // epoch of the last delivery (0 = none / no clock)
    uint32_t lastSuccessUp = 0; // ... uptime s (0 = none)
    uint32_t retryInS = 0;
    char test[96] = "";         // the last test's result
    char transport[12] = "";    // webhook: http / https; e-mail: plain / starttls / smtps
    char verify[12] = "";       // with TLS: bundle / ca / pin / insecure ("" = no TLS)
};
struct View
{
    ChannelView ch[Notify::CHANNELS];
    uint32_t stackFree = 0;
    uint32_t lastBatchEvents = 0, largestBody = 0;
    uint32_t connCost = 0;  // the largest heap drop seen across a connection's send (B)
    uint32_t heapHolds = 0; // passes held by the heap admission / the access point
};
View view();
uint32_t stackFree();

// TLS gate (design 5.5): a session (one at a time, this task) is admitted
// only when HeapGuard::tlsFits(tlsHeap()) - below it the send waits
bool tlsFits();

#if defined(SMSGW_BENCH_TESTS)
// Bench builds (/diag/bench/tls): runs of N test sends with the configured
// webhook settings (or handshakes only: nothing sent; url "" = the
// webhook's, a payload run only to a private IPv4 address); nullptr = set
const char *benchTlsUrl(const char *url);
// count sends of a test event (or handshakes only) one after another in
// the task, gapMs apart (noGate: past the TLS admission, to measure);
// false = a run is going on
bool benchTlsRun(uint32_t count, uint32_t gapMs, bool handshakeOnly, bool noGate);
void benchTlsStop();
void benchTlsJson(Print &out);
#endif
} // namespace NotifyTask
