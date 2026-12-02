/**
 * SMS Gateway Pro
 *
 * ApiServer - the REST API v1 in the web server (design 5; endpoints in
 * docs/openapi.yaml, the integration guide in docs/api.md).
 *
 * Request path (AsyncTCP task; it never blocks, never touches the file
 * system or the flash permit, never parses a body):
 * 1. At the end of the headers (canHandle, before any byte of the body is
 *    read): the access point check (403), the route (404 / 405), the
 *    token (Authorization: Bearer, Web/ApiKeys.h; failures go through the
 *    global throttle: 401, or 429 once it is empty - a valid token never
 *    waits for it), the scope (403), the body (Content-Type
 *    application/json, at most 4 kB: 415 / 413) and the Idempotency-Key
 *    (400). A refused request is answered right there and its body is
 *    dropped unread by the patched parser (scripts/patch_asyncwebserver.py:
 *    no 100-continue after the answer, the connection closed once the
 *    answer is out). An accepted request with a body gets the limits of a
 *    logged-in session (design 6.4: exempt from the pre-login large-request
 *    slots; the heap gate and the receive deadline still apply).
 * 2. The body is copied into a per-request buffer (request->_tempObject,
 *    freed by the library with the request).
 * 3. At the end of the request: reads go to a StoreTask read job (pool 4),
 *    writes copy the body into a write job (pool 2); full = 503 busy +
 *    Retry-After: 1. The request is paused.
 * 4. The loop task (pump(), every pass) answers: a read job's page (an
 *    allocation of its own, HeapGuard admitted), a write job's reply; a
 *    write job still PENDING after 5 s is cancelled by compare-and-swap and
 *    answered 503 timeout only when the cancel won (nothing was written);
 *    a job in WRITING always finishes. A client that left: the reply is
 *    dropped (a message stays stored), a pending job cancelled.
 *
 * Lifetime (M3, binding): pause() of ESPAsyncWebServer 3.7.4 owns the
 * request as shared_ptr(this, doNotDelete) and the AsyncTCP disconnect
 * path deletes it right after our onDisconnect handler returns, so a
 * locked weak_ptr does not keep it alive. Every send from the loop task
 * happens with the recursive mutex held that our onDisconnect handler
 * takes: the deletion waits until the send is done. send() closing the
 * connection synchronously in the loop task calls onDisconnect in this
 * task (recursive: no deadlock); the request is deleted after the send
 * returns and is not touched again. M6: the patched library's poll / ack
 * handlers take the same mutex, so the AsyncTCP task never drives the
 * response while the loop task sends it (found on the bench: a body that
 * went out before its status line, ~1 in 470 answers).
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
#include <ESPAsyncWebServer.h>

#include "../Api/StoreOps.h"
#include "../Data/Logging.h"
#include "../Store/StoreTask.h"

// Request attribute of an authenticated API request with a body (the
// patched parser exempts it from the pre-login large-request slots; keyed
// by pointer, declared extern in scripts/patch_asyncwebserver.py)
extern const char GW_API_ATTR[];

namespace ApiServer
{
// setup(): adds the API handler (right after the oversize handler)
void begin(AsyncWebServer &server, Logger &logger);

// Loop task, every pass: answers the paused requests whose job is done
void pump();

// A read job for request (also /diag/store): paused, answered by pump()
void sendRead(AsyncWebServerRequest *request, const StoreTask::ReadParams &p);

// The lock held across every send from the loop task and our disconnect
// handlers; the patched library takes it in a request's poll / ack
// handlers (AsyncTCP task: the response is never driven by two tasks at
// once - M6 bench, scripts/patch_asyncwebserver.py)
void lockSends();
void unlockSends();

// Snapshot of the counters (Status page, /api/v1/status)
Api::Counters counters();

// /diag/heap: requests whose client left while their write job waited
// (cancelled, nothing written) / after it was written (reply dropped)
void goneCounts(uint32_t &cancelled, uint32_t &dropped);
} // namespace ApiServer
