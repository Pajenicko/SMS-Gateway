/**
 * SMS Gateway Pro
 *
 * Render - the notifications rendered from the event queue and the
 * message store, at send time (design 5.5: the payload shows the state
 * at that moment, not at the event). Called in the StoreTask (the only
 * reader of the store) into the notification task's 4 kB body buffer.
 *
 * Webhook batch (docs/api.md, docs/openapi.yaml "webhooks"):
 *
 *   {"gateway":{"instance_id":"..","firmware":".."},"sent_at":".."|null,
 *    "time_valid":true,"events":[{"event_id":12,"type":"sms.received",
 *    "occurred_at":".."|null,"data":{...}}, ...]}
 *
 * - At most maxEvents (20) events and the buffer (4 kB); events of
 *   classes the channel does not want, and the empty entries of an id
 *   gap, are passed over (the cursor moves past them all the same).
 * - An event that does not fit an empty batch goes alone with its text
 *   cut ("truncated": true in its data; the full message is in the API);
 *   one that does not fit after others waits for the next batch.
 * - sms.received data = the inbox object (GET /inbox/{id}); sms.status
 *   data = the message with its parts as GET /sms/{id} without the text;
 *   a message no longer stored (evicted) = {"id": n, "evicted": true}.
 *   System events carry the current state of what they are about.
 *
 * Mail: one event per mail; the body is plain text (UTF-8), the SMS text
 * optional (setting) and the sender's number in full or masked
 * (setting); composed by Notify/Mail.h.
 *
 * Pure C++ over the store, unit-tested natively (test/test_notify_queue).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include "../Store/MessageStore.h"
#include "../Store/StoreRender.h"
#include "Config.h"
#include "Events.h"

namespace Notify
{
// The current state of the gateway for the system events (filled by the
// StoreTask's status source when the batch is rendered)
struct SysState
{
    const char *modemState = "off";
    bool canSend = false;
    const char *sim = "";
    const char *op = "";
    int meUsed = -1, meTotal = -1;
    uint32_t fsUsedPct = 0; // LittleFS partition use
    bool storageError = false;
};

struct Header
{
    uint64_t instance = 0;
    const char *fw = "";
};

struct BatchReq
{
    uint8_t channel = CH_WEBHOOK;
    uint8_t classes = F_ALL;
    uint32_t from = 0;        // the channel's cursor
    uint16_t maxEvents = 20;  // design 5.5
};

struct BatchRes
{
    size_t len = 0;       // bytes of JSON (0 = nothing to send)
    uint16_t events = 0;  // events in the batch
    uint32_t next = 0;    // the cursor once the batch is delivered (passed-over events included)
    uint32_t lastId = 0;  // the last event in the batch (in flight)
    bool truncated = false;
};

// The batch from the channel's cursor into buf (cap = the body buffer).
// events == 0 with next > from: only passed-over events (move the cursor
// without sending)
void renderBatch(Store::MessageStore &s, const BatchReq &q, const Header &h, const SysState &sys,
                 const Store::Clock &now, uint8_t *rec, char *buf, size_t cap, BatchRes &r);

// A heartbeat / test event (no store, event_id 0) as a one-event batch
size_t renderLocal(Ev type, const Header &h, const SysState &sys, const Store::Clock &now, uint32_t uptimeS,
                   uint32_t backlog, char *buf, size_t cap);

// --- mail ----------------------------------------------------------------------------------

struct MailReq
{
    uint32_t from = 0; // the channel's cursor
    uint8_t classes = F_ALL;
    const Config *cfg = nullptr;
    uint32_t skipped = 0;  // events the hourly limit skipped since the last mail (mentioned)
    uint32_t uniq = 0;     // Message-ID uniqueness
};

struct MailRes
{
    size_t len = 0;      // 0 = nothing to send
    uint32_t eventId = 0; // the event in the mail
    uint32_t next = 0;   // the cursor once the mail is delivered / given up
    bool cut = false;    // the text was shortened to fit
};

// The next wanted event as one mail into out (cap: the 4 kB body buffer);
// text / textCap: scratch for the decoded SMS text (the render buffer)
void renderMail(Store::MessageStore &s, const MailReq &q, const Header &h, const SysState &sys,
                const Store::Clock &now, uint8_t *rec, char *text, size_t textCap, char *out, size_t cap,
                MailRes &r);

// A test mail (no store); skipped > 0: the summary mail of the hourly
// limit instead ("N notifications were not mailed")
size_t renderTestMail(const Config &cfg, const Header &h, const Store::Clock &now, uint32_t uniq, char *out,
                      size_t cap, uint32_t skipped = 0);
} // namespace Notify
