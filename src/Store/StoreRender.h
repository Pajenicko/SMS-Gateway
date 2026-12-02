/**
 * SMS Gateway Pro
 *
 * StoreRender - JSON pages rendered by the StoreTask from the message
 * store into the shared render buffer (design 2: read jobs): the pages of
 * the REST API (docs/openapi.yaml; the envelope, auth and parameters are
 * Web/ApiServer.h). A page
 * ends early with has_more + a cursor when the next record would not fit,
 * so paging always advances (the largest record fits an empty page). Text
 * is decoded at read time (Store/TextJoin.h). Pure C++, unit-tested
 * natively (test/test_store_render).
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

#include "MessageStore.h"

namespace Store
{
// JSON writer over a fixed buffer; overflow() once anything did not fit
class JsonOut
{
public:
    JsonOut(char *buf, size_t cap) : b_(buf), cap_(cap) { term(); }
    void raw(const char *s);
    void ch(char c);
    void str(const char *s); // quoted, escaped
    void codePoint(uint32_t cp); // inside a string
    void num(int64_t v);
    void key(const char *k); // ,"k": (comma handled by first())
    void beginObj() { ch('{'); first_ = true; }
    void endObj() { ch('}'); first_ = false; }
    void beginArr() { ch('['); first_ = true; }
    void endArr() { ch(']'); first_ = false; }
    void sep(); // comma between array elements
    void iso(uint32_t epoch); // "2026-11-24T12:00:00Z" or null
    void hex(const uint8_t *p, size_t n);
    size_t mark() const { return n_; }
    void rollback(size_t m)
    {
        n_ = m;
        over_ = false;
        term();
    }
    bool overflow() const { return over_; }
    size_t size() const { return n_; }
    size_t room() const { return cap_ - 1 - n_; }
    const char *data() const { return b_; }

private:
    void put(const char *s, size_t n);
    void term()
    {
        if (cap_)
        {
            b_[n_ < cap_ ? n_ : cap_ - 1] = '\0';
        }
    }
    char *b_;
    size_t cap_;
    size_t n_ = 0;
    bool over_ = false;
    bool first_ = true;
};

// Page requests (the read job parameters)
struct InboxQuery
{
    uint32_t sinceId = 0;
    uint16_t limit = 20;
    bool unackedOnly = false;
};

struct SentQuery
{
    uint32_t cursorSeg = 0; // 0 = from the start (oldest segment)
    uint16_t cursorOrd = 0; // next sidecar entry in that segment
    uint16_t limit = 20;
    // Filters (design 5.2): ref (exact, "" = none) and created_at in
    // [from, to) (epoch seconds, 0 = open end). A message created without
    // a valid clock has no created_at and never matches a time filter
    char ref[REF_MAX + 1] = "";
    uint32_t from = 0, to = 0;
    uint64_t instance = 0; // the cursor's check (Api/Cursor.h)
};

// rec: a MAX_RECORD scratch buffer. Each returns false only when not even
// the page frame fits (cannot happen with the 8 kB buffer)
bool renderInbox(MessageStore &s, const InboxQuery &q, const Clock &now, uint8_t *rec, JsonOut &o);
// One received message (raw = also the TPDUs as hex). false = not found (404)
bool renderInboxOne(MessageStore &s, uint32_t id, bool raw, const Clock &now, uint8_t *rec, JsonOut &o);
bool renderSent(MessageStore &s, const SentQuery &q, const Clock &now, uint8_t *rec, JsonOut &o);
// One outgoing message: the outbox, else the archive. false = not found (404)
bool renderSms(MessageStore &s, uint32_t id, const Clock &now, uint8_t *rec, JsonOut &o, bool withText = true);
// One received message as in GET /inbox/{id} (the webhook's sms.received):
// the text is cut once the output reaches stop bytes, with "truncated":
// true and *cut set. false = not found (evicted)
bool renderInMessage(MessageStore &s, uint32_t id, uint8_t *rec, JsonOut &o, size_t stop, bool *cut);
// A received message for the e-mail: its fields and the text as UTF-8
// into text (cap incl. the NUL; cut at whole characters). false = not found
struct InboundText
{
    char from[Pdu::ADDR_TEXT] = "";
    uint32_t receivedAt = 0;
    bool timeValid = false;
    uint8_t parts = 0;
    bool complete = true;
    bool binary = false; // 8-bit data: no text
    const char *encoding = "unknown";
    size_t textLen = 0;
    bool cut = false;
};
bool readInbound(MessageStore &s, uint32_t id, uint8_t *rec, InboundText &t, char *text, size_t cap);
// Finds an outgoing message: live = its outbox entry (v from ob/, or only
// the entry's fields when ob/ is unreadable), else archived (side = its
// sidecar entry). false = neither (evicted / never existed)
bool lookupOut(MessageStore &s, uint32_t id, uint8_t *rec, OutView &v, const OutEntry *&live, SideEntry &side);
// Messages queued / sending / waiting for reports (RAM only). Ends with
// "truncated": true when not every entry fit the page (GET /sms/{id} has
// each in full)
bool renderActive(MessageStore &s, const Clock &now, JsonOut &o);
// /diag/store
void renderStoreDiag(MessageStore &s, JsonOut &o);
} // namespace Store
