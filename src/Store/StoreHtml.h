/**
 * SMS Gateway Pro
 *
 * StoreHtml - the message pages of the admin interface (design 5.8, M6),
 * rendered by the StoreTask from the message store into the shared render
 * buffer as a read job like the API pages (design 2: no other path reads
 * the store; the page is copied into an allocation of its own, HeapGuard
 * admitted, and the web layer streams it between its head and foot).
 *
 * - Received messages newest first (at most 50 a page), paged by the id
 *   cursor (before = the oldest id shown); one message with its text,
 *   parts and acknowledgement.
 * - Sent messages: the queue (outbox, RAM) on the first page, then the
 *   sent log newest first, paged by the sent log's opaque cursor
 *   (Api/Cursor.h, checked against the instance id); one message with its
 *   parts (state, attempts, MR, sent at, report, error code), key and ref.
 * - Every text that comes from a message or a client (the text, the
 *   sender - also alphanumeric -, the recipient, ref) goes through
 *   HtmlEscape (UTF-8 checked, markup escaped, bidi controls shown, not
 *   applied) inside <bdi>, so it can neither add markup nor reorder the
 *   page around it. Ids, cursors and times are generated here.
 * - A page ends early with an "Older" link when the next row would not
 *   fit (8 kB); the largest single message always fits (its text is cut
 *   with a note - the full text is in the API).
 * - The forms (acknowledge, cancel) carry FORM_MARK where the session's
 *   form token goes: the web layer puts the hidden field there while it
 *   streams the page (the StoreTask never sees the token). Escaped text
 *   never contains the byte (control characters become spaces).
 *
 * Pure C++, unit-tested natively (test/test_store_html).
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
#include <cstring>

#include "MessageStore.h"

namespace Store
{
constexpr char FORM_MARK = '\x01';
// Messages per page (design 5.8: the last 50 in / out)
constexpr uint16_t UI_PAGE = 50;
// key_id of a message sent from the admin interface (Send test SMS): not
// an API key slot (0..3), no per-key counters; null in the API's JSON
constexpr uint8_t WEB_KEY_ID = 0xFE;

// HTML writer over a fixed buffer (the string type of HtmlEscape's
// templates); overflow() once anything did not fit
class HtmlOut
{
public:
    HtmlOut(char *buf, size_t cap) : b_(buf), cap_(cap) { term(); }
    HtmlOut &operator+=(char c)
    {
        put(&c, 1);
        return *this;
    }
    HtmlOut &operator+=(const char *s)
    {
        put(s, strlen(s));
        return *this;
    }
    void raw(const char *s) { put(s, strlen(s)); }
    void text(const char *utf8);    // untrusted text, escaped
    void codePoint(uint32_t cp);    // one untrusted character, escaped
    void num(uint32_t v);
    void time(uint32_t epoch);      // "2026-11-24 12:00:05" (UTC) or "-"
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
};

struct UiInQuery
{
    uint32_t before = 0; // the newest id shown is below this (0 = the newest message)
    uint16_t limit = UI_PAGE;
};

struct UiOutQuery
{
    // The sent log from the newest entry backwards: the page shows the
    // entries before (seg, ord); seg 0 = from the newest
    uint32_t cursorSeg = 0;
    uint16_t cursorOrd = 0;
    uint16_t limit = UI_PAGE;
    uint64_t instance = 0; // the cursor's check (Api/Cursor.h)
};

// rec: a MAX_RECORD scratch buffer. Each returns false when the page frame
// did not fit (cannot happen with the 8 kB buffer)
bool htmlInbox(MessageStore &s, const UiInQuery &q, uint8_t *rec, HtmlOut &o);
// false = not found (evicted or never existed)
bool htmlInboxOne(MessageStore &s, uint32_t id, uint8_t *rec, HtmlOut &o);
bool htmlSent(MessageStore &s, const UiOutQuery &q, const Clock &now, uint8_t *rec, HtmlOut &o);
// false = not found
bool htmlSms(MessageStore &s, uint32_t id, const Clock &now, uint8_t *rec, HtmlOut &o);
} // namespace Store
