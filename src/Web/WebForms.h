/**
 * SMS Gateway Pro
 *
 * WebForms - the pure parts of the admin interface's forms (unit-tested
 * natively in test/test_web_forms):
 *
 * - Form token (CSRF, M6): every state-changing POST of a logged-in
 *   session carries the session's own random token (hidden field "ft"; a
 *   firmware upload in the query string, the upload's data is handled
 *   before the body's fields). On top of the SameSite=Strict session
 *   cookie; a request whose Origin header names another host is refused
 *   as well. Compared in constant time.
 * - Send test SMS: the form's fields checked and written as the JSON body
 *   of POST /api/v1/sms, so the message goes through exactly the API's
 *   path (strict parser, validation, idempotency, cost protection, the
 *   outbox; Api/StoreOps.h). Only the form's own fields are checked here
 *   (lengths, the encoding's name); the number and the text are decided
 *   by the API code.
 * - The few fields of an API reply the result page shows (id, parts,
 *   encoding; the error's code and message).
 * - The log page's level filter.
 * - A fresh device's gate: what a session may open before the admin
 *   password is set.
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
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "HtmlEscape.h"

namespace WebForms
{
constexpr size_t FORM_TOKEN_LEN = 32; // 128 bits as hex

// Constant-time comparison of the posted token with the session's (both
// NUL-terminated; a missing / empty session token never matches)
inline bool tokenMatches(const char *posted, const char *session)
{
    if (!posted || !session || strlen(session) != FORM_TOKEN_LEN)
    {
        return false;
    }
    const size_t n = strlen(posted);
    unsigned diff = n != FORM_TOKEN_LEN;
    for (size_t i = 0; i < FORM_TOKEN_LEN; i++)
    {
        const char c = i < n ? posted[i] : 0;
        diff |= (unsigned)(uint8_t)(c ^ session[i]);
    }
    return diff == 0;
}

// The Origin header against the request's Host: absent (or "null" from a
// privacy setting) passes - the form token decides; present, its host
// [:port] must equal Host exactly (case-insensitive), any scheme
inline bool originAllowed(const char *origin, const char *host)
{
    if (!origin || !*origin || strcmp(origin, "null") == 0)
    {
        return true;
    }
    const char *p = strstr(origin, "://");
    if (!p || !host || !*host)
    {
        return false;
    }
    p += 3;
    size_t n = strlen(p);
    if (n && p[n - 1] == '/')
    {
        n--;
    }
    if (n != strlen(host))
    {
        return false;
    }
    for (size_t i = 0; i < n; i++)
    {
        char a = p[i], b = host[i];
        a = (a >= 'A' && a <= 'Z') ? (char)(a + 32) : a;
        b = (b >= 'A' && b <= 'Z') ? (char)(b + 32) : b;
        if (a != b)
        {
            return false;
        }
    }
    return true;
}

// A fresh device (no admin password yet): every page leads to /password.
// While the storage is not mounted (a blank or damaged partition) the
// password page offers formatting first, and its POST passes the gate.
// The state "no password" already lets any session (an empty-password
// login) set the password and then format - the gate gives no new right,
// it only spares the detour (the page asks for a restart first if the
// device held data: a mount can fail for a passing reason, and formatting
// erases the partition). The format is refused while the storage is
// mounted - checked at the request and again in the job right before it
// runs (a second queued POST formats nothing); the session and the form
// token are checked as for every POST
inline bool freshDeviceAllows(const char *url, bool post, bool hasPassword, bool storageMounted)
{
    if (hasPassword)
    {
        return true;
    }
    if (!url)
    {
        return false;
    }
    if (strcmp(url, "/password") == 0 || strcmp(url, "/logout") == 0)
    {
        return true;
    }
    return post && !storageMounted && strcmp(url, "/system/format") == 0;
}

// The marks the pages leave for the form token (Web/Pages.cpp,
// Store/StoreHtml.h): FIELD_MARK = the hidden field, TOKEN_MARK = the bare
// token (a query string). Escaped text never contains either byte
constexpr char FIELD_MARK = '\x01';
constexpr char TOKEN_MARK = '\x02';

// Copies a page into the response's buffer piece by piece with the marks
// filled in (a replacement may span two pieces)
class MarkFiller
{
public:
    explicit MarkFiller(const char *token)
    {
        snprintf(token_, sizeof(token_), "%s", token ? token : "");
        snprintf(field_, sizeof(field_), "<input type=hidden name=ft value=%s>", token_);
    }
    ~MarkFiller()
    {
        memset(token_, 0, sizeof(token_));
        memset(field_, 0, sizeof(field_));
    }
    // Copies from src[pos..len) into out (at most cap bytes); returns the
    // bytes written (0 = all done)
    size_t fill(uint8_t *out, size_t cap, const char *src, size_t len, size_t &pos)
    {
        size_t n = 0;
        while (n < cap)
        {
            if (pend_ && *pend_)
            {
                out[n++] = (uint8_t)*pend_++;
                continue;
            }
            pend_ = nullptr;
            if (pos >= len)
            {
                break;
            }
            const char c = src[pos++];
            if (c == FIELD_MARK)
            {
                pend_ = field_;
            }
            else if (c == TOKEN_MARK)
            {
                pend_ = token_;
            }
            else
            {
                out[n++] = (uint8_t)c;
            }
        }
        return n;
    }

private:
    char token_[FORM_TOKEN_LEN + 1];
    char field_[FORM_TOKEN_LEN + 40];
    const char *pend_ = nullptr;
};

// --- Send test SMS -----------------------------------------------------------------------------

constexpr size_t SEND_TO_MAX = 20;      // "+" and 15 digits, spaces allowed (the API refuses others)
constexpr size_t SEND_TEXT_MAX = 3000;  // UTF-8 bytes; the API decides the parts (at most 10)
constexpr size_t NONCE_LEN = 16;        // hex: the form's Idempotency-Key

struct SendForm
{
    const char *to = "";
    const char *text = "";
    const char *encoding = "auto";
    bool report = false;
    const char *nonce = ""; // the form's one-time id: a second submit is a replay, not a second SMS
};

// nullptr = the fields are acceptable to hand to the API, else the message
// The form's nonce as the page made it: exactly 16 lower-case hex digits.
// Anything else is never echoed back (a new one is made)
inline bool validNonce(const char *n)
{
    if (!n || strlen(n) != NONCE_LEN)
    {
        return false;
    }
    for (; *n; n++)
    {
        if (!((*n >= '0' && *n <= '9') || (*n >= 'a' && *n <= 'f')))
        {
            return false;
        }
    }
    return true;
}

inline const char *checkSend(const SendForm &f)
{
    if (!f.to || !*f.to)
    {
        return "Enter the recipient's number (international, +420...)";
    }
    if (strlen(f.to) > SEND_TO_MAX)
    {
        return "The number is too long";
    }
    if (!f.text || !*f.text)
    {
        return "Enter the text";
    }
    if (strlen(f.text) > SEND_TEXT_MAX)
    {
        return "The text is too long (at most 10 parts can be sent)";
    }
    if (!f.encoding || (strcmp(f.encoding, "auto") != 0 && strcmp(f.encoding, "gsm7") != 0 &&
                        strcmp(f.encoding, "ucs2") != 0))
    {
        return "Unknown encoding";
    }
    if (!validNonce(f.nonce))
    {
        return "The form is incomplete - reload the page";
    }
    return nullptr;
}

// A string sink over a fixed buffer (the write job's body block, no
// String copies): overflow() once anything did not fit; NUL-terminated
struct BufSink
{
    char *b;
    size_t cap; // incl. the NUL
    size_t n = 0;
    bool over = false;
    BufSink(char *buf, size_t c) : b(buf), cap(c)
    {
        if (cap)
        {
            b[0] = '\0';
        }
    }
    BufSink &operator+=(char c)
    {
        if (n + 1 < cap)
        {
            b[n++] = c;
            b[n] = '\0';
        }
        else
        {
            over = true;
        }
        return *this;
    }
    BufSink &operator+=(const char *s)
    {
        while (*s)
        {
            *this += *s++;
        }
        return *this;
    }
    bool overflow() const { return over; }
};

// The JSON body of POST /api/v1/sms for a checked form, into out (the
// spaces of a number taken out; a browser's CR LF line break as one LF -
// one character in the SMS; otherwise the text as it is: the API's parser
// checks the UTF-8; the caller refuses a body over 4 kB)
template <class S> void appendSendBody(S &out, const SendForm &f)
{
    out += "{\"to\":\"";
    char num[SEND_TO_MAX + 1];
    size_t k = 0;
    for (const char *p = f.to; *p && k < SEND_TO_MAX; p++)
    {
        if (*p != ' ')
        {
            num[k++] = *p;
        }
    }
    num[k] = '\0';
    HtmlEscape::appendJson(out, num);
    out += "\",\"text\":\"";
    char piece[64];
    size_t k2 = 0;
    for (const char *p = f.text; *p; p++)
    {
        if (*p == '\r' && p[1] == '\n')
        {
            continue;
        }
        piece[k2++] = *p;
        if (k2 + 1 == sizeof(piece) || !p[1])
        {
            piece[k2] = '\0';
            HtmlEscape::appendJson(out, piece);
            k2 = 0;
        }
    }
    if (k2)
    {
        piece[k2] = '\0';
        HtmlEscape::appendJson(out, piece);
    }
    out += "\",\"encoding\":\"";
    out += f.encoding;
    out += "\",\"report\":";
    out += f.report ? "true" : "false";
    out += ",\"ref\":\"web\"}";
}

// --- API replies (our own JSON: Api/Errors.h, Api/StoreOps.h) ------------------------------------

// The number after "key": in json (0 when absent)
inline uint32_t replyNumber(const char *json, const char *key)
{
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = json ? strstr(json, pat) : nullptr;
    if (!p)
    {
        return 0;
    }
    p += strlen(pat);
    return (*p >= '0' && *p <= '9') ? (uint32_t)strtoul(p, nullptr, 10) : 0;
}

// The string after "key": into out (JSON escapes of '"' '\' undone, \uXXXX
// left out); "" when absent
inline void replyString(const char *json, const char *key, char *out, size_t cap)
{
    if (!cap)
    {
        return;
    }
    out[0] = '\0';
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = json ? strstr(json, pat) : nullptr;
    if (!p)
    {
        return;
    }
    p += strlen(pat);
    size_t k = 0;
    for (; *p && *p != '"' && k + 1 < cap; p++)
    {
        if (*p == '\\' && p[1])
        {
            p++;
            if (*p == 'u')
            {
                for (int i = 0; i < 4 && p[1]; i++)
                {
                    p++;
                }
                continue;
            }
        }
        out[k++] = *p;
    }
    out[k] = '\0';
}

// --- logs ----------------------------------------------------------------------------------------

// ?level= of the log page: the most detailed level shown (0 = errors ...
// 4 = verbose); anything else = all
inline int logLevel(const char *v)
{
    static const char *const NAMES[] = {"error", "warning", "info", "debug", "verbose"};
    for (int i = 0; v && i < 5; i++)
    {
        if (strcmp(v, NAMES[i]) == 0)
        {
            return i;
        }
    }
    return 4;
}

// ?refresh= of the log page: 0 (off) or 5 .. 300 s
inline unsigned refreshSeconds(const char *v)
{
    if (!v || !*v)
    {
        return 0;
    }
    char *end = nullptr;
    const unsigned long n = strtoul(v, &end, 10);
    if (!end || *end || n == 0)
    {
        return 0;
    }
    return n < 5 ? 5 : n > 300 ? 300 : (unsigned)n;
}
} // namespace WebForms
