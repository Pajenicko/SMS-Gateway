/**
 * SMS Gateway Pro
 *
 * Requests - validation of the REST API requests (design 5.2, 5.3): the
 * POST /sms and POST /inbox/ack bodies (parsed by Api/JsonIn.h), the
 * Idempotency-Key header and the query parameters. Pure C++, unit-tested
 * natively (test/test_api_json, test/test_api_units).
 *
 * POST /sms fields (unknown fields are refused, so a misspelt "validty"
 * never silently falls back to the default):
 *   to        string, required: an international number (Api/Cost.h)
 *   text      string, required, not empty: UTF-8 (the body must be UTF-8;
 *             \u escapes work but UTF-8 is recommended, design 6.4)
 *   encoding  "auto" (default) | "gsm7" | "ucs2"
 *   report    boolean, default false: ask for status reports
 *   validity  integer seconds, 60 .. 259200 (72 h), default 86400: the
 *             network's validity period (rounded up to the next TP-VP step)
 *   ttl       integer seconds, 60 .. 259200, default 3600: parts still not
 *             sent after it expire on the gateway
 *   priority  "high" | "normal" (default)
 *   ref       string, at most 64 bytes, no control characters: the
 *             client's own reference (returned, filterable)
 * Wrong types and unknown / missing fields: 400 invalid_request; values
 * that are well-formed but not acceptable: 422 (Api/Errors.h).
 *
 * Idempotency (design 5.3): the key hash covers the API key's uid and the
 * header value; the body hash covers the normalised request (the number in
 * E.164, every field with its default filled in), so the same message
 * written with other whitespace or field order is the same body. Both are
 * 32-bit (the 12 B entries of design 5.3): a collision of two different
 * keys of one API key is ~1 in 2^32 per pair.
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
#include <cstring>

#include "../Security/Sha256.h"
#include "../Sms/PduSubmit.h"
#include "Cost.h"
#include "Errors.h"
#include "JsonIn.h"

namespace Api
{
constexpr size_t MAX_BODY = 4096;       // design 6.4 (413 above)
constexpr size_t REF_MAX = 64;          // = Store::REF_MAX
constexpr size_t IDEM_KEY_MAX = 64;     // design 5.3
constexpr uint32_t SECONDS_MIN = 60;
constexpr uint32_t SECONDS_MAX = 72 * 3600;
constexpr uint32_t VALIDITY_DEFAULT_S = 24 * 3600;
constexpr uint32_t TTL_DEFAULT_S = 3600;
constexpr size_t ACK_MAX = 50;          // design 5.2
constexpr uint16_t LIMIT_DEFAULT = 20, LIMIT_MAX = 50;

struct Problem
{
    Err err = Err::InvalidRequest;
    char message[112] = "";
};

inline bool problem(Problem &p, Err e, const char *fmt, const char *a = "", const char *b = "")
{
    p.err = e;
    snprintf(p.message, sizeof(p.message), fmt, a, b);
    return false;
}

struct SmsRequest
{
    char to[NUMBER_MAX + 1] = "";
    const char *text = "";
    size_t textLen = 0;
    PduSubmit::Encoding encoding = PduSubmit::Encoding::Auto;
    bool report = false;
    uint32_t validityS = VALIDITY_DEFAULT_S;
    uint32_t ttlS = TTL_DEFAULT_S;
    bool high = false;
    const char *ref = "";
};

inline bool printableText(const char *s)
{
    for (; *s; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7F)
        {
            return false;
        }
    }
    return true;
}

inline bool secondsField(const JNode *v, const char *name, uint32_t &out, Problem &p)
{
    if (v->type != JType::Number || !v->isInt)
    {
        return problem(p, Err::InvalidRequest, "\"%s\" must be an integer (seconds)", name);
    }
    if (v->num < (int64_t)SECONDS_MIN || v->num > (int64_t)SECONDS_MAX)
    {
        return problem(p, Err::InvalidRequest, "\"%s\" must be 60 .. 259200 seconds (72 h)", name);
    }
    out = (uint32_t)v->num;
    return true;
}

// The POST /sms body (parsed into doc). text / ref point into the body
inline bool parseSms(const JsonDoc &doc, SmsRequest &r, Problem &p)
{
    const JNode *root = doc.root();
    if (!root || root->type != JType::Object)
    {
        return problem(p, Err::InvalidRequest, "the body must be a JSON object");
    }
    static const char *const KNOWN[] = {"to", "text", "encoding", "report", "validity", "ttl", "priority", "ref"};
    for (const JNode *m = doc.firstChild(root); m; m = doc.nextSibling(m))
    {
        bool known = false;
        for (const char *k : KNOWN)
        {
            known = known || strcmp(m->key, k) == 0;
        }
        if (!known)
        {
            char k[24];
            snprintf(k, sizeof(k), "%.20s", m->key);
            return problem(p, Err::InvalidRequest, "unknown field \"%s\"", k);
        }
    }
    const JNode *to = doc.member(root, "to");
    const JNode *text = doc.member(root, "text");
    if (!to || to->type != JType::String)
    {
        return problem(p, Err::InvalidRequest, "\"to\" (string) is required");
    }
    if (!text || text->type != JType::String)
    {
        return problem(p, Err::InvalidRequest, "\"text\" (string) is required");
    }
    if (const JNode *v = doc.member(root, "encoding"))
    {
        if (v->type != JType::String)
        {
            return problem(p, Err::InvalidRequest, "\"encoding\" must be a string");
        }
        if (strcmp(v->str, "auto") == 0)
        {
            r.encoding = PduSubmit::Encoding::Auto;
        }
        else if (strcmp(v->str, "gsm7") == 0)
        {
            r.encoding = PduSubmit::Encoding::Gsm7;
        }
        else if (strcmp(v->str, "ucs2") == 0)
        {
            r.encoding = PduSubmit::Encoding::Ucs2;
        }
        else
        {
            return problem(p, Err::InvalidRequest, "\"encoding\" must be \"auto\", \"gsm7\" or \"ucs2\"");
        }
    }
    if (const JNode *v = doc.member(root, "report"))
    {
        if (v->type != JType::Bool)
        {
            return problem(p, Err::InvalidRequest, "\"report\" must be true or false");
        }
        r.report = v->boolean;
    }
    if (const JNode *v = doc.member(root, "validity"))
    {
        if (!secondsField(v, "validity", r.validityS, p))
        {
            return false;
        }
    }
    if (const JNode *v = doc.member(root, "ttl"))
    {
        if (!secondsField(v, "ttl", r.ttlS, p))
        {
            return false;
        }
    }
    if (const JNode *v = doc.member(root, "priority"))
    {
        if (v->type != JType::String || (strcmp(v->str, "high") != 0 && strcmp(v->str, "normal") != 0))
        {
            return problem(p, Err::InvalidRequest, "\"priority\" must be \"high\" or \"normal\"");
        }
        r.high = strcmp(v->str, "high") == 0;
    }
    if (const JNode *v = doc.member(root, "ref"))
    {
        if (v->type != JType::String)
        {
            return problem(p, Err::InvalidRequest, "\"ref\" must be a string");
        }
        if (v->strLen > REF_MAX || !printableText(v->str))
        {
            return problem(p, Err::InvalidRequest, "\"ref\" has at most 64 bytes and no control characters");
        }
        r.ref = v->str;
    }
    // Values (422 from here)
    if (!normalizeNumber(to->str, r.to))
    {
        return problem(p, Err::InvalidNumber, "\"to\" must be an international number (+ and 8 to 15 digits)");
    }
    if (text->strLen == 0)
    {
        return problem(p, Err::InvalidText, "\"text\" is empty");
    }
    r.text = text->str;
    r.textLen = text->strLen;
    return true;
}

// The minutes the store keeps (validity rounded up: TP-VP has no seconds)
inline uint16_t toMinutes(uint32_t s)
{
    return (uint16_t)((s + 59) / 60);
}

// POST /inbox/ack: {"ids":[1,2,3]} (1..50 ids, each 1 .. 2^32-1)
inline bool parseAck(const JsonDoc &doc, uint32_t *ids, size_t &n, Problem &p)
{
    n = 0;
    const JNode *root = doc.root();
    if (!root || root->type != JType::Object)
    {
        return problem(p, Err::InvalidRequest, "the body must be a JSON object");
    }
    for (const JNode *m = doc.firstChild(root); m; m = doc.nextSibling(m))
    {
        if (strcmp(m->key, "ids") != 0)
        {
            char k[24];
            snprintf(k, sizeof(k), "%.20s", m->key);
            return problem(p, Err::InvalidRequest, "unknown field \"%s\"", k);
        }
    }
    const JNode *a = doc.member(root, "ids");
    if (!a || a->type != JType::Array)
    {
        return problem(p, Err::InvalidRequest, "\"ids\" (array of message ids) is required");
    }
    if (a->count == 0 || a->count > ACK_MAX)
    {
        return problem(p, Err::InvalidRequest, "\"ids\" holds 1 to 50 ids");
    }
    for (const JNode *e = doc.firstChild(a); e; e = doc.nextSibling(e))
    {
        if (e->type != JType::Number || !e->isInt || e->num < 1 || e->num > 0xFFFFFFFFLL)
        {
            return problem(p, Err::InvalidRequest, "\"ids\" must be positive integer ids");
        }
        ids[n++] = (uint32_t)e->num;
    }
    return true;
}

// Idempotency-Key: 1..64 printable ASCII characters (0x21..0x7E)
inline bool validIdemKey(const char *k, size_t len)
{
    if (!k || len == 0 || len > IDEM_KEY_MAX)
    {
        return false;
    }
    for (size_t i = 0; i < len; i++)
    {
        if ((unsigned char)k[i] < 0x21 || (unsigned char)k[i] > 0x7E)
        {
            return false;
        }
    }
    return true;
}

inline uint32_t hash32(const uint8_t h[32])
{
    const uint32_t v = (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
    return v ? v : 1; // 0 = "no key" in the store
}

// The idempotency key hash (per API key: its uid is part of it)
inline uint32_t idemKeyHash(uint32_t keyUid, const char *key, size_t len)
{
    Sha256 s;
    const uint8_t tag[] = {'i', 'k', 1};
    s.update(tag, sizeof(tag));
    const uint8_t u[4] = {(uint8_t)keyUid, (uint8_t)(keyUid >> 8), (uint8_t)(keyUid >> 16), (uint8_t)(keyUid >> 24)};
    s.update(u, 4);
    s.update((const uint8_t *)key, len);
    uint8_t h[32] = {};
    s.finish(h);
    return hash32(h);
}

// The body hash over the normalised request
inline uint32_t bodyHash(const SmsRequest &r)
{
    Sha256 s;
    auto field = [&s](const void *p, size_t n) {
        const uint8_t l[2] = {(uint8_t)n, (uint8_t)(n >> 8)};
        s.update(l, 2);
        s.update((const uint8_t *)p, n);
    };
    const uint8_t tag[] = {'b', 'h', 1};
    s.update(tag, sizeof(tag));
    field(r.to, strlen(r.to));
    field(r.text, r.textLen);
    const uint8_t enc = (uint8_t)r.encoding, rep = r.report, hi = r.high;
    field(&enc, 1);
    field(&rep, 1);
    field(&hi, 1);
    const uint8_t v[8] = {(uint8_t)r.validityS, (uint8_t)(r.validityS >> 8), (uint8_t)(r.validityS >> 16),
                          (uint8_t)(r.validityS >> 24), (uint8_t)r.ttlS, (uint8_t)(r.ttlS >> 8),
                          (uint8_t)(r.ttlS >> 16), (uint8_t)(r.ttlS >> 24)};
    field(v, 8);
    field(r.ref, strlen(r.ref));
    uint8_t h[32] = {};
    s.finish(h);
    return hash32(h);
}

// --- query parameters ------------------------------------------------------------------------

// A decimal id 1 .. 2^32-1 (no sign, no spaces, no leading zero)
inline bool parseId(const char *s, uint32_t &out)
{
    if (!s || !*s || *s == '0' || strlen(s) > 10)
    {
        return false;
    }
    uint64_t v = 0;
    for (const char *p = s; *p; p++)
    {
        if (*p < '0' || *p > '9')
        {
            return false;
        }
        v = v * 10 + (uint64_t)(*p - '0');
    }
    if (v > 0xFFFFFFFFULL)
    {
        return false;
    }
    out = (uint32_t)v;
    return true;
}

// since_id: 0 .. 2^32-1
inline bool parseU32(const char *s, uint32_t &out)
{
    if (s && strcmp(s, "0") == 0)
    {
        out = 0;
        return true;
    }
    return parseId(s, out);
}

// limit (absent = default): 1 .. 50
inline bool parseLimit(const char *s, uint16_t &out)
{
    if (!s)
    {
        out = LIMIT_DEFAULT;
        return true;
    }
    uint32_t v = 0;
    if (!parseId(s, v) || v > LIMIT_MAX)
    {
        return false;
    }
    out = (uint16_t)v;
    return true;
}

// "1" / "true" / "0" / "false" (absent = false)
inline bool parseFlag(const char *s, bool &out)
{
    out = false;
    if (!s)
    {
        return true;
    }
    if (strcmp(s, "1") == 0 || strcmp(s, "true") == 0)
    {
        out = true;
        return true;
    }
    return strcmp(s, "0") == 0 || strcmp(s, "false") == 0;
}

// Days from the civil date (H. Hinnant), for ISO-8601 parameters
inline int64_t daysFromCivil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

// An ISO-8601 time "YYYY-MM-DDThh:mm:ssZ" or with an offset "+hh:mm" /
// "-hh:mm" (the form the API returns), or a date "YYYY-MM-DD" (00:00 UTC).
// out = epoch seconds (2000 .. 2105)
inline bool parseIsoTime(const char *s, uint32_t &out)
{
    if (!s)
    {
        return false;
    }
    auto num = [](const char *p, int n, int &v) {
        v = 0;
        for (int i = 0; i < n; i++)
        {
            if (p[i] < '0' || p[i] > '9')
            {
                return false;
            }
            v = v * 10 + (p[i] - '0');
        }
        return true;
    };
    int y, mo, d, h = 0, mi = 0, se = 0;
    if (strlen(s) < 10 || !num(s, 4, y) || s[4] != '-' || !num(s + 5, 2, mo) || s[7] != '-' || !num(s + 8, 2, d))
    {
        return false;
    }
    const char *p = s + 10;
    int offset = 0;
    if (*p)
    {
        if ((*p != 'T' && *p != 't') || !num(p + 1, 2, h) || p[3] != ':' || !num(p + 4, 2, mi) || p[6] != ':' ||
            !num(p + 7, 2, se))
        {
            return false;
        }
        p += 9;
        if (*p == 'Z' || *p == 'z')
        {
            p++;
        }
        else if (*p == '+' || *p == '-')
        {
            int oh, om;
            if (!num(p + 1, 2, oh) || p[3] != ':' || !num(p + 4, 2, om) || oh > 14 || om > 59)
            {
                return false;
            }
            offset = (oh * 60 + om) * 60 * (*p == '+' ? 1 : -1);
            p += 6;
        }
        else
        {
            return false;
        }
        if (*p)
        {
            return false;
        }
    }
    static const int DAYS[] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (y < 2000 || y > 2105 || mo < 1 || mo > 12 || d < 1 || d > DAYS[mo - 1] || h > 23 || mi > 59 || se > 59)
    {
        return false;
    }
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (mo == 2 && d == 29 && !leap)
    {
        return false;
    }
    const int64_t t = daysFromCivil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600 + mi * 60 + se - offset;
    if (t < 0 || t > 0xFFFFFFFFLL)
    {
        return false;
    }
    out = (uint32_t)t;
    return true;
}
} // namespace Api
