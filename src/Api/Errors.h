/**
 * SMS Gateway Pro
 *
 * Errors - the error envelope of the REST API (design 5.4):
 * {"error":{"code":"...","message":"..."}} with stable codes. The code
 * decides the HTTP status (one place, so the OpenAPI file and the
 * implementation agree; test/test_api_units checks the table). Retry-After
 * (seconds) goes with every 429 and 503. Pure C++, unit-tested natively.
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

namespace Api
{
enum class Err : uint8_t
{
    InvalidJson,           // 400 the body is not (strict) JSON
    InvalidRequest,        // 400 a field missing / of the wrong type / unknown
    InvalidParameter,      // 400 a query parameter
    InvalidCursor,         // 400 a cursor that is not one of ours
    InvalidIdempotencyKey, // 400 empty, longer than 64, not printable ASCII
    Unauthorized,          // 401 no / an unknown token
    Forbidden,             // 403 the key lacks the scope; the access point
    NotFound,              // 404
    MethodNotAllowed,      // 405
    Conflict,              // 409 cancel: nothing queued any more
    PayloadTooLarge,       // 413 body > 4 kB
    UnsupportedMediaType,  // 415 a body that is not Content-Type: application/json
    InvalidNumber,         // 422 not an international number
    NumberNotAllowed,      // 422 cost protection: prefix not allowed, premium / short number
    InvalidText,           // 422 empty text
    TextTooLong,           // 422 more than 10 parts
    NotGsm7,               // 422 encoding gsm7 with characters outside GSM-7
    IdempotencyConflict,   // 422 the key was used with another body
    RateLimited,           // 429 too many failed tokens (global bucket)
    LimitExceeded,         // 429 hourly / daily sending limit
    QueueFull,             // 503 150 messages in the outbox
    StorageError,          // 503 the message store failed to write
    LowMemory,             // 503 no heap for the response
    NotReady,              // 503 the store is being rebuilt / did not open
    Maintenance,           // 503 firmware upload (quiesce)
    Busy,                  // 503 the job pool is full
    Timeout,               // 503 the job did not start within 5 s (nothing written)
    Count,
};

struct ErrInfo
{
    uint16_t status;
    const char *code;
    uint16_t retryAfterS; // 0 = no Retry-After (only 429 / 503 have one)
};

inline const ErrInfo &errInfo(Err e)
{
    static const ErrInfo T[(int)Err::Count] = {
        {400, "invalid_json", 0},
        {400, "invalid_request", 0},
        {400, "invalid_parameter", 0},
        {400, "invalid_cursor", 0},
        {400, "invalid_idempotency_key", 0},
        {401, "unauthorized", 0},
        {403, "forbidden", 0},
        {404, "not_found", 0},
        {405, "method_not_allowed", 0},
        {409, "conflict", 0},
        {413, "payload_too_large", 0},
        {415, "unsupported_media_type", 0},
        {422, "invalid_number", 0},
        {422, "number_not_allowed", 0},
        {422, "invalid_text", 0},
        {422, "text_too_long", 0},
        {422, "not_gsm7", 0},
        {422, "idempotency_conflict", 0},
        {429, "rate_limited", 1},
        {429, "limit_exceeded", 60},
        // The queue empties at ~1 part per second (design 5.4)
        {503, "queue_full", 30},
        {503, "storage_error", 30},
        {503, "low_memory", 1},
        {503, "not_ready", 5},
        {503, "maintenance", 60},
        {503, "busy", 1},
        {503, "timeout", 1},
    };
    return T[(size_t)e < (size_t)Err::Count ? (size_t)e : (size_t)Err::Busy];
}

// Appends s as the contents of a JSON string (quotes and control
// characters escaped, UTF-8 bytes passed). Returns the new length (never
// more than cap - 1; out stays NUL-terminated)
inline size_t jsonEscapeInto(char *out, size_t cap, size_t n, const char *s)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    for (; s && *s && n + 1 < cap; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
        {
            if (n + 3 > cap)
            {
                break;
            }
            out[n++] = '\\';
            out[n++] = (char)c;
        }
        else if (c < 0x20 || c == 0x7F)
        {
            if (n + 7 > cap)
            {
                break;
            }
            snprintf(out + n, 7, "\\u%04X", (unsigned)c);
            n += 6;
        }
        else
        {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
    return n;
}

// The envelope of e with message into out; returns its length (0 = cap too small)
inline size_t envelope(char *out, size_t cap, Err e, const char *message)
{
    const ErrInfo &i = errInfo(e);
    int k = snprintf(out, cap, "{\"error\":{\"code\":\"%s\",\"message\":\"", i.code);
    if (k < 0 || (size_t)k >= cap)
    {
        return 0;
    }
    if ((size_t)k + 4 > cap)
    {
        return 0;
    }
    // Room for the closing "}} kept: a long message is cut, never the envelope
    const size_t n = jsonEscapeInto(out, cap - 3, (size_t)k, message ? message : "");
    memcpy(out + n, "\"}}", 4);
    return n + 3;
}
} // namespace Api
