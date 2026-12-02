/**
 * SMS Gateway Pro
 *
 * Cursor - the opaque cursor of the sent log (design 5.2: segment +
 * ordinal, not an id: messages are archived out of id order). Text form:
 * 20 lowercase hex digits = segment (8) + ordinal (4) + check (8). The
 * check is the first 4 bytes of SHA-256 over a tag, the store's
 * instance_id, the segment and the ordinal: a cursor changed by hand, cut
 * short or taken from another gateway (or from this one before its store
 * was wiped) is refused (400 invalid_cursor) instead of paging somewhere
 * unexpected. It is an integrity check, not a secret (instance_id is in
 * /status). Pure C++, unit-tested natively (test/test_api_units).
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

#include "../Security/Sha256.h"

namespace Api
{
constexpr size_t CURSOR_LEN = 20;

inline uint32_t cursorCheck(uint64_t instance, uint32_t seg, uint16_t ord)
{
    uint8_t b[3 + 8 + 4 + 2] = {'c', 'u', 1};
    for (int i = 0; i < 8; i++)
    {
        b[3 + i] = (uint8_t)(instance >> (8 * i));
    }
    for (int i = 0; i < 4; i++)
    {
        b[11 + i] = (uint8_t)(seg >> (8 * i));
    }
    b[15] = (uint8_t)ord;
    b[16] = (uint8_t)(ord >> 8);
    Sha256 s;
    s.update(b, sizeof(b));
    uint8_t h[32] = {};
    s.finish(h);
    return (uint32_t)h[0] << 24 | (uint32_t)h[1] << 16 | (uint32_t)h[2] << 8 | h[3];
}

inline void encodeCursor(uint64_t instance, uint32_t seg, uint16_t ord, char out[CURSOR_LEN + 1])
{
    static const char H[] = "0123456789abcdef";
    const uint32_t c = cursorCheck(instance, seg, ord);
    const uint32_t parts[3] = {seg, ord, c};
    const int digits[3] = {8, 4, 8};
    size_t n = 0;
    for (int p = 0; p < 3; p++)
    {
        for (int d = digits[p] - 1; d >= 0; d--)
        {
            out[n++] = H[(parts[p] >> (4 * d)) & 15];
        }
    }
    out[n] = '\0';
}

// false = not a cursor of this store (malformed, changed, foreign)
inline bool decodeCursor(uint64_t instance, const char *text, uint32_t &seg, uint16_t &ord)
{
    if (!text || strlen(text) != CURSOR_LEN)
    {
        return false;
    }
    uint64_t v[3] = {0, 0, 0};
    const int digits[3] = {8, 4, 8};
    size_t n = 0;
    for (int p = 0; p < 3; p++)
    {
        for (int d = 0; d < digits[p]; d++)
        {
            const char c = text[n++];
            int x;
            if (c >= '0' && c <= '9')
            {
                x = c - '0';
            }
            else if (c >= 'a' && c <= 'f')
            {
                x = c - 'a' + 10;
            }
            else
            {
                return false; // lowercase only: one text per cursor
            }
            v[p] = v[p] << 4 | (uint64_t)x;
        }
    }
    if (cursorCheck(instance, (uint32_t)v[0], (uint16_t)v[1]) != (uint32_t)v[2])
    {
        return false;
    }
    seg = (uint32_t)v[0];
    ord = (uint16_t)v[1];
    return true;
}
} // namespace Api
