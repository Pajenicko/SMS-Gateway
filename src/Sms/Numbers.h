/**
 * SMS Gateway Pro
 *
 * Numbers - phone numbers in logs and for matching (pure C++, unit-tested
 * natively in test/test_at_parse).
 *
 * - mask(): numbers never reach the log in full (design 6.2): the first 4
 *   and the last 3 characters of a number of 10+ characters stay
 *   ("+420******971"), a shorter number keeps only its last 2 (and a
 *   leading '+'), 4 or fewer characters are masked completely.
 *   Alphanumeric senders (operator names) are shown as they are.
 * - normalize(): the form a status report's recipient is compared in
 *   (TP-RA may come in national form, design 3.5): "+<digits>". A
 *   national / unknown type number gets the country code: "00" prefix ->
 *   "+", a leading trunk "0" is dropped, a number that already starts with
 *   the country code and is longer than a national number keeps it.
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

namespace Numbers
{
constexpr size_t MAX_TEXT = 36;

inline bool isDigits(const char *s)
{
    if (!s || !*s)
    {
        return false;
    }
    for (; *s; s++)
    {
        if (*s < '0' || *s > '9')
        {
            return false;
        }
    }
    return true;
}

// Masked copy of number into out (cap >= 2); alphanumeric = shown as is
inline void mask(const char *number, char *out, size_t cap, bool alphanumeric = false)
{
    if (!out || cap == 0)
    {
        return;
    }
    out[0] = '\0';
    if (!number)
    {
        return;
    }
    size_t n = strlen(number);
    if (alphanumeric)
    {
        size_t k = 0;
        for (size_t i = 0; i < n && k + 1 < cap; i++)
        {
            const unsigned char c = (unsigned char)number[i]; // UTF-8 bytes (>= 0x80) pass
            out[k++] = (c >= 0x20 && c != 0x7F) ? (char)c : '?';
        }
        out[k] = '\0';
        return;
    }
    size_t head, tail;
    if (n >= 10)
    {
        head = 4;
        tail = 3;
    }
    else if (n > 4)
    {
        head = number[0] == '+' ? 1 : 0;
        tail = 2;
    }
    else
    {
        head = 0;
        tail = 0;
    }
    size_t k = 0;
    for (size_t i = 0; i < n && k + 1 < cap; i++)
    {
        out[k++] = (i < head || i >= n - tail) ? number[i] : '*';
    }
    out[k] = '\0';
}

// "+<digits>" form of number (type of number ton: 1 international,
// others national / unknown); cc = country code digits ("420"),
// nationalDigits = length of a national significant number (9 in CZ).
// false = not a plain number (alphanumeric, '*', '#', empty, too long)
inline bool normalize(const char *number, uint8_t ton, const char *cc, size_t nationalDigits, char *out, size_t cap)
{
    if (!number || !out || cap < 2)
    {
        return false;
    }
    out[0] = '\0';
    const char *d = number[0] == '+' ? number + 1 : number;
    if (!isDigits(d))
    {
        return false;
    }
    const size_t n = strlen(d);
    if (!cc)
    {
        cc = "";
    }
    const size_t ccLen = strlen(cc);
    const char *prefix = "";
    if (number[0] == '+' || ton == 1)
    {
        // international already
    }
    else if (n > 2 && d[0] == '0' && d[1] == '0')
    {
        d += 2;
    }
    else if (n > 1 && d[0] == '0')
    {
        d += 1;
        prefix = cc;
    }
    else if (ccLen && n > nationalDigits && strncmp(d, cc, ccLen) == 0)
    {
        // "420700..." without '+'
    }
    else
    {
        prefix = cc;
    }
    const size_t total = 1 + strlen(prefix) + strlen(d);
    if (total + 1 > cap || total - 1 > 15)
    {
        return false;
    }
    out[0] = '+';
    strcpy(out + 1, prefix);
    strcat(out, d);
    return true;
}
} // namespace Numbers
