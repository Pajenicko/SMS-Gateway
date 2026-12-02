/**
 * SMS Gateway Pro
 *
 * SyntheticPdu - SMS-DELIVER and SMS-STATUS-REPORT TPDUs built on the
 * gateway for the bench fill / quota / eviction / crash tests (bench
 * builds inject them into the store without the modem: no SMS cost).
 * Pure C++.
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

namespace Synthetic
{
inline size_t address(uint8_t *t, const char *number)
{
    const char *d = number[0] == '+' ? number + 1 : number;
    const size_t n = strlen(d);
    size_t k = 0;
    t[k++] = (uint8_t)n;
    t[k++] = number[0] == '+' ? 0x91 : 0x81;
    for (size_t i = 0; i < n; i += 2)
    {
        const uint8_t lo = (uint8_t)(d[i] - '0');
        const uint8_t hi = i + 1 < n ? (uint8_t)(d[i + 1] - '0') : 0x0F;
        t[k++] = (uint8_t)(hi << 4 | lo);
    }
    return k;
}

inline uint8_t bcd(unsigned v)
{
    return (uint8_t)((v % 10) << 4 | (v / 10 % 10));
}

// SCTS from a serial number (distinct timestamps keep the TPDUs distinct)
inline size_t scts(uint8_t *t, uint32_t serial)
{
    t[0] = bcd(26);
    t[1] = bcd(11);
    t[2] = bcd(1 + serial / 86400 % 28);
    t[3] = bcd(serial / 3600 % 24);
    t[4] = bcd(serial / 60 % 60);
    t[5] = bcd(serial % 60);
    t[6] = 0;
    return 7;
}

// GSM-7 DELIVER of `chars` septets ('a'..'z' pattern from serial); concat
// (8-bit ref) when total > 1. Returns the length (cap >= 176)
inline size_t deliver(uint8_t *t, size_t cap, const char *from, uint32_t serial, size_t chars, uint8_t ref = 0,
                      uint8_t seq = 0, uint8_t total = 0)
{
    if (cap < 176)
    {
        return 0;
    }
    const bool udh = total > 1;
    const size_t maxChars = udh ? 153 : 160;
    chars = chars > maxChars ? maxChars : chars;
    size_t k = 0;
    t[k++] = udh ? 0x44 : 0x04;
    k += address(t + k, from);
    t[k++] = 0x00;
    t[k++] = 0x00;
    k += scts(t + k, serial);
    const size_t udhBits = udh ? 6 * 8 + 1 : 0; // 6 octets + 1 fill bit = 7 septets
    t[k++] = (uint8_t)(chars + (udh ? 7 : 0));
    const size_t octets = (udhBits + chars * 7 + 7) / 8;
    memset(t + k, 0, octets);
    if (udh)
    {
        const uint8_t h[6] = {0x05, 0x00, 0x03, ref, total, seq};
        memcpy(t + k, h, 6);
    }
    size_t bit = udhBits;
    for (size_t i = 0; i < chars; i++)
    {
        const uint8_t s = (uint8_t)('a' + (serial + i) % 26);
        for (int b = 0; b < 7; b++, bit++)
        {
            if (s & (1 << b))
            {
                t[k + bit / 8] |= (uint8_t)(1 << (bit % 8));
            }
        }
    }
    return k + octets;
}

// UCS-2 DELIVER of up to 70 UTF-16 units (one part; the M5 bench sends
// diacritics and emoji through it). Returns the length (cap >= 176)
inline size_t deliverUcs2(uint8_t *t, size_t cap, const char *from, uint32_t serial, const uint16_t *units, size_t n)
{
    if (cap < 176)
    {
        return 0;
    }
    n = n > 70 ? 70 : n;
    size_t k = 0;
    t[k++] = 0x04;
    k += address(t + k, from);
    t[k++] = 0x00;
    t[k++] = 0x08;
    k += scts(t + k, serial);
    t[k++] = (uint8_t)(n * 2);
    for (size_t i = 0; i < n; i++)
    {
        t[k++] = (uint8_t)(units[i] >> 8);
        t[k++] = (uint8_t)units[i];
    }
    return k;
}

// UCS-2 DELIVER (as above) from an alphanumeric sender (TOA 0xD0, at
// most 11 GSM-7 characters; ASCII letters, digits, space and the
// characters the default alphabet has at their ASCII code, e.g. < > " ' &)
inline size_t deliverAlnum(uint8_t *t, size_t cap, const char *sender, uint32_t serial, const uint16_t *units,
                           size_t n)
{
    if (cap < 176)
    {
        return 0;
    }
    n = n > 70 ? 70 : n;
    size_t chars = strlen(sender);
    chars = chars > 11 ? 11 : chars;
    size_t k = 0;
    t[k++] = 0x04;
    t[k++] = (uint8_t)((chars * 7 + 3) / 4); // useful semi-octets
    t[k++] = 0xD0;
    const size_t octets = (chars * 7 + 7) / 8;
    memset(t + k, 0, octets);
    for (size_t i = 0, bit = 0; i < chars; i++)
    {
        for (int b = 0; b < 7; b++, bit++)
        {
            if ((uint8_t)sender[i] & (1 << b))
            {
                t[k + bit / 8] |= (uint8_t)(1 << (bit % 8));
            }
        }
    }
    k += octets;
    t[k++] = 0x00;
    t[k++] = 0x08;
    k += scts(t + k, serial);
    t[k++] = (uint8_t)(n * 2);
    for (size_t i = 0; i < n; i++)
    {
        t[k++] = (uint8_t)(units[i] >> 8);
        t[k++] = (uint8_t)units[i];
    }
    return k;
}

inline size_t statusReport(uint8_t *t, size_t cap, uint8_t mr, const char *recipient, uint8_t status, uint32_t serial)
{
    if (cap < 40)
    {
        return 0;
    }
    size_t k = 0;
    t[k++] = 0x06;
    t[k++] = mr;
    k += address(t + k, recipient);
    k += scts(t + k, serial);
    k += scts(t + k, serial + 3);
    t[k++] = status;
    return k;
}
} // namespace Synthetic
