/**
 * SMS Gateway Pro
 *
 * PduSubmit - SMS-SUBMIT encoding (3GPP TS 23.040 9.2.2.2) and the part
 * planner. Pure C++ (no Arduino, no heap), unit-tested natively
 * (test/test_pdu).
 *
 * - SMSC address "00": the modem uses the SIM's SMSC (+CSCA, checked at
 *   init), TP-MR 0 (the modem assigns the reference; +CMGS returns it),
 *   TP-VPF relative, TP-SRR from report, TP-PID 0.
 * - Destination: E.164 in international form only ("+" and 1..15
 *   digits), TOA 0x91.
 * - Validity: 1 min .. 72 h (design 3.2), rounded up to the next TP-VP
 *   step: 5 min steps up to 12 h, 30 min steps up to 24 h, then days.
 * - Encoding: auto = GSM-7 when every character is in the default or the
 *   extension table (an extension character takes 2 septets), else UCS-2
 *   (UTF-16: a character above U+FFFF is a surrogate pair, 2 units).
 *   gsm7 forced with a character outside the tables = error.
 * - Parts: one part holds 160 septets / 140 octets (70 units); a longer
 *   text is split into parts of 153 septets / 67 units, each with a
 *   concatenation UDH (IEI 0x00, 8-bit reference from the caller). An ESC
 *   pair and a surrogate pair are never split across parts. At most
 *   MAX_PARTS parts (design 3.2: longer = refused).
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

#include "Gsm7.h"

namespace PduSubmit
{
constexpr size_t MAX_PARTS = 10;
constexpr uint16_t MAX_VALIDITY_MIN = 72 * 60;
// First octet .. TP-UDL without the address digits: FO, MR, DA len, DA
// toa, PID, DCS, VP, UDL = 8; address <= 8 octets (15 digits); UD <= 140
constexpr size_t MAX_TPDU = 8 + 8 + 140;
// "00" (SMSC) + hex of the TPDU + NUL
constexpr size_t MAX_HEX = 2 + 2 * MAX_TPDU + 1;

constexpr size_t GSM7_SINGLE = 160, GSM7_PART = 153;
constexpr size_t UCS2_SINGLE = 70, UCS2_PART = 67;

enum class Encoding : uint8_t
{
    Auto,
    Gsm7,
    Ucs2,
};

inline const char *encodingName(Encoding e)
{
    return e == Encoding::Gsm7 ? "gsm7" : e == Encoding::Ucs2 ? "ucs2" : "auto";
}

enum class Error : uint8_t
{
    None,
    BadNumber,   // not "+" and 1..15 digits
    BadUtf8,     // the text is not valid UTF-8
    NotGsm7,     // gsm7 forced, a character outside the tables
    TooLong,     // more than MAX_PARTS parts
    BadValidity, // 0 or more than 72 h
    NoRoom,      // the caller gave fewer part slots than needed
};

inline const char *errorText(Error e)
{
    switch (e)
    {
    case Error::None:
        return "ok";
    case Error::BadNumber:
        return "the number must be in international form (+ and up to 15 digits)";
    case Error::BadUtf8:
        return "the text is not valid UTF-8";
    case Error::NotGsm7:
        return "the text has characters outside the GSM-7 alphabet";
    case Error::TooLong:
        return "the text needs more than 10 parts";
    case Error::BadValidity:
        return "validity must be 1 minute to 72 hours";
    case Error::NoRoom:
        return "too few part slots";
    }
    return "?";
}

struct Options
{
    const char *to = "";     // "+420..."
    bool report = false;     // TP-SRR
    uint16_t validityMin = 24 * 60;
    Encoding encoding = Encoding::Auto;
    uint8_t concatRef = 0;   // 8-bit concatenation reference (multi-part only)
};

struct Part
{
    uint8_t tpdu[MAX_TPDU];
    uint8_t len = 0;          // TPDU octets: the <length> of AT+CMGS
    uint8_t udOffset = 0;     // first octet of the user data (incl. UDH)
    uint16_t units = 0;       // septets (GSM-7, without the UDH) / UTF-16 units (UCS-2)
};

struct Plan
{
    Encoding encoding = Encoding::Gsm7; // what was chosen
    size_t parts = 0;
    size_t units = 0; // septets / UTF-16 units of the whole text
    size_t chars = 0; // code points of the whole text
};

// TP-VP (relative) for a validity in minutes, rounded up to the next step
inline uint8_t validityPeriod(uint16_t minutes)
{
    if (minutes <= 12 * 60)
    {
        const unsigned steps = (minutes + 4) / 5; // 5-minute steps, VP + 1
        return (uint8_t)(steps == 0 ? 0 : steps - 1);
    }
    if (minutes <= 24 * 60)
    {
        return (uint8_t)(143 + (minutes - 12 * 60 + 29) / 30);
    }
    return (uint8_t)(166 + (minutes + 1439) / 1440);
}

// Minutes a TP-VP stands for (23.040 9.2.3.12.1)
inline uint32_t validityMinutes(uint8_t vp)
{
    if (vp <= 143)
    {
        return (vp + 1u) * 5u;
    }
    if (vp <= 167)
    {
        return 12u * 60u + (vp - 143u) * 30u;
    }
    if (vp <= 196)
    {
        return (vp - 166u) * 1440u;
    }
    return (vp - 192u) * 7u * 1440u;
}

// "+<1..15 digits>" -> BCD semi-octets (with filler) into out; digits count
inline bool encodeNumber(const char *to, uint8_t *out, size_t &octets, uint8_t &digits)
{
    if (!to || to[0] != '+')
    {
        return false;
    }
    const size_t n = strlen(to + 1);
    if (n < 1 || n > 15)
    {
        return false;
    }
    for (size_t i = 0; i < n; i++)
    {
        if (to[1 + i] < '0' || to[1 + i] > '9')
        {
            return false;
        }
    }
    octets = (n + 1) / 2;
    for (size_t i = 0; i < octets; i++)
    {
        const uint8_t lo = (uint8_t)(to[1 + 2 * i] - '0');
        const uint8_t hi = 2 * i + 1 < n ? (uint8_t)(to[2 + 2 * i] - '0') : 0x0F;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    digits = (uint8_t)n;
    return true;
}

namespace detail
{
// Walks the code points of valid UTF-8 (validated beforehand)
struct Cursor
{
    const char *s;
    size_t len;
    size_t i = 0;
    bool next(uint32_t &cp) { return Gsm7::nextUtf8(s, len, i, cp); }
};

// The part header (everything up to and incl. TP-UDL, which is patched)
inline size_t header(const Options &o, const uint8_t *da, size_t daOctets, uint8_t digits, bool udh, bool ucs2,
                     uint8_t *t)
{
    size_t k = 0;
    // MTI 01 SUBMIT, RD 0, VPF 10 relative, SRR, UDHI, RP 0
    t[k++] = (uint8_t)(0x01 | 0x10 | (o.report ? 0x20 : 0) | (udh ? 0x40 : 0));
    t[k++] = 0x00; // MR: assigned by the modem
    t[k++] = digits;
    t[k++] = 0x91; // international, ISDN
    memcpy(t + k, da, daOctets);
    k += daOctets;
    t[k++] = 0x00;                  // PID
    t[k++] = ucs2 ? 0x08 : 0x00;    // DCS, no message class
    t[k++] = validityPeriod(o.validityMin);
    t[k++] = 0x00; // UDL, patched
    return k;
}
} // namespace detail

// Plans and encodes text (UTF-8, len bytes) into parts[0..maxParts).
// plan says what was done; on an error nothing in parts is valid
inline Error encode(const char *text, size_t len, const Options &o, Part *parts, size_t maxParts, Plan &plan)
{
    plan = Plan();
    uint8_t da[8];
    size_t daOctets = 0;
    uint8_t digits = 0;
    if (!encodeNumber(o.to, da, daOctets, digits))
    {
        return Error::BadNumber;
    }
    if (o.validityMin == 0 || o.validityMin > MAX_VALIDITY_MIN)
    {
        return Error::BadValidity;
    }
    if (!text)
    {
        text = "";
        len = 0;
    }

    // Pass 1: validate, count septets and UTF-16 units
    size_t septets = 0, units = 0, chars = 0;
    bool gsm7 = true;
    {
        detail::Cursor c{text, len};
        uint32_t cp;
        while (c.i < len)
        {
            if (!c.next(cp))
            {
                return Error::BadUtf8;
            }
            chars++;
            units += (size_t)Gsm7::utf16Units(cp);
            const int s = Gsm7::septetsOf(cp);
            if (s == 0)
            {
                gsm7 = false;
            }
            septets += (size_t)s;
        }
    }
    if (o.encoding == Encoding::Gsm7 && !gsm7)
    {
        return Error::NotGsm7;
    }
    const bool ucs2 = o.encoding == Encoding::Ucs2 || (o.encoding == Encoding::Auto && !gsm7);
    plan.encoding = ucs2 ? Encoding::Ucs2 : Encoding::Gsm7;
    plan.units = ucs2 ? units : septets;
    plan.chars = chars;
    const size_t single = ucs2 ? UCS2_SINGLE : GSM7_SINGLE;
    const size_t perPart = ucs2 ? UCS2_PART : GSM7_PART;
    const bool multi = plan.units > single;

    // Pass 2: split (an ESC pair / surrogate pair stays in one part) and encode
    detail::Cursor c{text, len};
    uint32_t cp = 0;
    bool havePending = false;
    size_t partCount = 0;
    // Count the parts first, so every UDH carries the total
    {
        detail::Cursor k{text, len};
        size_t used = 0;
        size_t n = 1;
        uint32_t x;
        while (k.i < len && k.next(x))
        {
            const size_t w = ucs2 ? (size_t)Gsm7::utf16Units(x) : (size_t)Gsm7::septetsOf(x);
            const size_t cap = multi ? perPart : single;
            if (used + w > cap)
            {
                n++;
                used = 0;
            }
            used += w;
        }
        partCount = n;
    }
    if (partCount > MAX_PARTS)
    {
        return Error::TooLong;
    }
    if (partCount > maxParts)
    {
        return Error::NoRoom;
    }
    for (size_t p = 0; p < partCount; p++)
    {
        Part &part = parts[p];
        memset(part.tpdu, 0, sizeof(part.tpdu));
        size_t k = detail::header(o, da, daOctets, digits, multi, ucs2, part.tpdu);
        const size_t udlPos = k - 1;
        part.udOffset = (uint8_t)k;
        uint8_t *ud = part.tpdu + k;
        size_t udhOctets = 0;
        if (multi)
        {
            ud[0] = 0x05; // UDHL
            ud[1] = 0x00; // IEI concat, 8-bit ref
            ud[2] = 0x03;
            ud[3] = o.concatRef;
            ud[4] = (uint8_t)partCount;
            ud[5] = (uint8_t)(p + 1);
            udhOctets = 6;
        }
        const size_t cap = multi ? perPart : single;
        size_t used = 0;
        size_t octets = udhOctets;
        const size_t startBit = ((udhOctets * 8 + 6) / 7) * 7; // GSM-7: after the UDH and its fill bits
        while (true)
        {
            if (!havePending)
            {
                if (c.i >= len || !c.next(cp))
                {
                    break;
                }
                havePending = true;
            }
            const size_t w = ucs2 ? (size_t)Gsm7::utf16Units(cp) : (size_t)Gsm7::septetsOf(cp);
            if (used + w > cap)
            {
                break; // the next part takes it
            }
            if (ucs2)
            {
                uint16_t u[2];
                int n = 1;
                if (cp >= 0x10000)
                {
                    const uint32_t v = cp - 0x10000;
                    u[0] = (uint16_t)(0xD800 | (v >> 10));
                    u[1] = (uint16_t)(0xDC00 | (v & 0x3FF));
                    n = 2;
                }
                else
                {
                    u[0] = (uint16_t)cp;
                }
                for (int i = 0; i < n; i++)
                {
                    ud[octets++] = (uint8_t)(u[i] >> 8);
                    ud[octets++] = (uint8_t)(u[i] & 0xFF);
                }
            }
            else
            {
                uint8_t s[2];
                const int n = Gsm7::fromUnicode(cp, s);
                for (int i = 0; i < n; i++)
                {
                    Gsm7::putSeptet(ud, startBit, used + (size_t)i, s[i]);
                }
            }
            used += w;
            havePending = false;
        }
        part.units = (uint16_t)used;
        if (ucs2)
        {
            part.tpdu[udlPos] = (uint8_t)octets;
        }
        else
        {
            const size_t udl = startBit / 7 + used;
            part.tpdu[udlPos] = (uint8_t)udl;
            octets = Gsm7::octetsFor(0, udl);
        }
        part.len = (uint8_t)(k + octets);
    }
    plan.parts = partCount;
    return Error::None;
}

// "00" + the TPDU as upper-case hex (cap >= MAX_HEX); characters written
inline size_t toHex(const Part &part, char *out, size_t cap)
{
    static const char H[] = "0123456789ABCDEF";
    const size_t need = 2 + 2 * (size_t)part.len + 1;
    if (cap < need)
    {
        return 0;
    }
    out[0] = '0';
    out[1] = '0';
    for (size_t i = 0; i < part.len; i++)
    {
        out[2 + 2 * i] = H[part.tpdu[i] >> 4];
        out[3 + 2 * i] = H[part.tpdu[i] & 0x0F];
    }
    out[need - 1] = '\0';
    return need - 1;
}
} // namespace PduSubmit
