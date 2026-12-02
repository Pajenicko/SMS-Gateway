/**
 * SMS Gateway Pro
 *
 * Gsm7 - the GSM 7-bit default alphabet and its extension table
 * (3GPP TS 23.038 6.2.1 / 6.2.1.1), septet packing with the fill bits that
 * follow a user data header (TS 23.040 9.2.3.24), and UTF-8 / UTF-16
 * helpers. Pure C++ (no Arduino), unit-tested natively in test/test_pdu.
 *
 * - toUnicode(): septet -> code point. An extension septet the table does
 *   not define is shown as the default-alphabet character of that septet
 *   (23.038 6.2.1.1: "the MS shall display ... the character shown in the
 *   main GSM 7 bit default alphabet table"); ESC ESC is shown as a space.
 * - fromUnicode(): code point -> 1 septet, 2 (ESC + extension) or none.
 *   Only characters of these two tables are GSM-7: national language
 *   tables (23.038 A.2/A.3) are never used for sending.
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

namespace Gsm7
{
constexpr uint8_t ESC = 0x1B;
constexpr uint32_t REPLACEMENT = 0xFFFD;

// 23.038 6.2.1, septet -> Unicode
constexpr uint16_t DEFAULT_TABLE[128] = {
    0x0040, 0x00A3, 0x0024, 0x00A5, 0x00E8, 0x00E9, 0x00F9, 0x00EC, // @ £ $ ¥ è é ù ì
    0x00F2, 0x00C7, 0x000A, 0x00D8, 0x00F8, 0x000D, 0x00C5, 0x00E5, // ò Ç LF Ø ø CR Å å
    0x0394, 0x005F, 0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8, // Δ _ Φ Γ Λ Ω Π Ψ
    0x03A3, 0x0398, 0x039E, 0x00A0, 0x00C6, 0x00E6, 0x00DF, 0x00C9, // Σ Θ Ξ (ESC) Æ æ ß É
    0x0020, 0x0021, 0x0022, 0x0023, 0x00A4, 0x0025, 0x0026, 0x0027, //   ! " # ¤ % & '
    0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F, // ( ) * + , - . /
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, // 0-7
    0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F, // 8 9 : ; < = > ?
    0x00A1, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047, // ¡ A-G
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, // H-O
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057, // P-W
    0x0058, 0x0059, 0x005A, 0x00C4, 0x00D6, 0x00D1, 0x00DC, 0x00A7, // X Y Z Ä Ö Ñ Ü §
    0x00BF, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, // ¿ a-g
    0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F, // h-o
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077, // p-w
    0x0078, 0x0079, 0x007A, 0x00E4, 0x00F6, 0x00F1, 0x00FC, 0x00E0, // x y z ä ö ñ ü à
};

// 23.038 6.2.1.1, the septet after ESC -> Unicode (0 = not defined)
inline uint32_t extension(uint8_t s)
{
    switch (s)
    {
    case 0x0A:
        return 0x000C; // form feed (page break)
    case 0x14:
        return '^';
    case 0x28:
        return '{';
    case 0x29:
        return '}';
    case 0x2F:
        return '\\';
    case 0x3C:
        return '[';
    case 0x3D:
        return '~';
    case 0x3E:
        return ']';
    case 0x40:
        return '|';
    case 0x65:
        return 0x20AC; // €
    default:
        return 0;
    }
}

// Code point -> septets: 1 (out[0]), 2 (ESC, out[1]) or 0 = not GSM-7
inline int fromUnicode(uint32_t cp, uint8_t out[2])
{
    static constexpr uint8_t EXT[] = {0x0A, 0x14, 0x28, 0x29, 0x2F, 0x3C, 0x3D, 0x3E, 0x40, 0x65};
    if (cp == 0x1B || cp == 0xA0)
    {
        return 0; // ESC is not a character; 0xA0 only marks the ESC slot of the table
    }
    // ASCII letters and digits map to themselves
    if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9'))
    {
        out[0] = (uint8_t)cp;
        return 1;
    }
    for (uint8_t s = 0; s < 128; s++)
    {
        if (DEFAULT_TABLE[s] == cp)
        {
            out[0] = s;
            return 1;
        }
    }
    for (uint8_t e : EXT)
    {
        if (extension(e) == cp)
        {
            out[0] = ESC;
            out[1] = e;
            return 2;
        }
    }
    return 0;
}

// Septets of a code point when sent as GSM-7 (0 = not GSM-7)
inline int septetsOf(uint32_t cp)
{
    uint8_t s[2];
    return fromUnicode(cp, s);
}

// Septet i of packed user data: bits are packed LSB first from bit offset
// startBit (TS 23.038 6.1.2.1.1). The caller checks the bounds:
// (startBit + 7 * i + 6) / 8 < len
inline uint8_t septetAt(const uint8_t *data, size_t startBit, size_t i)
{
    const size_t bit = startBit + 7 * i;
    const size_t byte = bit / 8;
    const unsigned shift = bit % 8;
    unsigned v = data[byte] >> shift;
    if (shift > 1)
    {
        v |= (unsigned)data[byte + 1] << (8 - shift);
    }
    return (uint8_t)(v & 0x7F);
}

// Octets needed for septets packed after startBit bits
inline size_t octetsFor(size_t startBit, size_t septets)
{
    return (startBit + 7 * septets + 7) / 8;
}

// Writes septet i at startBit + 7 * i into out (zeroed beforehand)
inline void putSeptet(uint8_t *out, size_t startBit, size_t i, uint8_t septet)
{
    const size_t bit = startBit + 7 * i;
    const size_t byte = bit / 8;
    const unsigned shift = bit % 8;
    out[byte] |= (uint8_t)(septet << shift);
    if (shift > 1)
    {
        out[byte + 1] |= (uint8_t)(septet >> (8 - shift));
    }
}

// --- UTF-8 ---------------------------------------------------------------------------------

// Appends cp as UTF-8 if it fits (cap counts the NUL). Surrogate code
// points are written as U+FFFD. false = no room (nothing written)
inline bool putUtf8(char *out, size_t cap, size_t &len, uint32_t cp)
{
    if ((cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF)
    {
        cp = REPLACEMENT;
    }
    uint8_t b[4];
    size_t n;
    if (cp < 0x80)
    {
        b[0] = (uint8_t)cp;
        n = 1;
    }
    else if (cp < 0x800)
    {
        b[0] = (uint8_t)(0xC0 | cp >> 6);
        b[1] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 2;
    }
    else if (cp < 0x10000)
    {
        b[0] = (uint8_t)(0xE0 | cp >> 12);
        b[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 3;
    }
    else
    {
        b[0] = (uint8_t)(0xF0 | cp >> 18);
        b[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 4;
    }
    if (len + n + 1 > cap)
    {
        return false;
    }
    for (size_t i = 0; i < n; i++)
    {
        out[len++] = (char)b[i];
    }
    out[len] = '\0';
    return true;
}

// Strict UTF-8 decoding of one code point at s[i] (len bytes in all):
// no overlong forms, no surrogates, nothing above U+10FFFF. Advances i;
// false = invalid (i unchanged)
inline bool nextUtf8(const char *s, size_t len, size_t &i, uint32_t &cp)
{
    if (i >= len)
    {
        return false;
    }
    const uint8_t c = (uint8_t)s[i];
    size_t n;
    uint32_t v;
    uint32_t min;
    if (c < 0x80)
    {
        cp = c;
        i++;
        return true;
    }
    if ((c & 0xE0) == 0xC0)
    {
        n = 2;
        v = c & 0x1F;
        min = 0x80;
    }
    else if ((c & 0xF0) == 0xE0)
    {
        n = 3;
        v = c & 0x0F;
        min = 0x800;
    }
    else if ((c & 0xF8) == 0xF0)
    {
        n = 4;
        v = c & 0x07;
        min = 0x10000;
    }
    else
    {
        return false;
    }
    if (i + n > len)
    {
        return false;
    }
    for (size_t k = 1; k < n; k++)
    {
        const uint8_t d = (uint8_t)s[i + k];
        if ((d & 0xC0) != 0x80)
        {
            return false;
        }
        v = v << 6 | (d & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
    {
        return false;
    }
    cp = v;
    i += n;
    return true;
}

// UTF-16 code units of a code point (1, or 2 for a surrogate pair)
inline int utf16Units(uint32_t cp)
{
    return cp >= 0x10000 ? 2 : 1;
}
} // namespace Gsm7
