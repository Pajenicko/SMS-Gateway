/**
 * SMS Gateway Pro
 *
 * Mime - the encodings of the notification e-mail (design 5.7), into
 * fixed buffers:
 * - base64 (RFC 2045, lines of 76 characters) and quoted-printable
 *   (RFC 2045 6.7: lines of at most 76 characters with soft breaks, "="
 *   and every byte outside printable ASCII encoded, trailing white space
 *   encoded, a "." at the start of a line encoded as =2E so the SMTP
 *   dot-stuffing never has to touch the body); the body's own line breaks
 *   become CRLF, a lone CR or LF never reaches the wire;
 * - RFC 2047 "B" encoded words for a subject that is not plain ASCII,
 *   each word at most 75 characters, split at whole UTF-8 characters,
 *   folded onto continuation lines;
 * - SMTP dot-stuffing (RFC 5321 4.5.2) of a finished message.
 *
 * Every writer stops with ok() false once the buffer is full (never a
 * partial character, the caller shortens the text and tries again).
 *
 * Pure C++, unit-tested natively (test/test_notify_smtp).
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

namespace Notify
{
// Appends to a fixed buffer (NUL kept after the data)
class Out
{
public:
    Out(char *buf, size_t cap) : b_(buf), cap_(cap)
    {
        if (cap_)
        {
            b_[0] = '\0';
        }
    }
    void put(const char *s, size_t n)
    {
        if (!ok_ || n_ + n + 1 > cap_)
        {
            ok_ = false;
            return;
        }
        memcpy(b_ + n_, s, n);
        n_ += n;
        b_[n_] = '\0';
    }
    void put(const char *s) { put(s, strlen(s)); }
    void ch(char c) { put(&c, 1); }
    void crlf() { put("\r\n", 2); }
    bool ok() const { return ok_; }
    size_t size() const { return n_; }
    const char *data() const { return b_; }
    char *buf() { return b_; }
    size_t cap() const { return cap_; }
    // The data's new length (after an in-place change of the buffer)
    void resize(size_t n)
    {
        if (n < cap_)
        {
            n_ = n;
            ok_ = true;
            if (cap_)
            {
                b_[n_] = '\0';
            }
        }
    }

private:
    char *b_;
    size_t cap_;
    size_t n_ = 0;
    bool ok_ = true;
};

constexpr size_t MIME_LINE = 76;

// base64 of n bytes (no line breaks)
inline void base64(Out &o, const uint8_t *p, size_t n)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3)
    {
        const uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        const char q[4] = {A[(v >> 18) & 63], A[(v >> 12) & 63], i + 1 < n ? A[(v >> 6) & 63] : '=',
                           i + 2 < n ? A[v & 63] : '='};
        o.put(q, 4);
    }
}

inline size_t base64Len(size_t n)
{
    return (n + 2) / 3 * 4;
}

// A body in base64, CRLF after every 76 characters and at the end. The
// text's line breaks are normalised to CRLF first (encoded with the text)
inline void base64Body(Out &o, const char *text, size_t n)
{
    // 57 input bytes = one 76-character line; LF -> CRLF on the way
    uint8_t chunk[57];
    size_t k = 0;
    auto flush = [&]() {
        if (k)
        {
            base64(o, chunk, k);
            o.crlf();
            k = 0;
        }
    };
    for (size_t i = 0; i < n; i++)
    {
        const char c = text[i];
        if (c == '\r')
        {
            continue; // CRLF / lone CR: the LF (or nothing) makes the break
        }
        if (c == '\n')
        {
            chunk[k++] = '\r';
            if (k == sizeof(chunk))
            {
                flush();
            }
        }
        chunk[k++] = (uint8_t)c;
        if (k == sizeof(chunk))
        {
            flush();
        }
    }
    flush();
}

// Quoted-printable body (RFC 2045 6.7). Line breaks of the text (LF,
// CRLF, a lone CR) become CRLF line breaks
inline void quotedPrintable(Out &o, const char *text, size_t n)
{
    static const char H[] = "0123456789ABCDEF";
    size_t col = 0;
    for (size_t i = 0; i < n; i++)
    {
        const unsigned char c = (unsigned char)text[i];
        if (c == '\r' || c == '\n')
        {
            if (c == '\r' && i + 1 < n && text[i + 1] == '\n')
            {
                i++;
            }
            o.crlf();
            col = 0;
            continue;
        }
        const bool lineEnd = i + 1 == n || text[i + 1] == '\n' || text[i + 1] == '\r';
        const bool literal = c >= 33 && c <= 126 && c != '=' && !(c == '.' && col == 0);
        const bool space = (c == ' ' || c == '\t') && !lineEnd; // trailing white space is encoded
        const size_t w = literal || space ? 1 : 3;
        // A soft break keeps every line at <= 76 characters including the "="
        if (col + w > MIME_LINE - 1)
        {
            o.put("=\r\n", 3);
            col = 0;
        }
        if (literal || space)
        {
            if (c == '.' && col == 0)
            {
                o.put("=2E", 3); // after a soft break
                col += 3;
                continue;
            }
            o.ch((char)c);
            col++;
        }
        else
        {
            const char e[3] = {'=', H[c >> 4], H[c & 15]};
            o.put(e, 3);
            col += 3;
        }
    }
    o.crlf();
}

// Bytes of text outside printable ASCII (to choose QP or base64)
inline size_t nonAscii(const char *text, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
    {
        const unsigned char c = (unsigned char)text[i];
        k += (c >= 0x80 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t'));
    }
    return k;
}

// Length of the UTF-8 sequence starting with lead byte c (1 for a stray byte)
inline size_t utf8Len(unsigned char c)
{
    return c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
}

// The well-formed UTF-8 sequence at s (shortest form, no surrogates, at
// most U+10FFFF): its length 1..4 and the code point, 0 = not one (a
// stray / truncated / overlong byte). Never reads past a NUL: a NUL is no
// continuation byte, so the check stops there
inline size_t utf8Next(const char *s, uint32_t &cp)
{
    const unsigned char c = (unsigned char)s[0];
    if (c < 0x80)
    {
        cp = c;
        return 1;
    }
    size_t n;
    uint32_t v, min;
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
        return 0;
    }
    for (size_t i = 1; i < n; i++)
    {
        const unsigned char d = (unsigned char)s[i];
        if ((d & 0xC0) != 0x80)
        {
            return 0;
        }
        v = v << 6 | (d & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
    {
        return 0;
    }
    cp = v;
    return n;
}

// The longest prefix of text (<= max bytes) that ends at a character boundary
inline size_t utf8Cut(const char *text, size_t n, size_t max)
{
    if (n <= max)
    {
        return n;
    }
    size_t i = 0;
    while (i < n)
    {
        const size_t k = utf8Len((unsigned char)text[i]);
        if (i + k > max)
        {
            break;
        }
        i += k;
    }
    return i;
}

// A header value: as is when it is printable ASCII (and short), else RFC
// 2047 encoded words "=?UTF-8?B?...?=" of at most 75 characters each,
// folded with CRLF + space. name = "Subject" (for the first line's length)
inline void headerText(Out &o, const char *name, const char *value)
{
    o.put(name);
    o.put(": ");
    const size_t n = strlen(value);
    bool plain = n + strlen(name) + 2 <= 78;
    for (size_t i = 0; i < n && plain; i++)
    {
        const unsigned char c = (unsigned char)value[i];
        plain = c >= 0x20 && c < 0x7F;
    }
    // "=?" followed by anything could be read as an encoded word: encode it then
    plain = plain && !strstr(value, "=?");
    if (plain)
    {
        o.put(value, n);
        o.crlf();
        return;
    }
    // Each word: 12 characters of frame + base64 of <= 39 bytes (52) = 64
    // <= 75 (RFC 2047), and the first line "Subject: " + a word <= 78.
    // Words split at whole characters; a byte that is no well-formed
    // sequence counts alone (never a read past the NUL)
    size_t i = 0;
    bool first = true;
    while (i < n)
    {
        size_t k = 0;
        while (i + k < n)
        {
            uint32_t cp;
            size_t c = utf8Next(value + i + k, cp);
            if (c == 0 || i + k + c > n)
            {
                c = 1;
            }
            if (k + c > 39)
            {
                break;
            }
            k += c;
        }
        if (k == 0)
        {
            k = 1; // cannot happen with valid UTF-8 (a character is <= 4 bytes)
        }
        if (!first)
        {
            o.put("\r\n ", 3);
        }
        o.put("=?UTF-8?B?");
        base64(o, (const uint8_t *)value + i, k);
        o.put("?=");
        first = false;
        i += k;
    }
    o.crlf();
}

// Dot-stuffing (RFC 5321 4.5.2) of a message with CRLF lines, in place:
// a line that starts with "." gets another one. Returns the new length,
// 0 = it would not fit cap
inline size_t dotStuff(char *msg, size_t n, size_t cap)
{
    size_t extra = 0;
    for (size_t i = 0; i < n; i++)
    {
        if (msg[i] == '.' && (i == 0 || (i >= 2 && msg[i - 1] == '\n' && msg[i - 2] == '\r')))
        {
            extra++;
        }
    }
    if (n + extra + 1 > cap)
    {
        return 0;
    }
    size_t w = n + extra;
    msg[w] = '\0';
    for (size_t i = n; i-- > 0;)
    {
        msg[--w] = msg[i];
        if (msg[i] == '.' && (i == 0 || (i >= 2 && msg[i - 1] == '\n' && msg[i - 2] == '\r')))
        {
            msg[--w] = '.';
        }
    }
    return n + extra;
}
} // namespace Notify
