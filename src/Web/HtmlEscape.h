/**
 * SMS Gateway Pro
 *
 * Escaping of text placed into HTML and JSON output. Every value the web
 * interface shows goes through these (design 6.2: an incoming SMS is an
 * injection vector). Templates over the string type: Arduino String on the
 * gateway, std::string in the native tests (test/test_html_escape); both
 * take += of a char and of a const char *.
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

namespace HtmlEscape
{
// The bidirectional formatting controls (U+061C, U+200E/F, U+202A-E,
// U+2066-9): an SMS (or any other untrusted text) could reorder what the
// page shows around it (e.g. a number or a status that reads backwards).
// They are shown as a visible "[U+202E]" instead of being applied
inline bool bidiControl(uint32_t cp)
{
    return cp == 0x061C || cp == 0x200E || cp == 0x200F || (cp >= 0x202A && cp <= 0x202E) ||
           (cp >= 0x2066 && cp <= 0x2069);
}

// One code point of untrusted text as HTML (text content and quoted
// attribute values, single or double quotes). Control characters other
// than tab / newline (C0, DEL, C1) become spaces; surrogates and values
// above U+10FFFF become U+FFFD; bidi controls are shown (above)
template <class S> void appendCodePoint(S &out, uint32_t cp)
{
    switch (cp)
    {
    case '&':
        out += "&amp;";
        return;
    case '<':
        out += "&lt;";
        return;
    case '>':
        out += "&gt;";
        return;
    case '"':
        out += "&quot;";
        return;
    case '\'':
        out += "&#39;";
        return;
    default:
        break;
    }
    if ((cp < 0x20 && cp != '\t' && cp != '\n') || (cp >= 0x7F && cp < 0xA0))
    {
        out += ' ';
        return;
    }
    if (cp < 0x80)
    {
        out += (char)cp;
        return;
    }
    if (bidiControl(cp))
    {
        static const char H[] = "0123456789ABCDEF";
        out += "[U+";
        for (int sh = 12; sh >= 0; sh -= 4)
        {
            out += H[(cp >> sh) & 15];
        }
        out += ']';
        return;
    }
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
    {
        cp = 0xFFFD;
    }
    if (cp < 0x800)
    {
        out += (char)(0xC0 | (cp >> 6));
        out += (char)(0x80 | (cp & 0x3F));
    }
    else if (cp < 0x10000)
    {
        out += (char)(0xE0 | (cp >> 12));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    }
    else
    {
        out += (char)(0xF0 | (cp >> 18));
        out += (char)(0x80 | ((cp >> 12) & 0x3F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    }
}

// The next code point of a UTF-8 text (s advanced past it); a byte that
// does not start a well-formed sequence (stray continuation, overlong,
// surrogate, above U+10FFFF, cut short) is one U+FFFD and only that byte
// is consumed. *s must not be NUL
inline uint32_t nextUtf8(const char *&s)
{
    const unsigned char *p = (const unsigned char *)s;
    const unsigned char c = p[0];
    if (c < 0x80)
    {
        s++;
        return c;
    }
    int n;
    uint32_t cp, min;
    if (c >= 0xC2 && c <= 0xDF)
    {
        n = 1;
        cp = c & 0x1F;
        min = 0x80;
    }
    else if (c >= 0xE0 && c <= 0xEF)
    {
        n = 2;
        cp = c & 0x0F;
        min = 0x800;
    }
    else if (c >= 0xF0 && c <= 0xF4)
    {
        n = 3;
        cp = c & 0x07;
        min = 0x10000;
    }
    else
    {
        s++;
        return 0xFFFD;
    }
    for (int i = 1; i <= n; i++)
    {
        if ((p[i] & 0xC0) != 0x80) // also stops at the NUL
        {
            s++;
            return 0xFFFD;
        }
        cp = cp << 6 | (p[i] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
    {
        s++;
        return 0xFFFD;
    }
    s += n + 1;
    return cp;
}

// The length appendHtml(s) produces (a page's admission)
struct CountSink
{
    size_t n = 0;
    CountSink &operator+=(char) { n++; return *this; }
    CountSink &operator+=(const char *t)
    {
        while (*t++)
        {
            n++;
        }
        return *this;
    }
};
template <class S> void appendHtml(S &out, const char *s);
inline size_t escapedLength(const char *s)
{
    CountSink c;
    appendHtml(c, s);
    return c.n;
}

// Untrusted UTF-8 text as HTML (appendCodePoint for each character;
// malformed bytes as U+FFFD). NUL ends the text
template <class S> void appendHtml(S &out, const char *s)
{
    if (!s)
    {
        return;
    }
    while (*s)
    {
        appendCodePoint(out, nextUtf8(s));
    }
}

// The body of a JSON string (without the quotes): '"' and '\' escaped,
// control characters as \u00XX
template <class S> void appendJson(S &out, const char *s)
{
    if (!s)
    {
        return;
    }
    static const char DIGITS[] = "0123456789abcdef";
    for (; *s; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
        {
            out += '\\';
            out += (char)c;
        }
        else if (c < 0x20)
        {
            out += "\\u00";
            out += DIGITS[c >> 4];
            out += DIGITS[c & 15];
        }
        else
        {
            out += (char)c;
        }
    }
}

// A local path for a "next" / back link: one of the given pages, else "/"
// (never another host, never an action)
inline const char *safePage(const char *path, const char *const *pages, size_t count)
{
    for (size_t i = 0; path && i < count; i++)
    {
        const char *a = path, *b = pages[i];
        while (*a && *a == *b)
        {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0')
        {
            return pages[i];
        }
    }
    return "/";
}
} // namespace HtmlEscape
