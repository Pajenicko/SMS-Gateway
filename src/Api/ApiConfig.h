/**
 * SMS Gateway Pro
 *
 * ApiConfig - what the API keeps on flash (design 5.1: keys and state in
 * LittleFS, not in NVS): the keys (Api/Keys.h) and the cost protection
 * settings (Api/Cost.h) in one small binary file "/api.bin" with a magic,
 * a version and a CRC-32 over everything. The web layer writes it
 * atomically (tmp + rename) under the flash permit from the loop task
 * (Web/ApiKeys.h); this file is the pure codec and the validation.
 * Unit-tested natively (test/test_api_units).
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

#include "../Store/Bytes.h"
#include "Cost.h"
#include "Keys.h"

namespace Api
{
struct Config
{
    Key keys[MAX_KEYS];
    CostSettings cost;
};

constexpr uint32_t CONFIG_MAGIC = 0x4B574753; // "SGWK"
constexpr uint8_t CONFIG_VERSION = 1;
constexpr size_t KEY_BYTES = 4 + 1 + (KEY_NAME_MAX + 1) + 4 + 4 + 4 + 4 + 32;
constexpr size_t CONFIG_BYTES = 4 + 1 + MAX_KEYS * KEY_BYTES + MAX_PREFIXES * (PREFIX_MAX + 1) +
                                MAX_EXCEPTIONS * (EXCEPTION_MAX + 1) + 4 + 4 + 4;

// A key name: 1..24 bytes of printable text (UTF-8 allowed; no control
// characters). Names are shown HTML-escaped
inline bool validName(const char *n)
{
    if (!n || !n[0] || strlen(n) > KEY_NAME_MAX)
    {
        return false;
    }
    for (const char *p = n; *p; p++)
    {
        const unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F)
        {
            return false;
        }
    }
    return true;
}

inline size_t encodeConfig(const Config &c, uint8_t *out, size_t cap)
{
    Store::Put w(out, cap);
    w.u32(CONFIG_MAGIC);
    w.u8(CONFIG_VERSION);
    for (const Key &k : c.keys)
    {
        w.u32(k.uid);
        w.u8(k.scopes);
        w.bytes(k.name, sizeof(k.name));
        w.u32(k.createdAt);
        w.u32(k.lastUsed);
        w.u32(k.hourLimit);
        w.u32(k.dayLimit);
        w.bytes(k.hash, sizeof(k.hash));
    }
    for (const auto &p : c.cost.prefixes)
    {
        w.bytes(p, sizeof(p));
    }
    for (const auto &e : c.cost.exceptions)
    {
        w.bytes(e, sizeof(e));
    }
    w.u32(c.cost.globalHour);
    w.u32(c.cost.globalDay);
    const size_t n = w.size();
    w.u32(Store::crc32(out, n));
    return w.ok() ? w.size() : 0;
}

// The settings checked field by field (a damaged file is not trusted at
// all: decode refuses it and the caller keeps the defaults: no keys -
// nobody gets in, the safe direction)
inline bool validConfig(const Config &c)
{
    for (size_t i = 0; i < MAX_KEYS; i++)
    {
        const Key &k = c.keys[i];
        if (!k.used())
        {
            continue;
        }
        if (k.name[KEY_NAME_MAX] != '\0' || !validName(k.name) || (k.scopes & ~SCOPE_ALL) || !k.scopes)
        {
            return false;
        }
        for (size_t j = 0; j < i; j++)
        {
            if (c.keys[j].used() && c.keys[j].uid == k.uid)
            {
                return false;
            }
        }
    }
    for (const auto &p : c.cost.prefixes)
    {
        if (p[PREFIX_MAX] != '\0' || (p[0] && !validPrefix(p, PREFIX_MAX)))
        {
            return false;
        }
    }
    for (const auto &e : c.cost.exceptions)
    {
        if (e[EXCEPTION_MAX] != '\0' || (e[0] && !validPrefix(e, EXCEPTION_MAX)))
        {
            return false;
        }
    }
    return true;
}

inline bool decodeConfig(const uint8_t *in, size_t len, Config &c)
{
    if (len != CONFIG_BYTES || Store::crc32(in, len - 4) != Store::le32(in + len - 4))
    {
        return false;
    }
    Store::Get g(in, len - 4);
    Config t;
    if (g.u32() != CONFIG_MAGIC || g.u8() != CONFIG_VERSION)
    {
        return false;
    }
    for (Key &k : t.keys)
    {
        k.uid = g.u32();
        k.scopes = g.u8();
        const uint8_t *n = g.bytes(sizeof(k.name));
        if (n)
        {
            memcpy(k.name, n, sizeof(k.name));
        }
        k.createdAt = g.u32();
        k.lastUsed = g.u32();
        k.hourLimit = g.u32();
        k.dayLimit = g.u32();
        const uint8_t *h = g.bytes(sizeof(k.hash));
        if (h)
        {
            memcpy(k.hash, h, sizeof(k.hash));
        }
    }
    for (auto &p : t.cost.prefixes)
    {
        const uint8_t *b = g.bytes(sizeof(p));
        if (b)
        {
            memcpy(p, b, sizeof(p));
        }
    }
    for (auto &e : t.cost.exceptions)
    {
        const uint8_t *b = g.bytes(sizeof(e));
        if (b)
        {
            memcpy(e, b, sizeof(e));
        }
    }
    t.cost.globalHour = g.u32();
    t.cost.globalDay = g.u32();
    if (!g.ok() || g.left() != 0 || !validConfig(t))
    {
        return false;
    }
    c = t;
    return true;
}

// "+420, +421" -> the list (separators: comma, space, semicolon). false =
// an entry that is not "+digits" of at most maxLen, or more than slots
template <size_t SLOTS, size_t W>
inline bool parseList(const char *text, char (&out)[SLOTS][W], size_t maxLen, const char *&bad)
{
    char t[SLOTS][W] = {};
    size_t n = 0;
    bad = nullptr;
    const char *p = text ? text : "";
    while (*p)
    {
        while (*p == ',' || *p == ' ' || *p == ';' || *p == '\t' || *p == '\r' || *p == '\n')
        {
            p++;
        }
        if (!*p)
        {
            break;
        }
        const char *s = p;
        while (*p && *p != ',' && *p != ' ' && *p != ';' && *p != '\t' && *p != '\r' && *p != '\n')
        {
            p++;
        }
        const size_t k = (size_t)(p - s);
        if (n >= SLOTS || k > maxLen || k >= W)
        {
            bad = s;
            return false;
        }
        char e[W];
        memcpy(e, s, k);
        e[k] = '\0';
        if (!validPrefix(e, maxLen))
        {
            bad = s;
            return false;
        }
        bool dup = false;
        for (size_t i = 0; i < n; i++)
        {
            dup = dup || strcmp(t[i], e) == 0;
        }
        if (!dup)
        {
            memcpy(t[n++], e, k + 1);
        }
    }
    memcpy(out, t, sizeof(t));
    return true;
}

// The list as "a, b, c"
template <size_t SLOTS, size_t W> inline void listText(const char (&in)[SLOTS][W], char *out, size_t cap)
{
    size_t n = 0;
    if (cap)
    {
        out[0] = '\0';
    }
    for (size_t i = 0; i < SLOTS; i++)
    {
        if (!in[i][0])
        {
            continue;
        }
        const size_t k = strlen(in[i]);
        if (n + k + 3 > cap)
        {
            break;
        }
        if (n)
        {
            out[n++] = ',';
            out[n++] = ' ';
        }
        memcpy(out + n, in[i], k);
        n += k;
        out[n] = '\0';
    }
}
} // namespace Api
