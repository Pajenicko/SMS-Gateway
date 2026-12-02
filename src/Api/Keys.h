/**
 * SMS Gateway Pro
 *
 * Keys - the API keys (design 5.1): at most MAX_KEYS, each with scopes
 * send / read / admin (admin implies the others), a name, its creation
 * time, last_used (RAM; written to flash at most hourly) and optional
 * hourly / daily sending limits of its own (design 6.3).
 *
 * - A token is "sgw_" + 32 lowercase hex digits = 128 random bits from
 *   SecureRandom (the CTR-DRBG, design 6.1). It is shown once, at
 *   creation; only its SHA-256 is stored.
 * - Verification hashes the presented token and compares the hash with
 *   every slot in constant time (no early exit, the same work for a hit,
 *   a miss and a malformed token).
 * - uid: a random 32-bit id of the key, never reused; the idempotency key
 *   hash includes it (design 5.3: per API key), so a new key in a revoked
 *   key's slot never sees the old key's idempotency entries.
 * - key_id in the API (and in the stored messages) is the slot number
 *   0..3; a slot is reused after a revocation.
 *
 * Pure C++, unit-tested natively (test/test_api_units).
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
constexpr size_t MAX_KEYS = 4;      // design 5.1 (= Store::Cost::KEYS)
constexpr size_t KEY_NAME_MAX = 24; // bytes of UTF-8
constexpr size_t TOKEN_RANDOM = 16; // 128 bit
constexpr char TOKEN_PREFIX[] = "sgw_";
constexpr size_t TOKEN_PREFIX_LEN = 4;
constexpr size_t TOKEN_LEN = TOKEN_PREFIX_LEN + 2 * TOKEN_RANDOM; // 36

enum Scope : uint8_t
{
    SCOPE_SEND = 0x01,
    SCOPE_READ = 0x02,
    SCOPE_ADMIN = 0x04,
    SCOPE_ALL = 0x07,
};

// admin implies send and read
inline bool allows(uint8_t scopes, uint8_t need)
{
    return need == 0 || (scopes & SCOPE_ADMIN) || (scopes & need) == need;
}

// "send,read" etc. into out
inline void scopeText(uint8_t s, char *out, size_t cap)
{
    if (!cap)
    {
        return;
    }
    out[0] = '\0';
    const char *names[] = {"send", "read", "admin"};
    size_t n = 0;
    for (int i = 0; i < 3; i++)
    {
        if (s & (1 << i))
        {
            const size_t k = strlen(names[i]) + (n ? 1 : 0);
            if (n + k + 1 > cap)
            {
                break;
            }
            if (n)
            {
                out[n++] = ',';
            }
            memcpy(out + n, names[i], strlen(names[i]));
            n += strlen(names[i]);
            out[n] = '\0';
        }
    }
}

struct Key
{
    uint32_t uid = 0; // 0 = free slot
    uint8_t scopes = 0;
    char name[KEY_NAME_MAX + 1] = "";
    uint32_t createdAt = 0;   // epoch (0 = no clock then)
    uint32_t lastUsed = 0;    // epoch (0 = never / no clock)
    uint32_t hourLimit = 0;   // parts per hour (0 = only the global limit)
    uint32_t dayLimit = 0;    // parts per day (0 = only the global limit)
    uint8_t hash[32] = {};    // SHA-256 of the token text
    bool used() const { return uid != 0; }
};

// The token text of 16 random bytes ("sgw_" + 32 hex, NUL-terminated)
inline void tokenText(const uint8_t raw[TOKEN_RANDOM], char out[TOKEN_LEN + 1])
{
    static const char H[] = "0123456789abcdef";
    memcpy(out, TOKEN_PREFIX, TOKEN_PREFIX_LEN);
    for (size_t i = 0; i < TOKEN_RANDOM; i++)
    {
        out[TOKEN_PREFIX_LEN + 2 * i] = H[raw[i] >> 4];
        out[TOKEN_PREFIX_LEN + 2 * i + 1] = H[raw[i] & 15];
    }
    out[TOKEN_LEN] = '\0';
}

// SHA-256 of a presented token (any bytes; the format is not checked here)
inline bool tokenHash(const char *token, size_t len, uint8_t out[32])
{
    Sha256 h;
    h.update((const uint8_t *)token, len);
    return h.finish(out);
}

inline bool ctEqual(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++)
    {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return d == 0;
}

// The slot whose stored hash equals the presented token's, -1 = none.
// Every slot is compared (constant time over the table); free slots never
// match. A token of the wrong length or form is hashed and compared all
// the same (no timing difference between "malformed" and "unknown")
template <size_t N> inline int verifyToken(const Key (&keys)[N], const char *token, size_t len)
{
    uint8_t h[32];
    if (!tokenHash(token ? token : "", token ? len : 0, h))
    {
        return -1;
    }
    const bool formOk = len == TOKEN_LEN && token && memcmp(token, TOKEN_PREFIX, TOKEN_PREFIX_LEN) == 0;
    int found = -1;
    for (size_t i = 0; i < N; i++)
    {
        const bool eq = ctEqual(h, keys[i].hash, 32);
        const bool hit = eq && keys[i].used() && formOk;
        // branch-free select of the first hit
        const int mask = -(int)(hit && found < 0);
        found = (found & ~mask) | ((int)i & mask);
    }
    return found;
}

// The Authorization header value: "Bearer <token>" (scheme case-insensitive,
// one or more spaces). token / len point into value; false = no bearer token
inline bool bearerToken(const char *value, const char *&token, size_t &len)
{
    token = nullptr;
    len = 0;
    if (!value)
    {
        return false;
    }
    static const char B[] = "bearer";
    for (size_t i = 0; i < 6; i++)
    {
        const char c = value[i];
        if (!c || (char)(c | 0x20) != B[i])
        {
            return false;
        }
    }
    const char *p = value + 6;
    if (*p != ' ')
    {
        return false;
    }
    while (*p == ' ')
    {
        p++;
    }
    size_t n = strlen(p);
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t'))
    {
        n--;
    }
    if (!n)
    {
        return false;
    }
    token = p;
    len = n;
    return true;
}
} // namespace Api
