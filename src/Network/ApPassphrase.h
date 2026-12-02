/**
 * SMS Gateway Pro
 *
 * ApPassphrase - the WPA2 passphrase of the recovery access point: 16
 * characters from an alphabet without look-alikes (no 0/o/1/l/i), drawn
 * from Security/SecureRandom (any uniform 32-bit source; rejection
 * sampling, so every character is equally likely). 31^16 ~ 2^79. Generated on the
 * device, kept in NVS, shown only to a logged-in admin on the System page.
 * Pure C++ (native tests: test/test_ap_passphrase).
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

namespace ApPassphrase
{
constexpr char ALPHABET[] = "abcdefghjkmnpqrstuvwxyz23456789";
constexpr size_t ALPHABET_SIZE = sizeof(ALPHABET) - 1; // 31
constexpr size_t LENGTH = 16;

// rng(uint32_t &v): a uniform 32-bit value, false = no randomness (then
// generate() fails and out is cleared). out: LENGTH characters + NUL
template <class Rng> bool generate(Rng rng, char out[LENGTH + 1])
{
    // The largest multiple of the alphabet size below 2^32: values at or
    // above it are drawn again (no modulo bias)
    const uint32_t limit = UINT32_MAX - (UINT32_MAX % ALPHABET_SIZE);
    for (size_t i = 0; i < LENGTH; i++)
    {
        uint32_t v;
        do
        {
            if (!rng(v))
            {
                memset(out, 0, LENGTH + 1);
                return false;
            }
        } while (v >= limit);
        out[i] = ALPHABET[v % ALPHABET_SIZE];
    }
    out[LENGTH] = '\0';
    return true;
}

// A stored value is used only when it has this exact form
inline bool valid(const char *s)
{
    if (!s || strlen(s) != LENGTH)
    {
        return false;
    }
    for (size_t i = 0; i < LENGTH; i++)
    {
        if (!memchr(ALPHABET, s[i], ALPHABET_SIZE))
        {
            return false;
        }
    }
    return true;
}
} // namespace ApPassphrase
