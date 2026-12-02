/**
 * SMS Gateway Pro
 *
 * PasswordCheck - the outcome of checking a password against the stored
 * PBKDF2 hash (Web/WebAuth), pure C++ (native tests: test/test_login_throttle).
 * A hash that could not run (mbedTLS refused its memory: the heap was low)
 * is neither a match nor a wrong password: the login answers "low memory"
 * and the throttle does not count it.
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

enum class PasswordCheck
{
    Match,
    Mismatch,
    Unavailable // the hash could not run: try again later, not a failed attempt
};

// stored / computed: the stored hash string and the hash of the given
// password with its salt; hashed = false: the hash did not run. Compared in
// constant time
inline PasswordCheck comparePasswordHash(const char *stored, size_t storedLen, const char *computed,
                                         size_t computedLen, bool hashed)
{
    if (!hashed)
    {
        return PasswordCheck::Unavailable;
    }
    if (computedLen != storedLen)
    {
        return PasswordCheck::Mismatch;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < storedLen; i++)
    {
        diff |= (uint8_t)(computed[i] ^ stored[i]);
    }
    return diff == 0 ? PasswordCheck::Match : PasswordCheck::Mismatch;
}

// Only a wrong password counts towards the login throttle
inline bool countsAsFailure(PasswordCheck c)
{
    return c == PasswordCheck::Mismatch;
}
