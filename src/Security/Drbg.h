/**
 * SMS Gateway Pro
 *
 * Drbg - the generator every secret of the gateway is drawn from: mbedtls
 * CTR-DRBG (AES-256) seeded once from given entropy plus a personalization
 * string, never reseeding from an entropy source on its own (the hardware
 * collection is Security/SecureRandom.cpp); fresh input can be mixed in
 * with mix(). Not thread-safe by itself (SecureRandom holds the lock).
 * Pure C++ over mbedtls (native tests: test/test_drbg).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <mbedtls/ctr_drbg.h>

class Drbg
{
public:
    // Seeding needs at least this much entropy (CTR-DRBG reads 48 B of
    // entropy and a 24 B nonce)
    static constexpr size_t MIN_ENTROPY = 72;

    Drbg() { mbedtls_ctr_drbg_init(&ctx_); }
    ~Drbg() { mbedtls_ctr_drbg_free(&ctx_); }
    Drbg(const Drbg &) = delete;
    Drbg &operator=(const Drbg &) = delete;

    // entropy: at least MIN_ENTROPY bytes (copied, the caller wipes its
    // copy). false = too little entropy or mbedtls failed (stays unseeded)
    bool seed(const uint8_t *entropy, size_t len, const uint8_t *pers, size_t persLen)
    {
        if (seeded_ || !entropy || len < MIN_ENTROPY || len > sizeof(pool_))
        {
            return false;
        }
        memcpy(pool_, entropy, len);
        poolLen_ = len;
        poolUsed_ = 0;
        const bool ok = mbedtls_ctr_drbg_seed(&ctx_, takeEntropy, this, pers, persLen) == 0;
        memset(pool_, 0, sizeof(pool_));
        poolLen_ = 0;
        if (ok)
        {
            // Never an automatic reseed: there is no entropy callback after
            // the seed (fresh input comes through mix())
            mbedtls_ctr_drbg_set_reseed_interval(&ctx_, INT_MAX);
            seeded_ = true;
        }
        return ok;
    }

    bool seeded() const { return seeded_; }

    // false (out unchanged) before a successful seed or on an mbedtls error
    bool fill(uint8_t *out, size_t len)
    {
        if (!seeded_ || (len && !out))
        {
            return false;
        }
        while (len > 0)
        {
            const size_t n = len < MBEDTLS_CTR_DRBG_MAX_REQUEST ? len : MBEDTLS_CTR_DRBG_MAX_REQUEST;
            if (mbedtls_ctr_drbg_random(&ctx_, out, n) != 0)
            {
                return false;
            }
            out += n;
            len -= n;
        }
        return true;
    }

    // Fresh input (e.g. the hardware RNG while the WiFi radio runs) mixed
    // into the state; never weakens it
    bool mix(const uint8_t *data, size_t len)
    {
        return seeded_ && data && len <= MBEDTLS_CTR_DRBG_MAX_SEED_INPUT &&
               mbedtls_ctr_drbg_update(&ctx_, data, len) == 0;
    }

private:
    mbedtls_ctr_drbg_context ctx_;
    uint8_t pool_[128] = {};
    size_t poolLen_ = 0;
    size_t poolUsed_ = 0;
    bool seeded_ = false;

    // mbedtls asks for entropy only during seed(); fails once the pool is used up
    static int takeEntropy(void *self, unsigned char *out, size_t len)
    {
        Drbg *d = static_cast<Drbg *>(self);
        if (d->poolUsed_ + len > d->poolLen_)
        {
            return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
        }
        memcpy(out, d->pool_ + d->poolUsed_, len);
        d->poolUsed_ += len;
        return 0;
    }
};
