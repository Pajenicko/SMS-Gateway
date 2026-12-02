/**
 * SMS Gateway Pro
 *
 * Hmac - HMAC-SHA256 (RFC 2104) over Security/Sha256.h, streaming: the
 * webhook signature X-Signature = hex(HMAC-SHA256(secret, ts "." body))
 * (design 5.5) is computed over the timestamp, the dot and the body
 * without joining them in a buffer.
 *
 * Pure C++ over mbedtls, unit-tested natively with the RFC 4231 vectors
 * (test/test_notify_units).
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

namespace Notify
{
class HmacSha256
{
public:
    HmacSha256(const uint8_t *key, size_t keyLen)
    {
        uint8_t k[BLOCK] = {};
        if (keyLen > BLOCK)
        {
            Sha256 h;
            h.update(key, keyLen);
            ok_ = h.finish(k); // a longer key is hashed first (RFC 2104)
        }
        else if (keyLen)
        {
            memcpy(k, key, keyLen);
        }
        uint8_t pad[BLOCK];
        for (size_t i = 0; i < BLOCK; i++)
        {
            pad[i] = k[i] ^ 0x36;
            opad_[i] = k[i] ^ 0x5C;
        }
        inner_.update(pad, BLOCK);
        memset(k, 0, sizeof(k));
        memset(pad, 0, sizeof(pad));
    }
    ~HmacSha256() { memset(opad_, 0, sizeof(opad_)); }
    HmacSha256(const HmacSha256 &) = delete;
    HmacSha256 &operator=(const HmacSha256 &) = delete;

    void update(const void *data, size_t len) { inner_.update((const uint8_t *)data, len); }
    void update(const char *text) { update(text, strlen(text)); }

    // false: the hash engine failed (out must not be used)
    bool finish(uint8_t out[32])
    {
        uint8_t ih[32];
        bool ok = ok_ && inner_.finish(ih);
        Sha256 outer;
        outer.update(opad_, BLOCK);
        outer.update(ih, sizeof(ih));
        ok = outer.finish(out) && ok;
        memset(ih, 0, sizeof(ih));
        return ok;
    }

    // Lower-case hex (out: 65 B)
    bool finishHex(char out[65])
    {
        uint8_t d[32];
        const bool ok = finish(d);
        static const char H[] = "0123456789abcdef";
        for (size_t i = 0; i < 32; i++)
        {
            out[2 * i] = H[d[i] >> 4];
            out[2 * i + 1] = H[d[i] & 15];
        }
        out[64] = '\0';
        return ok;
    }

private:
    static constexpr size_t BLOCK = 64;
    Sha256 inner_;
    uint8_t opad_[BLOCK];
    bool ok_ = true;
};
} // namespace Notify
