/**
 * SMS Gateway Pro
 *
 * Bytes - little-endian field writer / reader over fixed buffers and the
 * CRC-32 (IEEE 802.3, reflected, as zlib) of every stored record. Pure
 * C++, unit-tested natively (test/test_store_units).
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

namespace Store
{
// CRC-32 with a 16-entry table (nibble at a time: 64 B of table instead of
// 1 kB; the records are short and the flash is slower than this anyway)
inline uint32_t crc32(const void *data, size_t n, uint32_t crc = 0)
{
    static const uint32_t T[16] = {0x00000000, 0x1DB71064, 0x3B6E20C8, 0x26D930AC, 0x76DC4190, 0x6B6B51F4,
                                   0x4DB26158, 0x5005713C, 0xEDB88320, 0xF00F9344, 0xD6D6A3E8, 0xCB61B38C,
                                   0x9B64C2B0, 0x86D3D2D4, 0xA00AE278, 0xBDBDF21C};
    const uint8_t *p = (const uint8_t *)data;
    crc = ~crc;
    for (size_t i = 0; i < n; i++)
    {
        crc ^= p[i];
        crc = (crc >> 4) ^ T[crc & 0x0F];
        crc = (crc >> 4) ^ T[crc & 0x0F];
    }
    return ~crc;
}

// Writer: fields appended; ok() false once anything did not fit
class Put
{
public:
    Put(uint8_t *buf, size_t cap) : b(buf), c(cap) {}
    void u8(uint8_t v)
    {
        if (room(1))
        {
            b[n++] = v;
        }
    }
    void u16(uint16_t v)
    {
        u8((uint8_t)v);
        u8((uint8_t)(v >> 8));
    }
    void u32(uint32_t v)
    {
        u16((uint16_t)v);
        u16((uint16_t)(v >> 16));
    }
    void u64(uint64_t v)
    {
        u32((uint32_t)v);
        u32((uint32_t)(v >> 32));
    }
    void bytes(const void *p, size_t len)
    {
        if (room(len))
        {
            if (len)
            {
                memcpy(b + n, p, len);
            }
            n += len;
        }
    }
    // A short string: length octet + bytes (at most 255)
    void str(const char *s, size_t max)
    {
        size_t len = s ? strnlen(s, max) : 0;
        u8((uint8_t)len);
        bytes(s, len);
    }
    // Patches a u32 written earlier at offset at
    void patch32(size_t at, uint32_t v)
    {
        if (at + 4 <= n)
        {
            b[at] = (uint8_t)v;
            b[at + 1] = (uint8_t)(v >> 8);
            b[at + 2] = (uint8_t)(v >> 16);
            b[at + 3] = (uint8_t)(v >> 24);
        }
    }
    void patch16(size_t at, uint16_t v)
    {
        if (at + 2 <= n)
        {
            b[at] = (uint8_t)v;
            b[at + 1] = (uint8_t)(v >> 8);
        }
    }
    size_t size() const { return n; }
    bool ok() const { return good; }
    uint8_t *data() { return b; }

private:
    bool room(size_t len)
    {
        if (!good || len > c - n)
        {
            good = false;
            return false;
        }
        return true;
    }
    uint8_t *b;
    size_t c;
    size_t n = 0;
    bool good = true;
};

// Reader: ok() false once a field ran past the end (then values are 0)
class Get
{
public:
    Get(const uint8_t *buf, size_t len) : b(buf), l(len) {}
    uint8_t u8()
    {
        if (!room(1))
        {
            return 0;
        }
        return b[n++];
    }
    uint16_t u16()
    {
        const uint16_t lo = u8();
        return (uint16_t)(lo | (uint16_t)u8() << 8);
    }
    uint32_t u32()
    {
        const uint32_t lo = u16();
        return lo | (uint32_t)u16() << 16;
    }
    uint64_t u64()
    {
        const uint64_t lo = u32();
        return lo | (uint64_t)u32() << 32;
    }
    const uint8_t *bytes(size_t len)
    {
        if (!room(len))
        {
            return nullptr;
        }
        const uint8_t *p = b + n;
        n += len;
        return p;
    }
    // A short string into out (cap incl. NUL); false = did not fit / ran past the end
    bool str(char *out, size_t cap)
    {
        const uint8_t len = u8();
        const uint8_t *p = bytes(len);
        if (!p || len >= cap)
        {
            if (cap)
            {
                out[0] = '\0';
            }
            good = false;
            return false;
        }
        memcpy(out, p, len);
        out[len] = '\0';
        return true;
    }
    size_t pos() const { return n; }
    size_t left() const { return l - n; }
    bool ok() const { return good; }

private:
    bool room(size_t len)
    {
        if (!good || len > l - n)
        {
            good = false;
            return false;
        }
        return true;
    }
    const uint8_t *b;
    size_t l;
    size_t n = 0;
    bool good = true;
};

inline uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
inline uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}
inline void putLe32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
inline void putLe16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
} // namespace Store
