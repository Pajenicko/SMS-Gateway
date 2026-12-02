/**
 * SMS Gateway Pro
 *
 * OtaRecord - what the firmware install remembers across restarts, one NVS
 * blob (namespace "smsgw", key "ota"; NVS writes an entry atomically):
 *
 * - running: how the running image was installed (slot, version, signature
 *   class, key) - set when this firmware validated it;
 * - pending: an image activated and not yet validated (a boot into another
 *   slot means the bootloader rolled it back);
 * - written: the slot of an image written and left waiting for the admin's
 *   confirmation (erased at the next start unless it runs / is the boot
 *   target, GatewayImage::leftImageErased);
 * - last: the last install result for the Firmware page.
 *
 * Fixed-size fields; the blob carries a magic, a layout version and a
 * CRC-32, and anything that does not check out decodes as an empty record.
 * Pure C++, unit-tested natively in test/test_ota_record.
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

namespace OtaRecord
{
constexpr uint32_t MAGIC = 0x4F54524Bu; // "OTRK"
constexpr uint16_t LAYOUT = 1;

struct Image
{
    uint8_t set = 0;
    uint8_t cls = 0;   // GatewayImage::Class (0 = not known)
    char part[17] = ""; // partition label
    char ver[16] = "";  // maj.min.pat ("" = not known)
    uint32_t key = 0;   // key id (Verified / NoKey)
};

struct Record
{
    Image running;
    Image pending;
    char written[17] = ""; // slot label of an image waiting for a confirmation
    char last[96] = "";    // last install result
};

constexpr size_t HEADER = 12; // magic, layout, size, crc
constexpr size_t IMAGE_BYTES = 2 + 17 + 16 + 4;
constexpr size_t BODY = 2 * IMAGE_BYTES + 17 + 96;
constexpr size_t SIZE = HEADER + BODY;

inline uint32_t crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++)
    {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
        {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

inline void copyText(char *dst, size_t cap, const char *src)
{
    if (!src)
    {
        src = "";
    }
    size_t n = strlen(src);
    if (n >= cap)
    {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

namespace detail
{
inline void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
inline uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
inline uint8_t *putText(uint8_t *p, const char *s, size_t cap)
{
    memset(p, 0, cap);
    copyText(reinterpret_cast<char *>(p), cap, s);
    return p + cap;
}
inline const uint8_t *getText(const uint8_t *p, char *s, size_t cap)
{
    memcpy(s, p, cap);
    s[cap - 1] = '\0';
    return p + cap;
}
inline uint8_t *putImage(uint8_t *p, const Image &i)
{
    *p++ = i.set ? 1 : 0;
    *p++ = i.cls;
    p = putText(p, i.part, sizeof(i.part));
    p = putText(p, i.ver, sizeof(i.ver));
    put32(p, i.key);
    return p + 4;
}
inline const uint8_t *getImage(const uint8_t *p, Image &i)
{
    i.set = *p++ ? 1 : 0;
    i.cls = *p++;
    p = getText(p, i.part, sizeof(i.part));
    p = getText(p, i.ver, sizeof(i.ver));
    i.key = get32(p);
    return p + 4;
}
} // namespace detail

// r -> out[SIZE]
inline void encode(const Record &r, uint8_t out[SIZE])
{
    uint8_t *p = out + HEADER;
    p = detail::putImage(p, r.running);
    p = detail::putImage(p, r.pending);
    p = detail::putText(p, r.written, sizeof(r.written));
    detail::putText(p, r.last, sizeof(r.last));
    detail::put32(out, MAGIC);
    out[4] = (uint8_t)LAYOUT;
    out[5] = (uint8_t)(LAYOUT >> 8);
    out[6] = (uint8_t)SIZE;
    out[7] = (uint8_t)(SIZE >> 8);
    detail::put32(out + 8, crc32(out + HEADER, BODY));
}

// false (out = empty record) unless the bytes are a record of this layout
inline bool decode(const uint8_t *in, size_t len, Record &out)
{
    out = Record();
    if (!in || len != SIZE || detail::get32(in) != MAGIC || (in[4] | in[5] << 8) != LAYOUT ||
        (size_t)(in[6] | in[7] << 8) != SIZE || detail::get32(in + 8) != crc32(in + HEADER, BODY))
    {
        return false;
    }
    Record r;
    const uint8_t *p = in + HEADER;
    p = detail::getImage(p, r.running);
    p = detail::getImage(p, r.pending);
    p = detail::getText(p, r.written, sizeof(r.written));
    detail::getText(p, r.last, sizeof(r.last));
    out = r;
    return true;
}
} // namespace OtaRecord
