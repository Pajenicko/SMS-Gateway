/**
 * SMS Gateway Pro
 *
 * CaptiveDnsReply - the answer of the captive portal DNS: every A query is
 * answered with the access point's address (TTL 30 s), other query types
 * get an empty NOERROR answer, anything that is not a single standard
 * query is dropped. Pure C++ (native tests: test/test_captive_dns); the
 * UDP side is Network/CaptiveDns.cpp.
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

namespace CaptiveDnsReply
{
constexpr size_t HEADER = 12;
constexpr size_t ANSWER = 16; // name pointer, type, class, TTL, length, address
constexpr uint32_t TTL_S = 30;

// The client is in the access point's /24 (a, ap: host order a.b.c.d = a << 24 ...)
inline bool inSubnet(uint32_t a, uint32_t ap)
{
    return (a & 0xFFFFFF00u) == (ap & 0xFFFFFF00u);
}

// q: the query (len bytes). out: the reply (cap >= len + ANSWER). ip: the
// answer (host order). Returns the reply length, 0 = drop the query
inline size_t build(const uint8_t *q, size_t len, uint32_t ip, uint8_t *out, size_t cap)
{
    if (!q || !out || len < HEADER + 5 || cap < len + ANSWER)
    {
        return 0;
    }
    const bool response = q[2] & 0x80;
    const uint8_t opcode = (q[2] >> 3) & 0x0F;
    const uint16_t qd = (uint16_t)(q[4] << 8 | q[5]);
    const uint16_t an = (uint16_t)(q[6] << 8 | q[7]);
    if (response || opcode != 0 || qd != 1 || an != 0)
    {
        return 0;
    }
    // The question name: labels up to the zero byte, no compression
    size_t p = HEADER;
    while (p < len && q[p] != 0)
    {
        if ((q[p] & 0xC0) != 0 || q[p] > 63)
        {
            return 0;
        }
        p += 1 + q[p];
    }
    if (p + 5 > len)
    {
        return 0;
    }
    const size_t questionEnd = p + 5; // zero byte, type, class
    const uint16_t type = (uint16_t)(q[p + 1] << 8 | q[p + 2]);
    const uint16_t cls = (uint16_t)(q[p + 3] << 8 | q[p + 4]);
    const bool answerA = (type == 1 || type == 255) && cls == 1;
    memcpy(out, q, questionEnd);
    out[2] = (uint8_t)(0x80 | (q[2] & 0x01)); // response, opcode 0, RD copied
    out[3] = 0x80;                            // RA, NOERROR
    out[6] = 0;
    out[7] = answerA ? 1 : 0;
    memset(out + 8, 0, 4); // no authority, no additional records
    if (!answerA)
    {
        return questionEnd;
    }
    uint8_t *a = out + questionEnd;
    const uint8_t answer[ANSWER] = {0xC0, 0x0C, 0, 1, 0, 1, (uint8_t)(TTL_S >> 24), (uint8_t)(TTL_S >> 16),
                                    (uint8_t)(TTL_S >> 8), (uint8_t)TTL_S, 0, 4, (uint8_t)(ip >> 24),
                                    (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip};
    memcpy(a, answer, ANSWER);
    return questionEnd + ANSWER;
}
} // namespace CaptiveDnsReply
