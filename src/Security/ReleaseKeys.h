/**
 * SMS Gateway Pro
 *
 * ReleaseKeys - the public keys (ECDSA P-256) that release images of this
 * firmware are signed with. Two slots, the current key and the next one, so
 * a key can be rotated without a flag day: new firmware carries both, later
 * releases are signed with the next key.
 *
 * keyId = the first 4 bytes of SHA-256 over the 65-byte uncompressed point
 * (04 || X || Y), read big-endian (printed as 8 hex digits it is the hash
 * prefix). test/test_sigverify checks every filled slot against its point.
 *
 * Slot 0 holds this firmware's release key (key id 4eba3cf7; it is NOT the
 * expLORA release key). The key pair is created by the maintainers only
 * (tools/release/sms_keygen.py; the private key stays on the signing
 * machine, never in a repository); the tool prints the slot to paste here.
 * An image signed with any other key verifies as SigVerify::Result::NoKey,
 * which callers treat as "unsigned - not verified", never as verified. Test
 * keys live under test/ only; a bench build may add a throwaway key
 * (Update/GatewayOta.cpp, SMSGW_BENCH_KEY), never committed.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace ReleaseKeys
{
constexpr size_t POINT_SIZE = 65; // 0x04 || X (32 B) || Y (32 B)

struct Key
{
    uint32_t keyId; // 0 = empty slot (never matches)
    uint8_t point[POINT_SIZE];
};

constexpr size_t SLOTS = 2;

// [0] current release key, [1] next key (rotation; empty until a key
// rotation is prepared)
constexpr Key KEYS[SLOTS] = {
    // release key, key id 4eba3cf7
    {0x4EBA3CF7u,
        {
         0x04, 0xD1, 0x9B, 0x3A, 0x61, 0xF7, 0xB5, 0xB5, 0x7B, 0x50, 0xA3, 0x7F, 0x0D,
         0xD1, 0x8A, 0xF0, 0x92, 0x00, 0x6D, 0x5C, 0xB6, 0x9B, 0x22, 0x17, 0xDC, 0xD0,
         0xC1, 0x2F, 0x10, 0xBB, 0xB5, 0x3E, 0x3A, 0xEE, 0x6B, 0x7D, 0x9B, 0x06, 0x90,
         0x2E, 0x6C, 0xD5, 0x3C, 0x61, 0x02, 0x51, 0xE0, 0x0B, 0x2D, 0x6D, 0x1C, 0x5D,
         0xE2, 0x68, 0x53, 0x5A, 0xEE, 0xDE, 0xC4, 0x9A, 0xE6, 0x54, 0x5C, 0x4F, 0x02,
        }},
    {0, {}},
};
} // namespace ReleaseKeys
