/**
 * SMS Gateway Pro
 *
 * Records - the binary layouts of the message store (design 4). Pure C++,
 * unit-tested natively (test/test_store_units). All integers little
 * endian.
 *
 * Archive record (in/ and out/ segments, design 4.2):
 *   magic u16 0x5352 | len u16 (body) | seq u32 | crc u32 (CRC-32 of len,
 *   seq and the body) | body | zero padding to a multiple of 4
 *   A record whose header or CRC does not check ends the valid part of a
 *   segment (a torn tail is dropped at mount).
 *
 * In body (snapshot of a received message, design 3.4): kind u8 | flags
 *   u8 | origin u8 (modem storage) | parts u8 | id u32 | receivedAt u32
 *   (wall clock, 0 = none) | per part: length u8 + the raw TPDU (no SMSC).
 *   Kinds: MESSAGE, INCOMPLETE (timeout / full reasm / a piece of a
 *   message longer than MAX_IN_PARTS), REPORT (a status report, kept for
 *   audit and the dedup window; no inbox id), PART (a reasm/ file).
 *
 * Out body (ob/<id> and the out/ snapshot, design 4.1 / 4.2): kind u8 |
 *   flags u8 | parts u8 | encoding u8 | id u32 | createdAt u32 |
 *   archivedAt u32 | ttlMin u16 | validityMin u16 | keyId u8 | concatRef
 *   u8 | lastError u16 | idemKey u32 | idemBody u32 | to (len u8 + text) |
 *   ref (len u8 + text) | per part a fixed head (state u8, mr u8, sentAt
 *   u32, report u8, tpduLen u8) + the TPDU: exactly the bytes sent again
 *   on a retry. ob/<id> is written once (states queued); the snapshot is
 *   the same body with the final part heads patched in place.
 *
 * Small file (ob/<id>, reasm/<hash>, meta, acks): magic u32 | len u32 |
 *   crc u32 (of the body) | body. Written whole in one call (create) or
 *   as tmp + rename.
 *
 * Sidecar entry (out/<seg>.st, design 4.2): id u32 | report byte per part
 *   (10) | locator u16 (record offset / 4 in the segment, 14 bits; 2 flag
 *   bits). Fixed 16 B, indexed by the snapshot's ordinal in the segment.
 *
 * State log record (state.log, design 4.1): len u8 (payload) | type u8 |
 *   seq u32 | payload | crc u32 (of everything before it).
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

#include "Bytes.h"
#include "Outbox.h"

namespace Store
{
constexpr size_t MAX_RECORD = 2048;  // archive record incl. header (10 x 177 B TPDUs fit)
constexpr size_t MAX_IN_PARTS = 10;  // parts in one in/ snapshot
constexpr size_t REC_HEADER = 12;
constexpr uint16_t REC_MAGIC = 0x5352;
constexpr size_t TO_MAX = 20;  // "+" and 15 digits (+ margin)
constexpr size_t REF_MAX = 64; // client reference (design 5.2)

inline size_t padded(size_t n)
{
    return (n + 3) & ~(size_t)3;
}

// --- archive record framing -------------------------------------------------------------------

// Frames body (already at out + REC_HEADER) in place: writes the header
// and the padding; returns the record size (0 = too large)
inline size_t frameRecord(uint8_t *out, size_t cap, size_t bodyLen, uint32_t seq)
{
    const size_t total = padded(REC_HEADER + bodyLen);
    if (bodyLen > 0xFFFF || total > cap)
    {
        return 0;
    }
    putLe16(out, REC_MAGIC);
    putLe16(out + 2, (uint16_t)bodyLen);
    putLe32(out + 4, seq);
    uint32_t c = crc32(out + 2, 6);
    c = crc32(out + REC_HEADER, bodyLen, c);
    putLe32(out + 8, c);
    memset(out + REC_HEADER + bodyLen, 0, total - REC_HEADER - bodyLen);
    return total;
}

struct RecHeader
{
    uint16_t len = 0;
    uint32_t seq = 0;
    uint32_t crc = 0;
    size_t total() const { return padded(REC_HEADER + len); }
};

inline bool parseRecHeader(const uint8_t *h, RecHeader &r)
{
    if (le16(h) != REC_MAGIC)
    {
        return false;
    }
    r.len = le16(h + 2);
    r.seq = le32(h + 4);
    r.crc = le32(h + 8);
    return r.total() <= MAX_RECORD && r.len > 0;
}

inline bool checkRecord(const uint8_t *h, const uint8_t *body, const RecHeader &r)
{
    uint32_t c = crc32(h + 2, 6);
    c = crc32(body, r.len, c);
    return c == r.crc;
}

// --- in body ---------------------------------------------------------------------------------

enum class InKind : uint8_t
{
    Message = 1,
    Incomplete = 2,
    Report = 3,
    Part = 4,
};

struct InView
{
    InKind kind = InKind::Message;
    uint8_t flags = 0; // bit 0: receivedAt from a valid clock
    uint8_t origin = 0;
    uint8_t parts = 0;
    uint32_t id = 0;
    uint32_t receivedAt = 0;
    const uint8_t *tpdu[MAX_IN_PARTS] = {};
    uint8_t len[MAX_IN_PARTS] = {};
};

constexpr size_t IN_HEAD = 12;

inline bool parseIn(const uint8_t *b, size_t n, InView &v)
{
    Get g(b, n);
    v.kind = (InKind)g.u8();
    v.flags = g.u8();
    v.origin = g.u8();
    v.parts = g.u8();
    v.id = g.u32();
    v.receivedAt = g.u32();
    if (!g.ok() || v.parts == 0 || v.parts > MAX_IN_PARTS || v.kind < InKind::Message || v.kind > InKind::Part)
    {
        return false;
    }
    for (size_t i = 0; i < v.parts; i++)
    {
        v.len[i] = g.u8();
        v.tpdu[i] = g.bytes(v.len[i]);
        if (!v.tpdu[i] || v.len[i] == 0)
        {
            return false;
        }
    }
    return g.ok();
}

// Head of an in body; parts follow with addInPart. Returns the size so far
inline size_t putInHead(uint8_t *b, InKind kind, uint8_t flags, uint8_t origin, uint8_t parts, uint32_t id,
                        uint32_t receivedAt)
{
    b[0] = (uint8_t)kind;
    b[1] = flags;
    b[2] = origin;
    b[3] = parts;
    putLe32(b + 4, id);
    putLe32(b + 8, receivedAt);
    return IN_HEAD;
}

inline size_t addInPart(uint8_t *b, size_t at, size_t cap, const uint8_t *tpdu, size_t len)
{
    if (len == 0 || len > 255 || at + 1 + len > cap)
    {
        return 0;
    }
    b[at] = (uint8_t)len;
    memcpy(b + at + 1, tpdu, len);
    return at + 1 + len;
}

// --- out body --------------------------------------------------------------------------------

struct OutPartHead
{
    uint8_t st = 0;     // Part | attempts << 4
    uint8_t mr = 0;
    uint32_t sentAt = 0;
    uint8_t report = Report::NONE;
    uint8_t tpduLen = 0;
};
constexpr size_t OUT_PART_HEAD = 8;

struct OutView
{
    uint8_t flags = 0;
    uint8_t parts = 0;
    uint8_t encoding = 0;
    uint32_t id = 0;
    uint32_t createdAt = 0;
    uint32_t archivedAt = 0;
    uint16_t ttlMin = 0, validityMin = 0;
    uint8_t keyId = 0, concatRef = 0;
    uint16_t lastError = 0;
    uint32_t idemKey = 0, idemBody = 0;
    char to[TO_MAX + 1] = "";
    char ref[REF_MAX + 1] = "";
    size_t partAt[MAX_PARTS] = {}; // offset of each part head in the body
    OutPartHead head[MAX_PARTS];
    const uint8_t *tpdu[MAX_PARTS] = {};
};

inline bool parseOut(const uint8_t *b, size_t n, OutView &v)
{
    Get g(b, n);
    if (g.u8() != 1)
    {
        return false;
    }
    v.flags = g.u8();
    v.parts = g.u8();
    v.encoding = g.u8();
    v.id = g.u32();
    v.createdAt = g.u32();
    v.archivedAt = g.u32();
    v.ttlMin = g.u16();
    v.validityMin = g.u16();
    v.keyId = g.u8();
    v.concatRef = g.u8();
    v.lastError = g.u16();
    v.idemKey = g.u32();
    v.idemBody = g.u32();
    if (!g.ok() || !g.str(v.to, sizeof(v.to)) || !g.str(v.ref, sizeof(v.ref)) || v.parts == 0 || v.parts > MAX_PARTS)
    {
        return false;
    }
    for (size_t i = 0; i < v.parts; i++)
    {
        v.partAt[i] = g.pos();
        OutPartHead &h = v.head[i];
        h.st = g.u8();
        h.mr = g.u8();
        h.sentAt = g.u32();
        h.report = g.u8();
        h.tpduLen = g.u8();
        v.tpdu[i] = g.bytes(h.tpduLen);
        if (!v.tpdu[i])
        {
            return false;
        }
    }
    return g.ok();
}

struct OutNew
{
    uint8_t flags = 0;
    uint8_t encoding = 0;
    uint32_t id = 0;
    uint32_t createdAt = 0;
    uint16_t ttlMin = 60, validityMin = 24 * 60;
    uint8_t keyId = 0xFF, concatRef = 0;
    uint32_t idemKey = 0, idemBody = 0;
    const char *to = "";
    const char *ref = "";
    uint8_t parts = 0;
    const uint8_t *tpdu[MAX_PARTS] = {};
    uint8_t len[MAX_PARTS] = {};
};

// The ob/<id> body; returns its size (0 = did not fit)
inline size_t putOut(uint8_t *b, size_t cap, const OutNew &m)
{
    Put p(b, cap);
    p.u8(1);
    p.u8(m.flags);
    p.u8(m.parts);
    p.u8(m.encoding);
    p.u32(m.id);
    p.u32(m.createdAt);
    p.u32(0);
    p.u16(m.ttlMin);
    p.u16(m.validityMin);
    p.u8(m.keyId);
    p.u8(m.concatRef);
    p.u16(0);
    p.u32(m.idemKey);
    p.u32(m.idemBody);
    p.str(m.to, TO_MAX);
    p.str(m.ref, REF_MAX);
    for (size_t i = 0; i < m.parts; i++)
    {
        p.u8((uint8_t)Part::Queued);
        p.u8(0);
        p.u32(0);
        p.u8(Report::NONE);
        p.u8(m.len[i]);
        p.bytes(m.tpdu[i], m.len[i]);
    }
    return p.ok() ? p.size() : 0;
}

// Patches the final state of the outbox entry into an out body (parsed as v)
inline void patchOut(uint8_t *b, const OutView &v, const OutEntry &e, const uint8_t *reports, uint32_t archivedAt)
{
    putLe32(b + 12, archivedAt);
    putLe32(b + 8, e.createdEpoch());
    putLe16(b + 22, e.lastError);
    b[1] = e.flags;
    for (size_t i = 0; i < v.parts && i < e.parts; i++)
    {
        uint8_t *h = b + v.partAt[i];
        h[0] = e.st[i];
        h[1] = e.mr[i];
        putLe32(h + 2, e.sentAt(i));
        h[6] = reports ? reports[i] : Report::NONE;
    }
}

// --- small files -----------------------------------------------------------------------------

constexpr uint32_t MAGIC_OB = 0x31424F53;   // "SOB1"
constexpr uint32_t MAGIC_PART = 0x31505253; // "SRP1"
constexpr uint32_t MAGIC_META = 0x31544D53; // "SMT1"
constexpr uint32_t MAGIC_ACKS = 0x31414B53; // "SKA1"
constexpr uint32_t MAGIC_CKP = 0x31504B53;  // "SKP1"
constexpr uint32_t MAGIC_EVENT_CEIL = 0x31435645; // "EVC1": the event-id ceiling after meta's summaries (M5)
constexpr size_t FILE_HEAD = 12;

// Writes the small-file head before a body already at b + FILE_HEAD
inline size_t wrapFile(uint8_t *b, uint32_t magic, size_t bodyLen)
{
    putLe32(b, magic);
    putLe32(b + 4, (uint32_t)bodyLen);
    putLe32(b + 8, crc32(b + FILE_HEAD, bodyLen));
    return FILE_HEAD + bodyLen;
}

// The body of a small file read whole into b (n bytes), nullptr = bad
inline const uint8_t *unwrapFile(const uint8_t *b, size_t n, uint32_t magic, size_t &bodyLen)
{
    if (n < FILE_HEAD || le32(b) != magic)
    {
        return nullptr;
    }
    bodyLen = le32(b + 4);
    if (bodyLen != n - FILE_HEAD || crc32(b + FILE_HEAD, bodyLen) != le32(b + 8))
    {
        return nullptr;
    }
    return b + FILE_HEAD;
}

// --- sidecar ---------------------------------------------------------------------------------

constexpr size_t SIDECAR_ENTRY = 16;

struct SideEntry
{
    uint32_t id = 0;
    uint8_t report[MAX_PARTS];
    uint32_t offset = 0; // record offset in the segment (multiple of 4)
    SideEntry()
    {
        memset(report, Report::NONE, sizeof(report));
    }
};

inline void putSide(uint8_t *b, const SideEntry &s)
{
    putLe32(b, s.id);
    memcpy(b + 4, s.report, MAX_PARTS);
    putLe16(b + 14, (uint16_t)((s.offset / 4) & 0x3FFF));
}

inline void getSide(const uint8_t *b, SideEntry &s)
{
    s.id = le32(b);
    memcpy(s.report, b + 4, MAX_PARTS);
    s.offset = (uint32_t)(le16(b + 14) & 0x3FFF) * 4;
}

// --- state log -------------------------------------------------------------------------------

enum class LogType : uint8_t
{
    Queued = 1,   // a message accepted (outbox entry)
    Part = 2,     // a part's state changed
    Cancel = 3,   // queued parts canceled
    Expire = 4,   // TTL over
    Archived = 5, // the snapshot is in out/ (segment, ordinal)
    Report = 6,   // a status report applied to a part
    SegDrop = 7,  // an out/ segment evicted: its pending reports dropped
    WhqAdd = 8,   // a notification event queued: id, type, aux, ref, time (Store/EventQueue.h)
    WhqDone = 9,  // kind 0: a channel's cursor moved (channel, next id); kind 1: the enabled channels
};

constexpr size_t LOG_HEAD = 6;
constexpr size_t LOG_MAX = LOG_HEAD + 32 + 4;

// Frames a log record into out (cap >= LOG_MAX); returns its size
inline size_t frameLog(uint8_t *out, LogType type, uint32_t seq, const uint8_t *payload, size_t n)
{
    if (n > 32)
    {
        return 0;
    }
    out[0] = (uint8_t)n;
    out[1] = (uint8_t)type;
    putLe32(out + 2, seq);
    memcpy(out + LOG_HEAD, payload, n);
    putLe32(out + LOG_HEAD + n, crc32(out, LOG_HEAD + n));
    return LOG_HEAD + n + 4;
}

// Parses the log record at b (avail bytes); returns its size, 0 = torn / bad
inline size_t parseLog(const uint8_t *b, size_t avail, LogType &type, uint32_t &seq, const uint8_t *&payload,
                       size_t &n)
{
    if (avail < LOG_HEAD + 4)
    {
        return 0;
    }
    n = b[0];
    if (n > 32 || avail < LOG_HEAD + n + 4 || b[1] == 0 || b[1] > (uint8_t)LogType::WhqDone)
    {
        return 0;
    }
    if (crc32(b, LOG_HEAD + n) != le32(b + LOG_HEAD + n))
    {
        return 0;
    }
    type = (LogType)b[1];
    seq = le32(b + 2);
    payload = b + LOG_HEAD;
    return LOG_HEAD + n + 4;
}
} // namespace Store
