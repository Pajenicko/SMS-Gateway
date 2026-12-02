/**
 * SMS Gateway Pro
 *
 * MessageStore - see MessageStore.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "MessageStore.h"

#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <new>
#include <type_traits>

#include "../Security/Sha256.h"
#include "../Sms/Numbers.h"
#include "../Sms/StatusReport.h"

namespace Store
{
namespace
{
FaultHook faultHook_ = nullptr;

inline void fault(const char *point)
{
    if (faultHook_)
    {
        faultHook_(point);
    }
}

const char *const ROOT = "/ms";
const char *const META = "/ms/meta";
const char *const META_TMP = "/ms/meta.tmp";
const char *const ACKS = "/ms/acks";
const char *const ACKS_TMP = "/ms/acks.tmp";
const char *const LOG = "/ms/state.log";
const char *const CKP = "/ms/state.ckp";
const char *const CKP_TMP = "/ms/state.tmp";
const char *const DIR_OB = "/ms/ob";
const char *const DIR_IN = "/ms/in";
const char *const DIR_OUT = "/ms/out";
const char *const DIR_REASM = "/ms/reasm";

// Country code / national number length for normalising status report
// recipients (CZ; as the modem task)
const char *const COUNTRY_CODE = "420";
constexpr size_t NATIONAL_DIGITS = 9;

constexpr uint16_t META_VERSION = 2; // 2: + the seq before each open segment (1 still read)
// 2 (M5): + the notification event queue at the end of the body (1 still read: no events)
constexpr uint16_t CKP_VERSION = 2;
constexpr size_t CKP_HEAD = 16;
constexpr size_t CKP_COUNTERS = 32;
// The checkpoint copies these structs raw: a change of their layout must
// change CKP_VERSION (an old checkpoint is then "damaged": state lost)
static_assert(sizeof(OutEntry) == 64 && std::is_trivially_copyable<OutEntry>::value, "checkpoint layout: OutEntry");
static_assert(sizeof(RepEntry) == 24 && std::is_trivially_copyable<RepEntry>::value, "checkpoint layout: RepEntry");
static_assert(sizeof(IdemEntry) == 12 && std::is_trivially_copyable<IdemEntry>::value, "checkpoint layout: IdemEntry");
static_assert(sizeof(Cost::Counter) == 16 && std::is_trivially_copyable<Cost::Counter>::value,
              "checkpoint layout: Cost::Counter");
static_assert(sizeof(SegSum) == 16 && std::is_trivially_copyable<SegSum>::value, "meta layout: SegSum");
static_assert(sizeof(QEvent) == 12 && std::is_trivially_copyable<QEvent>::value, "checkpoint layout: QEvent");
constexpr uint32_t IO_BACKOFF_S = 30; // housekeeping waits this long after an I/O error
constexpr uint32_t USAGE_CHECK_S = 600;
constexpr uint32_t PARTITION_MAX_PERCENT = 60;

bool parseHex32(const char *s, uint32_t &v)
{
    if (strlen(s) != 8)
    {
        return false;
    }
    v = 0;
    for (int i = 0; i < 8; i++)
    {
        const char c = s[i];
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (d < 0)
        {
            return false;
        }
        v = v << 4 | (uint32_t)d;
    }
    return v != 0;
}

bool parseDec(const char *s, uint32_t &v)
{
    if (!*s || strlen(s) > 10)
    {
        return false;
    }
    uint64_t x = 0;
    for (; *s; s++)
    {
        if (*s < '0' || *s > '9')
        {
            return false;
        }
        x = x * 10 + (uint64_t)(*s - '0');
    }
    if (x == 0 || x > 0xFFFFFFFFull)
    {
        return false;
    }
    v = (uint32_t)x;
    return true;
}
} // namespace

const char *const FAULT_POINTS[] = {
    "reasm.snapshot",   // group snapshot in in/, part files not deleted yet
    "reasm.partdel",    // the first part file deleted
    "enqueue.ob",       // ob/<id> written, no queued record yet
    "send.sending",     // sending persisted, the modem not asked yet
    "archive.snapshot", // out/ snapshot written, no sidecar entry yet
    "archive.sidecar",  // sidecar entry written, no archived record yet
    "archive.logged",   // archived record written, ob/<id> not deleted yet
    "report.sidecar",   // the sidecar byte written, no report record yet
    "report.applied",   // the report record written, not in in/ yet
    "ckp.tmp",          // state.tmp complete, not renamed yet
    "ckp.renamed",      // state.ckp renamed, state.log not removed yet
    "rotate.meta",      // meta with the next segment written, no segment yet
    "evict.counted",    // in/: its unacknowledged messages counted in meta, segment not removed yet
    "evict.sidecar",    // sidecar removed, segment not yet
    "evict.segment",    // segment removed, meta not rewritten yet
    "acks.tmp",         // acks.tmp written, not renamed yet
    "meta.tmp",         // meta.tmp written, not renamed yet
};
const size_t FAULT_POINT_COUNT = sizeof(FAULT_POINTS) / sizeof(FAULT_POINTS[0]);

void setFaultHook(FaultHook hook)
{
    faultHook_ = hook;
}

MessageStore::MessageStore(Fs &fs) : fs_(fs) {}

uint64_t MessageStore::tpduHash(const uint8_t *tpdu, size_t n)
{
    Sha256 h;
    h.update(tpdu, n);
    uint8_t d[32];
    if (!h.finish(d))
    {
        // The hash engine failed: FNV-1a 64 (still a stable key)
        uint64_t f = 1469598103934665603ull;
        for (size_t i = 0; i < n; i++)
        {
            f ^= tpdu[i];
            f *= 1099511628211ull;
        }
        return f ? f : 1;
    }
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
    {
        v = v << 8 | d[i];
    }
    return v ? v : 1;
}

// --- logging, fs wrappers --------------------------------------------------------------------

void MessageStore::logf(int level, const char *fmt, ...)
{
    if (!logFn_)
    {
        return;
    }
    char t[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t, sizeof(t), fmt, ap);
    va_end(ap);
    logFn_(logCtx_, level, t);
}

void MessageStore::clearAlarms()
{
    st_.alarmStorage = st_.alarmCorrupt = st_.alarmStateLost = st_.alarmMissingOb = st_.alarmUnacked = false;
    st_.lastError[0] = '\0';
    logf(1, "Store: alarms cleared by the admin");
}

void MessageStore::ioError(const char *what)
{
    st_.ioErrors++;
    st_.alarmStorage = true;
    snprintf(st_.lastError, sizeof(st_.lastError), "%s", what);
    logf(2, "Store: I/O error - %s", what);
}

int MessageStore::cachedHandle(const char *path)
{
    if (rh_ >= 0 && strcmp(path, rhPath_) == 0)
    {
        return rh_;
    }
    closeCached();
    rh_ = fs_.openRead(path);
    if (rh_ >= 0)
    {
        snprintf(rhPath_, sizeof(rhPath_), "%s", path);
    }
    return rh_;
}

void MessageStore::closeCached()
{
    if (rh_ >= 0)
    {
        fs_.closeRead(rh_);
    }
    rh_ = -1;
    rhPath_[0] = '\0';
}

bool MessageStore::fsCreate(const char *p, const void *d, size_t n)
{
    closeCached();
    st_.fsWrites++;
    st_.fsBytes += (uint32_t)n;
    return fs_.create(p, d, n);
}

bool MessageStore::fsAppend(const char *p, const void *d, size_t n)
{
    closeCached();
    st_.fsWrites++;
    st_.fsBytes += (uint32_t)n;
    return fs_.append(p, d, n);
}

bool MessageStore::fsWriteAt(const char *p, uint32_t off, const void *d, size_t n)
{
    closeCached();
    st_.fsWrites++;
    st_.fsBytes += (uint32_t)n;
    return fs_.writeAt(p, off, d, n);
}

bool MessageStore::fsRemove(const char *p)
{
    closeCached();
    st_.fsWrites++;
    return fs_.remove(p);
}

bool MessageStore::fsRename(const char *a, const char *b)
{
    closeCached();
    st_.fsWrites++;
    return fs_.rename(a, b);
}

bool MessageStore::readWhole(const char *p, uint8_t *buf, size_t cap, size_t &n, bool *io)
{
    n = 0;
    if (io)
    {
        *io = false;
    }
    const long sz = fs_.size(p);
    if (sz == Fs::IO_ERROR)
    {
        if (io)
        {
            *io = true;
        }
        return false;
    }
    if (sz < 0 || (size_t)sz > cap)
    {
        return false;
    }
    if (!fs_.read(p, 0, buf, (size_t)sz, n))
    {
        if (io)
        {
            *io = true;
        }
        return false;
    }
    return n == (size_t)sz;
}

void MessageStore::segPath(char *out, size_t cap, Stream s, uint32_t seg)
{
    snprintf(out, cap, "%s/%08" PRIx32, s == Stream::In ? DIR_IN : DIR_OUT, seg);
}

void MessageStore::sidecarPath(char *out, size_t cap, uint32_t seg)
{
    snprintf(out, cap, "%s/%08" PRIx32 ".st", DIR_OUT, seg);
}

void MessageStore::obPath(char *out, size_t cap, uint32_t id)
{
    snprintf(out, cap, "%s/%" PRIu32, DIR_OB, id);
}

void MessageStore::reasmPath(char *out, size_t cap, uint64_t hash)
{
    snprintf(out, cap, "%s/%016" PRIx64, DIR_REASM, hash);
}

// --- meta / acks -----------------------------------------------------------------------------

MessageStore::Load MessageStore::loadMeta()
{
    size_t n = 0;
    bool io = false;
    if (!readWhole(META, work_, sizeof(work_), n, &io))
    {
        return io ? Load::Io : fs_.size(META) == Fs::MISSING ? Load::Missing : Load::Damaged;
    }
    size_t len = 0;
    const uint8_t *b = unwrapFile(work_, n, MAGIC_META, len);
    if (!b)
    {
        return Load::Damaged;
    }
    Get g(b, len);
    const uint16_t ver = g.u16();
    const uint16_t count = g.u16();
    instanceId_ = g.u64();
    nextInId_ = g.u32();
    nextOutId_ = g.u32();
    nextSeg_ = g.u32();
    unackedEvicted_ = g.u32();
    evictions_ = g.u32();
    countedSeg_ = g.u32();
    if (ver >= 2)
    {
        for (int i = 0; i < 2; i++)
        {
            baseSeg_[i] = g.u32();
            baseSeq_[i] = g.u32();
            baseId_[i] = g.u32();
        }
    }
    if (!g.ok() || ver < 1 || ver > META_VERSION || count > Segments::CAPACITY)
    {
        return Load::Damaged;
    }
    for (size_t i = 0; i < count; i++)
    {
        const uint8_t *s = g.bytes(sizeof(SegSum));
        if (!s)
        {
            return Load::Damaged;
        }
        SegSum sum;
        memcpy(&sum, s, sizeof(sum));
        SegSum *d = segs_.add(sum.seg, sum.stream());
        if (d)
        {
            *d = sum;
        }
    }
    if (g.left() >= 8 && g.u32() == MAGIC_EVENT_CEIL)
    {
        eventCeil_ = g.u32();
    }
    nextInId_ = nextInId_ ? nextInId_ : 1;
    nextOutId_ = nextOutId_ ? nextOutId_ : 1;
    nextSeg_ = nextSeg_ ? nextSeg_ : 1;
    return Load::Ok;
}

bool MessageStore::writeMeta()
{
    Put p(work_ + FILE_HEAD, sizeof(work_) - FILE_HEAD);
    const size_t countAt = 2;
    p.u16(META_VERSION);
    p.u16(0);
    p.u64(instanceId_);
    p.u32(nextInId_);
    p.u32(nextOutId_);
    p.u32(nextSeg_);
    p.u32(unackedEvicted_);
    p.u32(evictions_);
    p.u32(countedSeg_);
    for (int i = 0; i < 2; i++)
    {
        p.u32(baseSeg_[i]);
        p.u32(baseSeq_[i]);
        p.u32(baseId_[i]);
    }
    uint16_t count = 0;
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        const SegSum &s = segs_.slot(i);
        if (s.seg)
        {
            p.bytes(&s, sizeof(s));
            count++;
        }
    }
    p.patch16(countAt, count);
    // M5 extension after the summaries (0.4.0 reads version 2 and ignores
    // trailing bytes): the event-id ceiling
    p.u32(MAGIC_EVENT_CEIL);
    p.u32(eventCeil_);
    if (!p.ok())
    {
        ioError("meta does not fit");
        return false;
    }
    const size_t n = wrapFile(work_, MAGIC_META, p.size());
    if (!fsCreate(META_TMP, work_, n))
    {
        ioError("writing meta.tmp");
        return false;
    }
    fault("meta.tmp");
    if (!fsRename(META_TMP, META))
    {
        ioError("renaming meta");
        return false;
    }
    return true;
}

// acks: FILE_HEAD + upTo u32 + the bitmap; the bitmap is read and written
// in place (no 4 kB copy)
MessageStore::Load MessageStore::loadAcks()
{
    acks_.clear();
    const long size = fs_.size(ACKS);
    if (size == Fs::IO_ERROR)
    {
        return Load::Io;
    }
    if (size == Fs::MISSING)
    {
        acks_.loaded(0, nextInId_ - 1);
        return Load::Missing; // nothing acked yet
    }
    uint8_t head[FILE_HEAD + 4];
    size_t got = 0, got2 = 0;
    if (!fs_.read(ACKS, 0, head, sizeof(head), got) ||
        (got == sizeof(head) && !fs_.read(ACKS, sizeof(head), acks_.bits(), Acks::BYTES, got2)))
    {
        acks_.clear();
        return Load::Io;
    }
    const bool good = size == (long)(sizeof(head) + Acks::BYTES) && got == sizeof(head) && got2 == Acks::BYTES &&
                      le32(head) == MAGIC_ACKS && le32(head + 4) == 4 + Acks::BYTES &&
                      crc32(acks_.bits(), Acks::BYTES, crc32(head + FILE_HEAD, 4)) == le32(head + 8);
    if (!good)
    {
        acks_.clear();
        acks_.loaded(0, nextInId_ - 1);
        return Load::Damaged;
    }
    uint32_t upTo = le32(head + FILE_HEAD);
    if (upTo >= nextInId_)
    {
        // Ids never go back: this file saw ids the archive no longer shows
        logf(1, "Store: acks cover id %" PRIu32 " - next id raised from %" PRIu32, upTo, nextInId_);
        nextInId_ = upTo + 1;
        acksRaised_ = true;
    }
    // Ids assigned after this file was written are not acked; ids more
    // than a bitmap behind the newest are long evicted
    if (nextInId_ - 1 - upTo >= Acks::BITS)
    {
        acks_.clear();
        upTo = nextInId_ - 1 >= Acks::BITS ? nextInId_ - 1 - Acks::BITS : 0;
    }
    acks_.loaded(upTo, nextInId_ - 1);
    return Load::Ok;
}

bool MessageStore::writeAcks()
{
    uint8_t head[FILE_HEAD + 4];
    putLe32(head, MAGIC_ACKS);
    putLe32(head + 4, 4 + Acks::BYTES);
    putLe32(head + FILE_HEAD, nextInId_ - 1);
    putLe32(head + 8, crc32(acks_.bits(), Acks::BYTES, crc32(head + FILE_HEAD, 4)));
    // Two calls: the tmp file is complete only after the second
    if (!fsCreate(ACKS_TMP, head, sizeof(head)) || !fsAppend(ACKS_TMP, acks_.bits(), Acks::BYTES))
    {
        ioError("writing acks.tmp");
        return false;
    }
    fault("acks.tmp");
    if (!fsRename(ACKS_TMP, ACKS))
    {
        ioError("renaming acks");
        return false;
    }
    return true;
}

// --- segments --------------------------------------------------------------------------------

size_t MessageStore::readRecord(Stream s, uint32_t seg, uint32_t off, uint8_t *rec, uint32_t &next)
{
    char p[40];
    segPath(p, sizeof(p), s, seg);
    size_t got = 0;
    RecHeader h;
    const int fd = cachedHandle(p);
    if (fd < 0 || !fs_.pread(fd, off, rec, REC_HEADER, got) || got != REC_HEADER || !parseRecHeader(rec, h))
    {
        return 0;
    }
    if (!fs_.pread(fd, off + REC_HEADER, rec + REC_HEADER, h.len, got) || got != h.len ||
        !checkRecord(rec, rec + REC_HEADER, h))
    {
        return 0;
    }
    next = off + (uint32_t)h.total();
    return h.len;
}

MessageStore::Scan MessageStore::findRecord(int fd, uint32_t size, uint32_t off, uint8_t *rec, RecHeader &rh,
                                            uint32_t &at, uint32_t &skipped, bool &torn, ScanCtx &ctx)
{
    skipped = 0;
    torn = false;
    if (off >= size)
    {
        return Scan::End;
    }
    // 1 = a valid record at pos, 0 = none, -1 = read error; incomplete =
    // what is there ends before the record would
    auto check = [&](uint32_t pos, bool &incomplete) -> int {
        incomplete = false;
        size_t got = 0;
        if (size - pos < REC_HEADER)
        {
            incomplete = true;
            return 0;
        }
        if (!fs_.pread(fd, pos, rec, REC_HEADER, got))
        {
            return -1;
        }
        if (got != REC_HEADER)
        {
            incomplete = true;
            return 0;
        }
        if (!parseRecHeader(rec, rh))
        {
            return 0;
        }
        if (pos + rh.total() > size)
        {
            incomplete = true;
            return 0;
        }
        if (!fs_.pread(fd, pos + REC_HEADER, rec + REC_HEADER, rh.len, got))
        {
            return -1;
        }
        if (got != rh.len)
        {
            incomplete = true;
            return 0;
        }
        return checkRecord(rec, rec + REC_HEADER, rh) ? 1 : 0;
    };
    // The in/ id of the record in rec (0 = none / not in/)
    auto idOf = [&]() -> uint32_t {
        InView v;
        return ctx.in && parseIn(rec + REC_HEADER, rh.len, v) ? v.id : 0;
    };
    auto found = [&](uint32_t pos) {
        at = pos;
        ctx.prevSeq = rh.seq;
        ctx.haveSeq = true;
        const uint32_t id = idOf();
        if (id)
        {
            ctx.prevId = id;
            ctx.haveId = true;
        }
        return Scan::Ok;
    };
    // A candidate behind damage: rec / rh hold it (restored on success)
    auto plausible = [&](uint32_t pos) -> int {
        const uint32_t margin = (pos - off) / MIN_RECORD_BYTES + 2;
        const uint32_t seq = rh.seq;
        if (ctx.haveSeq && (seq <= ctx.prevSeq || seq - ctx.prevSeq > margin))
        {
            return 0;
        }
        const uint32_t id = idOf();
        // Ids may jump further after a recorded end damage (the floor raised
        // the next id): up to the persisted next id + margin is plausible
        const bool inJump = id - ctx.prevId <= margin || (ctx.idCeil && id < ctx.idCeil + margin);
        if (ctx.haveId && id && (id <= ctx.prevId || !inJump))
        {
            return 0;
        }
        const uint32_t next = pos + (uint32_t)rh.total();
        bool inc = false;
        const int n = next < size ? check(next, inc) : 0;
        if (n < 0)
        {
            return -1;
        }
        if (n > 0 && rh.seq != seq + 1)
        {
            return 0; // the record after it does not continue it
        }
        // Nothing known before it (damage in the first record of a segment
        // whose predecessor seq is not known): only with a valid successor
        // or ending exactly at the end of the file (a block inside user data
        // has the rest of its enclosing record after it)
        if (!ctx.haveSeq && n == 0 && next != size)
        {
            return 0;
        }
        return check(pos, inc); // rec / rh back to the candidate
    };
    bool incomplete = false;
    const int r = check(off, incomplete);
    if (r < 0)
    {
        return Scan::Io;
    }
    if (r > 0)
    {
        return found(off);
    }
    // Damaged at off: the next record header (magic at a multiple of 4)
    // whose CRC checks, in windows of the file
    uint8_t win[128];
    for (uint32_t base = (off + 4) & ~3u; base < size;)
    {
        const size_t want = size - base < sizeof(win) ? size - base : sizeof(win);
        size_t got = 0;
        if (!fs_.pread(fd, base, win, want, got))
        {
            return Scan::Io;
        }
        for (size_t i = 0; i + 1 < got; i += 4)
        {
            if (win[i] != (uint8_t)REC_MAGIC || win[i + 1] != (uint8_t)(REC_MAGIC >> 8))
            {
                continue;
            }
            bool inc2 = false;
            int r2 = check(base + (uint32_t)i, inc2);
            if (r2 > 0)
            {
                r2 = plausible(base + (uint32_t)i);
            }
            if (r2 < 0)
            {
                return Scan::Io;
            }
            if (r2 > 0)
            {
                skipped = base + (uint32_t)i - off;
                return found(base + (uint32_t)i);
            }
        }
        const uint32_t step = (uint32_t)(got & ~(size_t)3);
        if (step == 0)
        {
            break;
        }
        base += step;
    }
    // Nothing valid follows: an incomplete record at the end is a torn
    // tail; anything else is damage
    if (incomplete)
    {
        torn = true;
    }
    else
    {
        skipped = size - off;
    }
    return Scan::End;
}

// Scans a segment: ids, newest day, record count, sequence. A torn tail
// (an incomplete last record) is truncated; a damaged range is skipped
// and kept (alarm storage.corrupt), the records after it count.
// open (the stream's newest) gets the details
bool MessageStore::scanSegment(Stream s, uint32_t seg, bool isNewest, SegSum &sum, OpenSeg *open)
{
    char p[40];
    segPath(p, sizeof(p), s, seg);
    const long size = fs_.size(p);
    if (size < 0)
    {
        ioError("the size of a segment");
        return false;
    }
    const int h = fs_.openRead(p);
    if (h < 0)
    {
        ioError("opening a segment");
        return false;
    }
    sum.minId = sum.maxId = 0;
    uint32_t off = 0, records = 0, lastSeq = 0, damaged = 0, end = (uint32_t)size, endDamage = 0;
    bool torn = false;
    ScanCtx ctx = startCtx(s, seg);
    for (;;)
    {
        RecHeader rh;
        uint32_t at = 0, skipped = 0;
        bool t = false;
        const Scan r = findRecord(h, (uint32_t)size, off, rec_, rh, at, skipped, t, ctx);
        if (r == Scan::Io)
        {
            fs_.closeRead(h);
            ioError("reading a segment");
            return false;
        }
        damaged += skipped;
        if (r == Scan::End)
        {
            if (t)
            {
                torn = true;
                end = off;
            }
            endDamage = skipped; // damage up to the end of the file: records with ids may be gone
            break;
        }
        const uint8_t *body = rec_ + REC_HEADER;
        uint32_t tm = 0;
        if (s == Stream::In)
        {
            InView v;
            if (parseIn(body, rh.len, v))
            {
                if (v.kind != InKind::Report)
                {
                    sum.addId(v.id);
                }
                tm = v.receivedAt;
            }
        }
        else
        {
            OutView v;
            if (parseOut(body, rh.len, v))
            {
                sum.addId(v.id);
                tm = v.archivedAt;
            }
        }
        const uint16_t d = dayOf(tm);
        if (d > sum.newestDay)
        {
            sum.newestDay = d;
        }
        lastSeq = rh.seq;
        records++;
        off = at + (uint32_t)rh.total();
    }
    fs_.closeRead(h);
    if (endDamage)
    {
        // The damaged tail may have held records whose ids were handed out
        // (and acknowledged): the next id goes above all of them, the next
        // seq too. Written to meta at the end of open()
        const uint32_t lost = (endDamage + MIN_RECORD_BYTES - 1) / MIN_RECORD_BYTES;
        idLost_[(int)s] += lost;
        // The highest id known before the lost ones: readable in this
        // segment, or (it is the open one) the id before it from meta
        uint32_t known = sum.maxId;
        if (seg == baseSeg_[(int)s] && baseId_[(int)s] > known)
        {
            known = baseId_[(int)s];
        }
        idLostMax_[(int)s] = known > idLostMax_[(int)s] ? known : idLostMax_[(int)s];
        lastSeq += lost;
        logf(2, "Store: damage at the end of %s segment %08" PRIx32 " - %" PRIu32 " more ids are taken as used",
             s == Stream::In ? "in" : "out", seg, lost);
    }
    if (damaged)
    {
        st_.corruptBytes += damaged;
        st_.alarmCorrupt = true;
        snprintf(st_.lastError, sizeof(st_.lastError), "damaged data in a segment");
        logf(2, "Store: %s segment %08" PRIx32 ": %" PRIu32 " damaged bytes skipped (kept), the records after them count",
             s == Stream::In ? "in" : "out", seg, damaged);
    }
    if (torn)
    {
        st_.tornTails++;
        logf(1, "Store: %s segment %08" PRIx32 ": incomplete last record dropped at %" PRIu32 " of %ld bytes",
             s == Stream::In ? "in" : "out", seg, end, size);
        st_.fsWrites++;
        closeCached();
        if (!fs_.truncate(p, end))
        {
            ioError("truncating a torn segment tail");
            return false;
        }
    }
    sum.setSize(end);
    if (open)
    {
        open->seg = seg;
        open->size = end;
        open->records = records;
        if (lastSeq > open->seq)
        {
            open->seq = lastSeq;
        }
    }
    (void)isNewest;
    return true;
}

// The sidecar of out/ segment seg gets an entry for every snapshot after
// its last entry (a crash or an I/O error between the snapshot and its
// entry; design 4.5). Entries are found by their record offsets, so a
// damaged record does not shift the ones after it. Afterwards o.records =
// the sidecar entries (the ordinal of the next snapshot)
bool MessageStore::fillSidecar(uint32_t seg, OpenSeg &o)
{
    char sp[40];
    sidecarPath(sp, sizeof(sp), seg);
    long ssz = fs_.size(sp);
    if (ssz == Fs::IO_ERROR)
    {
        ioError("the size of a sidecar");
        return false;
    }
    if (ssz < 0)
    {
        ssz = 0;
    }
    uint32_t have = (uint32_t)ssz / SIDECAR_ENTRY;
    const uint32_t whole = have;
    // Entries of snapshots dropped with a torn tail (offset past the end)
    SideEntry last;
    bool haveLast = false;
    while (have > 0)
    {
        if (!readSidecar(seg, have - 1, last))
        {
            ioError("reading a sidecar");
            return false;
        }
        if (last.offset < o.size)
        {
            haveLast = true;
            break;
        }
        have--;
    }
    if (have != whole || (uint32_t)ssz % SIDECAR_ENTRY != 0)
    {
        st_.fsWrites++;
        closeCached();
        if (!fs_.truncate(sp, have * SIDECAR_ENTRY))
        {
            ioError("truncating a sidecar");
            return false;
        }
        st_.reconciled++;
    }
    // Snapshots after the last entry
    char p[40];
    segPath(p, sizeof(p), Stream::Out, seg);
    const int h = fs_.openRead(p);
    if (h < 0)
    {
        ioError("opening a segment for its sidecar");
        return false;
    }
    uint32_t off = haveLast ? last.offset : 0;
    // From the segment start: the seq before it; from the last entry: what
    // the record there says (found first)
    ScanCtx ctx = haveLast ? ScanCtx() : startCtx(Stream::Out, seg);
    for (;;)
    {
        RecHeader rh;
        uint32_t at = 0, skipped = 0;
        bool torn = false;
        const Scan r = findRecord(h, o.size, off, rec_, rh, at, skipped, torn, ctx);
        if (r == Scan::Io)
        {
            fs_.closeRead(h);
            ioError("reading a segment for its sidecar");
            return false;
        }
        if (r == Scan::End)
        {
            break;
        }
        off = at + (uint32_t)rh.total();
        if (haveLast && at <= last.offset)
        {
            continue;
        }
        OutView v;
        SideEntry e;
        e.offset = at;
        if (parseOut(rec_ + REC_HEADER, rh.len, v))
        {
            e.id = v.id;
            for (size_t i = 0; i < v.parts; i++)
            {
                e.report[i] = v.head[i].report;
            }
        }
        uint8_t b[SIDECAR_ENTRY];
        putSide(b, e);
        // (another file than the open segment: appending to it is fine)
        if (!fsAppend(sp, b, sizeof(b)))
        {
            fs_.closeRead(h);
            ioError("filling a sidecar");
            return false;
        }
        have++;
        st_.reconciled++;
        logf(1, "Store: sidecar of out segment %08" PRIx32 " completed (entry %" PRIu32 ")", seg, have - 1);
    }
    fs_.closeRead(h);
    o.records = have;
    return true;
}

long MessageStore::sidecarCount(uint32_t seg)
{
    char sp[40];
    sidecarPath(sp, sizeof(sp), seg);
    const long n = fs_.size(sp);
    if (n == Fs::IO_ERROR)
    {
        return n;
    }
    return n < 0 ? 0 : n / (long)SIDECAR_ENTRY;
}

bool MessageStore::readSidecar(uint32_t seg, uint32_t ordinal, SideEntry &e)
{
    char sp[40];
    sidecarPath(sp, sizeof(sp), seg);
    uint8_t b[SIDECAR_ENTRY];
    size_t got = 0;
    const int fd = cachedHandle(sp);
    if (fd < 0 || !fs_.pread(fd, ordinal * SIDECAR_ENTRY, b, sizeof(b), got) || got != sizeof(b))
    {
        return false;
    }
    getSide(b, e);
    return true;
}

namespace
{
struct DirList
{
    uint32_t *ids;
    size_t cap;
    size_t n;
    bool overflow;
    bool sidecars; // out/: also "<seg>.st"
    uint32_t *side;
    size_t sideN;
};

void listSegs(void *ctx, const char *name, long)
{
    DirList &d = *(DirList *)ctx;
    char base[16];
    const size_t len = strlen(name);
    if (len == 11 && strcmp(name + 8, ".st") == 0)
    {
        memcpy(base, name, 8);
        base[8] = '\0';
        uint32_t seg;
        if (d.side && parseHex32(base, seg))
        {
            if (d.sideN < d.cap)
            {
                d.side[d.sideN++] = seg;
            }
            else
            {
                d.overflow = true;
            }
        }
        return;
    }
    uint32_t seg;
    if (!parseHex32(name, seg))
    {
        return;
    }
    if (d.n < d.cap)
    {
        d.ids[d.n++] = seg;
    }
    else
    {
        d.overflow = true;
    }
}
} // namespace

bool MessageStore::scanSegments(const Clock &)
{
    // Segment numbers present on disk per stream (work_ as scratch: segments
    // + sidecars, more than the summary table holds)
    constexpr size_t LIST = 160;
    static_assert(sizeof(work_) >= 2 * LIST * sizeof(uint32_t), "scratch for the segment lists");
    static_assert(LIST > Segments::CAPACITY + 8, "the list holds every summarised segment");
    uint32_t *ids = (uint32_t *)(void *)work_;
    for (int si = 0; si < 2; si++)
    {
        const Stream s = (Stream)si;
        uint32_t *side = ids + LIST;
        DirList d{ids, LIST, 0, false, s == Stream::Out, side, 0};
        if (!fs_.list(s == Stream::In ? DIR_IN : DIR_OUT, listSegs, &d))
        {
            ioError("listing the archive");
            return false;
        }
        if (d.overflow)
        {
            // Not all files seen: nothing may be concluded from absence
            ioError("more segment files than expected");
            return false;
        }
        // Summaries of missing segments: dropped (crash during eviction)
        for (size_t i = 0; i < Segments::CAPACITY; i++)
        {
            SegSum &sum = segs_.slot(i);
            if (!sum.seg || sum.stream() != s)
            {
                continue;
            }
            bool present = false;
            for (size_t k = 0; k < d.n; k++)
            {
                present = present || ids[k] == sum.seg;
            }
            if (!present)
            {
                logf(1, "Store: segment %08" PRIx32 " gone - summary dropped", sum.seg);
                segs_.remove(sum.seg);
                st_.reconciled++;
            }
        }
        uint32_t newest = 0;
        for (size_t k = 0; k < d.n; k++)
        {
            newest = ids[k] > newest ? ids[k] : newest;
            if (ids[k] >= nextSeg_)
            {
                nextSeg_ = ids[k] + 1;
            }
        }
        // Sidecars without a segment (crash during eviction): removed
        if (s == Stream::Out)
        {
            for (size_t k = 0; k < d.sideN; k++)
            {
                bool present = false;
                for (size_t j = 0; j < d.n; j++)
                {
                    present = present || ids[j] == side[k];
                }
                if (!present)
                {
                    char sp[40];
                    sidecarPath(sp, sizeof(sp), side[k]);
                    fsRemove(sp);
                    st_.reconciled++;
                }
            }
        }
        // An older out/ segment without its sidecar: an eviction was cut
        // after the sidecar went (its reports were dropped before): finished
        if (s == Stream::Out)
        {
            for (size_t k = 0; k < d.n; k++)
            {
                bool hasSide = false;
                for (size_t j = 0; j < d.sideN; j++)
                {
                    hasSide = hasSide || side[j] == ids[k];
                }
                if (ids[k] != newest && !hasSide)
                {
                    char p[40];
                    segPath(p, sizeof(p), s, ids[k]);
                    logf(1, "Store: out segment %08" PRIx32 " without its sidecar - its eviction finished", ids[k]);
                    if (!fsRemove(p))
                    {
                        ioError("removing a half-evicted segment");
                        return false;
                    }
                    segs_.remove(ids[k]);
                    st_.reconciled++;
                    ids[k] = 0;
                }
            }
        }
        open_[si] = OpenSeg();
        for (size_t k = 0; k < d.n; k++)
        {
            const uint32_t seg = ids[k];
            if (!seg)
            {
                continue;
            }
            char p[40];
            segPath(p, sizeof(p), s, seg);
            const long size = fs_.size(p);
            SegSum *sum = segs_.find(seg);
            const bool isNewest = seg == newest;
            // Trusted: sealed, known, the size matches
            if (sum && !isNewest && size >= 0 && (uint32_t)((size + 63) / 64) == sum->size() / 64)
            {
                continue;
            }
            if (!sum)
            {
                sum = segs_.add(seg, s);
                if (!sum)
                {
                    logf(2, "Store: segment summary table full - %08" PRIx32 " not indexed", seg);
                    continue;
                }
                st_.reconciled += isNewest ? 0 : 1;
            }
            if (!scanSegment(s, seg, isNewest, *sum, isNewest ? &open_[si] : nullptr))
            {
                return false;
            }
        }
        if (s == Stream::Out && open_[si].seg && !fillSidecar(open_[si].seg, open_[si]))
        {
            return false;
        }
        // Sidecar blocks of every out/ segment (quota)
        if (s == Stream::Out)
        {
            for (size_t i = 0; i < Segments::CAPACITY; i++)
            {
                SegSum &sum = segs_.slot(i);
                if (sum.seg && sum.stream() == s)
                {
                    char sp[40];
                    sidecarPath(sp, sizeof(sp), sum.seg);
                    const long n = fs_.size(sp);
                    if (n == Fs::IO_ERROR)
                    {
                        ioError("the size of a sidecar");
                        return false;
                    }
                    sum.setSidecarBlocks(n > 0 ? blocksFor((uint32_t)n) : 0);
                }
            }
        }
    }
    return true;
}

bool MessageStore::rotate(Stream s)
{
    const uint32_t seg = nextSeg_++;
    // The seq the new segment continues from (the resync of a damaged first
    // record checks against it)
    const uint32_t oldSeg = baseSeg_[(int)s], oldSeq = baseSeq_[(int)s], oldId = baseId_[(int)s];
    baseSeg_[(int)s] = seg;
    baseSeq_[(int)s] = open_[(int)s].seq;
    baseId_[(int)s] = s == Stream::In ? nextInId_ - 1 : 0; // in/ ids of the new segment start above it
    if (!writeMeta())
    {
        nextSeg_--;
        baseSeg_[(int)s] = oldSeg;
        baseSeq_[(int)s] = oldSeq;
        baseId_[(int)s] = oldId;
        return false;
    }
    fault("rotate.meta");
    OpenSeg &o = open_[(int)s];
    const uint32_t seq = o.seq;
    o = OpenSeg();
    o.seg = seg;
    o.seq = seq;
    SegSum *sum = segs_.add(seg, s);
    if (!sum)
    {
        logf(2, "Store: segment summary table full");
        return false;
    }
    logf(0, "Store: new %s segment %08" PRIx32, s == Stream::In ? "in" : "out", seg);
    return true;
}

bool MessageStore::evictOne(Stream s, uint32_t seg)
{
    SegSum *sum = segs_.find(seg);
    if (!sum || seg == open_[(int)s].seg)
    {
        return false;
    }
    if (s == Stream::In && countedSeg_ != seg)
    {
        // Counted and written down before the segment goes (a cut later
        // neither loses the count nor counts it twice: countedSeg_)
        const uint32_t un = sum->minId ? acks_.unacked(sum->minId, sum->maxId) : 0;
        if (un)
        {
            unackedEvicted_ += un;
            st_.alarmUnacked = true;
            logf(1, "Store: %" PRIu32 " unacknowledged received messages evicted (ids %" PRIu32 "-%" PRIu32 ")", un,
                 sum->minId, sum->maxId);
        }
        countedSeg_ = seg;
        if (un && !writeMeta())
        {
            return false;
        }
        fault("evict.counted");
    }
    else
    {
        uint8_t pl[4];
        putLe32(pl, seg);
        if (!logRecord(LogType::SegDrop, pl, sizeof(pl)))
        {
            return false;
        }
        st_.reportsDropped += (uint32_t)reports_.dropSegment(seg);
        char sp[40];
        sidecarPath(sp, sizeof(sp), seg);
        if (!fsRemove(sp))
        {
            ioError("removing a sidecar");
            return false;
        }
        fault("evict.sidecar");
    }
    char p[40];
    segPath(p, sizeof(p), s, seg);
    if (!fsRemove(p))
    {
        ioError("removing a segment");
        return false;
    }
    fault("evict.segment");
    logf(0, "Store: %s segment %08" PRIx32 " evicted (ids %" PRIu32 "-%" PRIu32 ")", s == Stream::In ? "in" : "out",
         seg, sum->minId, sum->maxId);
    segs_.remove(seg);
    evictions_++;
    return writeMeta();
}

bool MessageStore::ensureRoom(Stream s, size_t, const Clock &now)
{
    for (int i = 0; i < 4; i++)
    {
        uint32_t victim = 0;
        const Evict e = segs_.decide(s, quota_, open_[(int)s].seg, s == Stream::In ? nextInId_ : nextOutId_,
                                     dayOf(now.epoch), victim);
        if (e == Evict::None)
        {
            return true;
        }
        if (e == Evict::Deferred)
        {
            // A reader holds the oldest segment: written anyway (the quota
            // has slack: the eviction follows when the reader is done)
            return true;
        }
        logf(0, "Store: evicting (%s)", evictName(e));
        if (!evictOne(s, victim))
        {
            return false;
        }
    }
    return true;
}

// rec holds the body at rec + REC_HEADER; frames and appends it to the
// stream's open segment (rotating first when it would not fit)
bool MessageStore::appendRecord(Stream s, uint8_t *rec, size_t bodyLen, uint32_t &offset)
{
    OpenSeg &o = open_[(int)s];
    const size_t total = padded(REC_HEADER + bodyLen);
    const uint32_t segMax = quota_.segmentBytes && quota_.segmentBytes < SEGMENT_MAX ? quota_.segmentBytes : SEGMENT_MAX;
    if (o.seg == 0 || o.size + total > segMax)
    {
        if (!rotate(s))
        {
            return false;
        }
    }
    const size_t n = frameRecord(rec, MAX_RECORD, bodyLen, o.seq + 1);
    if (!n)
    {
        ioError("record too large");
        return false;
    }
    char p[40];
    segPath(p, sizeof(p), s, o.seg);
    if (!fsAppend(p, rec, n))
    {
        ioError(s == Stream::In ? "appending to in/" : "appending to out/");
        // A partial append (not on LittleFS, which commits whole) would be
        // dropped as a torn tail at the next mount; size stays
        return false;
    }
    offset = o.size;
    o.size += (uint32_t)n;
    o.records++;
    o.seq++;
    SegSum *sum = segs_.find(o.seg);
    if (sum)
    {
        sum->setSize(o.size);
    }
    return true;
}

bool MessageStore::rebuildDedup()
{
    dedup_.clear();
    // The newest two in/ segments in order (a segment holds >= ~36 x 10-part
    // snapshots, i.e. more than 256 parts once it is full)
    SegSum *newest = segs_.newest(Stream::In);
    if (!newest)
    {
        return true;
    }
    uint32_t order[2] = {0, newest->seg};
    SegSum *prev = nullptr;
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        SegSum &x = segs_.slot(i);
        if (x.seg && x.stream() == Stream::In && x.seg < newest->seg && (!prev || x.seg > prev->seg))
        {
            prev = &x;
        }
    }
    order[0] = prev ? prev->seg : 0;
    for (uint32_t seg : order)
    {
        if (!seg)
        {
            continue;
        }
        char p[40];
        segPath(p, sizeof(p), Stream::In, seg);
        const long size = fs_.size(p);
        const int h = size >= 0 ? fs_.openRead(p) : -1;
        if (h < 0)
        {
            ioError("reading in/ for the dedup window");
            return false;
        }
        uint32_t off = 0;
        ScanCtx ctx = startCtx(Stream::In, seg);
        for (;;)
        {
            RecHeader rh;
            uint32_t at = 0, skipped = 0;
            bool torn = false;
            const Scan r = findRecord(h, (uint32_t)size, off, rec_, rh, at, skipped, torn, ctx);
            if (r == Scan::Io)
            {
                fs_.closeRead(h);
                ioError("reading in/ for the dedup window");
                return false;
            }
            if (r == Scan::End)
            {
                break;
            }
            InView v;
            if (parseIn(rec_ + REC_HEADER, rh.len, v))
            {
                for (size_t i = 0; i < v.parts; i++)
                {
                    dedup_.add(tpduHash(v.tpdu[i], v.len[i]));
                }
            }
            off = at + (uint32_t)rh.total();
        }
        fs_.closeRead(h);
    }
    return true;
}

// --- state log + checkpoint ------------------------------------------------------------------

void MessageStore::resetState()
{
    outbox_.clear();
    reports_.clear();
    idem_.clear();
    cost_.clear();
    whq_.clear();
}

bool MessageStore::logRecord(LogType t, const uint8_t *p, size_t n)
{
    uint8_t b[LOG_MAX];
    const size_t len = frameLog(b, t, seq_ + 1, p, n);
    if (!len || !fsAppend(LOG, b, len))
    {
        ioError("appending to the state log");
        return false;
    }
    seq_++;
    logBytes_ += (uint32_t)len;
    return true;
}

void MessageStore::addReportEntry(const OutEntry &e, size_t i, uint32_t sentAt, uint32_t recipHash, bool live)
{
    RepEntry r;
    r.id = e.id;
    r.part = (uint8_t)i;
    r.mr = e.mr[i];
    r.sentAt = sentAt;
    r.recipHash = recipHash;
    r.validityMin = e.validityMin;
    RepEntry dropped;
    reports_.add(r, dropped);
    if (dropped.id)
    {
        st_.reportsDropped++;
        if (live)
        {
            logf(1, "Store: report table full - the oldest pending report (message %" PRIu32 ") dropped", dropped.id);
        }
    }
}

// One state change, live (after it was logged) or replayed
bool MessageStore::applyLog(LogType t, const uint8_t *p, size_t n, const Clock &now, bool live)
{
    Get g(p, n);
    switch (t)
    {
    case LogType::Queued:
    {
        const uint32_t id = g.u32();
        const uint32_t created = g.u32();
        const uint16_t ttl = g.u16();
        const uint16_t validity = g.u16();
        const uint8_t parts = g.u8();
        const uint8_t flags = g.u8();
        const uint8_t key = g.u8();
        const uint32_t ik = g.u32();
        const uint32_t ib = g.u32();
        if (!g.ok() || parts == 0 || parts > MAX_PARTS)
        {
            return false;
        }
        OutEntry *e = outbox_.add(id);
        if (!e)
        {
            logf(2, "Store: replay - outbox full or duplicate id %" PRIu32, id);
            return false;
        }
        e->createdAt = (flags & OutEntry::F_TIME_UPTIME) && !live ? now.uptimeS : created;
        e->ttlMin = ttl;
        e->validityMin = validity;
        e->parts = parts;
        e->flags = flags;
        e->keyId = key;
        for (size_t i = 0; i < MAX_PARTS; i++)
        {
            e->sentOff[i] = OutEntry::NO_TIME;
        }
        idem_.add(ik, ib, id);
        st_.enqueued++;
        if (id >= nextOutId_)
        {
            nextOutId_ = id + 1;
        }
        return true;
    }
    case LogType::Part:
    {
        const uint32_t id = g.u32();
        const uint8_t i = g.u8();
        const uint8_t st = g.u8();
        const uint8_t mr = g.u8();
        const uint16_t err = g.u16();
        const uint16_t off = g.u16();
        const uint32_t sentAt = g.u32();
        const uint32_t recip = g.u32();
        OutEntry *e = outbox_.find(id);
        if (!g.ok() || !e || i >= e->parts)
        {
            return false;
        }
        const Part ps = (Part)(st & 0x0F);
        applyPart(*e, i, ps, st >> 4, mr, err, off);
        if (ps == Part::Queued)
        {
            e->nextTryUp = 0;
        }
        if (ps == Part::Unknown)
        {
            // It may have been sent (and billed): it counts toward the
            // sending limits too (the safe direction, design 6.3)
            cost_.count(e->keyId, sentAt ? sentAt : now.epoch);
        }
        if (ps == Part::Sent)
        {
            cost_.count(e->keyId, sentAt);
            st_.partsSent++;
            if (e->report())
            {
                addReportEntry(*e, i, sentAt, recip, live);
            }
        }
        return true;
    }
    case LogType::Cancel:
    case LogType::Expire:
    {
        OutEntry *e = outbox_.find(g.u32());
        if (!g.ok() || !e)
        {
            return false;
        }
        if (t == LogType::Cancel)
        {
            applyCancel(*e);
        }
        else
        {
            applyExpire(*e);
        }
        return true;
    }
    case LogType::Archived:
    {
        const uint32_t id = g.u32();
        const uint32_t seg = g.u32();
        const uint16_t ord = g.u16();
        if (!g.ok())
        {
            return false;
        }
        reports_.archived(id, seg, ord);
        for (size_t k = 0; k < Reports::CAPACITY; k++)
        {
            RepEntry &r = reports_.slot(k);
            if (r.id == id && r.finalStatus())
            {
                reports_.remove(&r); // its status is in the sidecar entry
            }
        }
        outbox_.remove(id);
        st_.archived++;
        return true;
    }
    case LogType::Report:
    {
        const uint32_t id = g.u32();
        const uint8_t part = g.u8();
        const uint8_t status = g.u8();
        RepEntry *r = reports_.find(id, part);
        if (!g.ok() || !r)
        {
            return g.ok();
        }
        r->status = status;
        if (r->finalStatus() && r->archived())
        {
            reports_.remove(r);
        }
        return true;
    }
    case LogType::SegDrop:
    {
        const uint32_t seg = g.u32();
        if (g.ok() && !live)
        {
            reports_.dropSegment(seg);
        }
        return g.ok();
    }
    case LogType::WhqAdd:
    {
        const uint32_t id = g.u32();
        const uint8_t type = g.u8();
        const uint8_t aux = g.u8();
        const uint32_t ref = g.u32();
        const uint32_t time = g.u32();
        if (!g.ok() || id == 0 || type == 0 || type > Notify::EV_QUEUED_MAX)
        {
            return false;
        }
        whq_.add(type, ref, aux, time, id);
        if (type == (uint8_t)Notify::Ev::SmsReceived)
        {
            whq_.setLastInId(ref);
        }
        return true;
    }
    case LogType::WhqDone:
    {
        const uint8_t kind = g.u8();
        const uint8_t a = g.u8();
        const uint32_t next = g.u32();
        if (!g.ok() || kind > 1 || (kind == 0 && a >= Notify::CHANNELS))
        {
            return false;
        }
        if (kind == 0)
        {
            whq_.done(a, next);
        }
        else
        {
            whq_.setChannels(a);
            whq_.setLastInId(next); // kind 1: the newest inbox id decided (0 in the first M5 records)
        }
        return true;
    }
    }
    return false;
}

// A record that does not check: an incomplete last record at the end is a
// torn tail (a cut write; dropped); anything else is damage (the records
// after it cannot be trusted to be complete: the state is lost)
bool MessageStore::replayLog(const Clock &now)
{
    const long size = fs_.size(LOG);
    logBytes_ = 0;
    logTorn_ = false;
    if (size == Fs::IO_ERROR)
    {
        ioError("the size of state.log");
        return false;
    }
    if (size <= 0)
    {
        return true;
    }
    const int h = fs_.openRead(LOG);
    if (h < 0)
    {
        ioError("opening state.log");
        return false;
    }
    uint32_t off = 0;
    const uint32_t ckpSeq = seq_;
    uint32_t applied = 0, failed = 0;
    bool damaged = false;
    while (off < (uint32_t)size)
    {
        size_t got = 0;
        const size_t want = (uint32_t)size - off < LOG_MAX ? (uint32_t)size - off : LOG_MAX;
        if (!fs_.pread(h, off, work_, want, got))
        {
            fs_.closeRead(h);
            ioError("reading state.log");
            return false;
        }
        LogType t;
        uint32_t seq;
        const uint8_t *p;
        size_t n;
        const size_t len = parseLog(work_, got, t, seq, p, n);
        if (!len)
        {
            const bool incomplete =
                got < LOG_HEAD + 4 || (work_[0] <= 32 && off + LOG_HEAD + work_[0] + 4 > (uint32_t)size);
            damaged = !incomplete;
            break;
        }
        if (seq > ckpSeq)
        {
            if (seq != seq_ + 1 && seq_ != ckpSeq)
            {
                logf(1, "Store: state log seq gap (%" PRIu32 " after %" PRIu32 ")", seq, seq_);
            }
            if (applyLog(t, p, n, now, false))
            {
                applied++;
            }
            else
            {
                failed++;
            }
            seq_ = seq;
        }
        off += (uint32_t)len;
    }
    fs_.closeRead(h);
    logBytes_ = off;
    if (off < (uint32_t)size)
    {
        logTorn_ = true; // a checkpoint at the end of open() starts a new log
        if (damaged)
        {
            st_.alarmStateLost = true;
            st_.alarmCorrupt = true;
            st_.corruptBytes += (uint32_t)size - off;
            snprintf(st_.lastError, sizeof(st_.lastError), "state.log damaged");
            logf(2, "Store: state.log DAMAGED at %" PRIu32 " of %ld bytes - every part not final becomes unknown",
                 off, size);
        }
        else
        {
            // A cut write, or a damaged length byte of the last record
            // pointing past the end (indistinguishable: the one-record
            // window of design 4.6): dropped and counted
            st_.tornTails++;
            st_.logTornRecords++;
            logf(1, "Store: state.log: incomplete last record at %" PRIu32 " of %ld bytes dropped (%" PRIu32
                    " so far)",
                 off, size, st_.logTornRecords);
        }
    }
    if (failed)
    {
        logf(1, "Store: %" PRIu32 " state log records did not apply", failed);
    }
    logf(0, "Store: state log replayed, %" PRIu32 " records", applied);
    return true;
}

namespace
{
// Streams the checkpoint into a file in chunks of the scratch buffer (each
// its own Fs call, so the flash permit is released in between)
struct CkpWriter
{
    MessageStore *store;
    Fs &fs;
    uint8_t *buf;
    size_t cap;
    size_t used = 0;
    bool created = false;
    bool ok = true;
    uint32_t crc = 0;
    bool inBody = false;
    uint32_t *writes;

    void put(const void *d, size_t n)
    {
        const uint8_t *p = (const uint8_t *)d;
        if (inBody)
        {
            crc = crc32(p, n, crc);
        }
        while (n && ok)
        {
            const size_t k = n < cap - used ? n : cap - used;
            memcpy(buf + used, p, k);
            used += k;
            p += k;
            n -= k;
            if (used == cap)
            {
                flush();
            }
        }
    }
    void u16(uint16_t v)
    {
        uint8_t b[2];
        putLe16(b, v);
        put(b, 2);
    }
    void u32(uint32_t v)
    {
        uint8_t b[4];
        putLe32(b, v);
        put(b, 4);
    }
    void flush()
    {
        if (!ok || used == 0)
        {
            return;
        }
        (*writes)++;
        ok = created ? fs.append(CKP_TMP, buf, used) : fs.create(CKP_TMP, buf, used);
        created = true;
        used = 0;
    }
};
} // namespace

bool MessageStore::checkpoint()
{
    closeCached();
    size_t nOut = 0, nRep = 0;
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        nOut += outbox_.slot(i).id != 0;
    }
    for (size_t i = 0; i < Reports::CAPACITY; i++)
    {
        nRep += reports_.slot(i).id != 0;
    }
    // Version 1 (0.4.0's) while the event queue is in its initial state -
    // no id handed out, no channel on: a 0.5.0 whose notifications were
    // never used stays downgrade-compatible (design 5.7)
    const bool withEvents = whq_.nextId() != 1 || whq_.channels() != 0;
    const uint32_t bodyLen = (uint32_t)(CKP_COUNTERS + 2 + nOut * sizeof(OutEntry) + 2 + nRep * sizeof(RepEntry) + 2 +
                                        Idem::CAPACITY * sizeof(IdemEntry) + Cost::SLOTS * sizeof(Cost::Counter) +
                                        (withEvents ? whq_.encodedSize() : 0));
    CkpWriter w{this, fs_, work_, sizeof(work_), 0, false, true, 0, false, &st_.fsWrites};
    w.u32(MAGIC_CKP);
    w.u16(withEvents ? CKP_VERSION : 1);
    w.u16(0);
    w.u32(seq_);
    w.u32(bodyLen);
    w.inBody = true;
    w.u32(st_.reportsDropped);
    w.u32(st_.reportsMatched);
    w.u32(st_.reportsUnmatched);
    w.u32(st_.partsSent);
    w.u32(nextOutId_);
    w.u32(st_.archived);
    w.u32(st_.enqueued);
    w.u32(nextInId_);
    w.u16((uint16_t)nOut);
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        const OutEntry &e = outbox_.slot(i);
        if (e.id)
        {
            w.put(&e, sizeof(e));
        }
    }
    w.u16((uint16_t)nRep);
    for (size_t i = 0; i < Reports::CAPACITY; i++)
    {
        const RepEntry &e = reports_.slot(i);
        if (e.id)
        {
            w.put(&e, sizeof(e));
        }
    }
    w.u16(idem_.head());
    w.put(idem_.raw(), Idem::CAPACITY * sizeof(IdemEntry));
    w.put(cost_.raw(), Cost::SLOTS * sizeof(Cost::Counter));
    if (withEvents)
    {
        uint8_t qs[EventQueue::STATE_BYTES];
        Put qp(qs, sizeof(qs));
        whq_.encode(qp);
        w.put(qs, qp.size());
        for (size_t i = 0; i < whq_.count(); i++)
        {
            w.put(&whq_.entry(i), sizeof(QEvent));
        }
    }
    w.inBody = false;
    w.u32(w.crc);
    w.flush();
    if (!w.ok)
    {
        ioError("writing state.tmp");
        return false;
    }
    fault("ckp.tmp");
    if (!fsRename(CKP_TMP, CKP))
    {
        ioError("renaming state.ckp");
        return false;
    }
    fault("ckp.renamed");
    if (!fsRemove(LOG))
    {
        ioError("removing state.log");
    }
    logBytes_ = 0;
    logTorn_ = false;
    st_.checkpoints++;
    return true;
}

bool MessageStore::loadCheckpoint(const Clock &now)
{
    resetState();
    seq_ = 0;
    const long size = fs_.size(CKP);
    if (size == Fs::IO_ERROR)
    {
        ioError("the size of state.ckp");
        return false;
    }
    if (size < 0)
    {
        return true; // none yet
    }
    const int h = fs_.openRead(CKP);
    if (h < 0)
    {
        ioError("opening state.ckp");
        return false;
    }
    uint32_t off = 0;
    uint32_t crc = 0;
    bool ok = true, io = false;
    auto rd = [&](void *dst, size_t n, bool body) {
        size_t got = 0;
        if (!ok)
        {
            return;
        }
        if (!fs_.pread(h, off, dst, n, got))
        {
            ok = false;
            io = true; // a read error is no damage: nothing concluded, retried
            return;
        }
        if (got != n)
        {
            ok = false;
            return;
        }
        off += (uint32_t)n;
        if (body)
        {
            crc = crc32(dst, n, crc);
        }
    };
    uint8_t head[CKP_HEAD];
    rd(head, sizeof(head), false);
    const uint32_t ckpSeq = le32(head + 8);
    const uint32_t bodyLen = le32(head + 12);
    const uint16_t version = le16(head + 4);
    ok = ok && le32(head) == MAGIC_CKP && (version == 1 || version == CKP_VERSION) &&
         (uint32_t)size == CKP_HEAD + bodyLen + 4;
    uint8_t c[CKP_COUNTERS];
    rd(c, sizeof(c), true);
    uint8_t n2[2];
    rd(n2, 2, true);
    const uint16_t nOut = le16(n2);
    ok = ok && nOut <= Outbox::CAPACITY;
    for (uint16_t i = 0; ok && i < nOut; i++)
    {
        OutEntry e;
        rd(&e, sizeof(e), true);
        OutEntry *d = ok ? outbox_.add(e.id) : nullptr;
        if (!d)
        {
            ok = false;
            break;
        }
        *d = e;
        d->nextTryUp = 0;
        if (d->flags & OutEntry::F_TIME_UPTIME)
        {
            d->createdAt = now.uptimeS; // the TTL starts again (no wall clock)
        }
    }
    rd(n2, 2, true);
    const uint16_t nRep = le16(n2);
    ok = ok && nRep <= Reports::CAPACITY;
    for (uint16_t i = 0; ok && i < nRep; i++)
    {
        rd(&reports_.slot(i), sizeof(RepEntry), true);
    }
    reports_.recount();
    rd(n2, 2, true);
    idem_.head() = le16(n2) % Idem::CAPACITY;
    rd(idem_.raw(), Idem::CAPACITY * sizeof(IdemEntry), true);
    rd(cost_.raw(), Cost::SLOTS * sizeof(Cost::Counter), true);
    if (ok && version >= 2)
    {
        uint8_t qs[EventQueue::STATE_BYTES];
        rd(qs, sizeof(qs), true);
        Get qg(qs, sizeof(qs));
        size_t n = 0;
        ok = ok && whq_.decodeState(qg, n);
        for (size_t i = 0; ok && i < n; i++)
        {
            QEvent e;
            rd(&e, sizeof(e), true);
            whq_.putEntry(e);
        }
    }
    uint8_t t[4];
    rd(t, 4, false);
    fs_.closeRead(h);
    if (io)
    {
        resetState();
        ioError("reading state.ckp");
        return false;
    }
    if (!ok || le32(t) != crc)
    {
        resetState();
        st_.alarmStateLost = true;
        snprintf(st_.lastError, sizeof(st_.lastError), "state.ckp damaged");
        logf(2, "Store: state.ckp is DAMAGED - the outbox is rebuilt from ob/ (every part unknown: never sent again)");
        return false;
    }
    seq_ = ckpSeq;
    st_.reportsDropped = le32(c);
    st_.reportsMatched = le32(c + 4);
    st_.reportsUnmatched = le32(c + 8);
    st_.partsSent = le32(c + 12);
    if (le32(c + 16) > nextOutId_)
    {
        nextOutId_ = le32(c + 16);
    }
    st_.archived = le32(c + 20);
    st_.enqueued = le32(c + 24);
    if (le32(c + 28) > nextInId_)
    {
        nextInId_ = le32(c + 28); // ids never go back
    }
    return true;
}

namespace
{
struct ObList
{
    uint32_t *ids;
    size_t cap;
    size_t n;
    bool overflow;
};

void listOb(void *ctx, const char *name, long)
{
    ObList &x = *(ObList *)ctx;
    uint32_t id;
    if (!parseDec(name, id))
    {
        return;
    }
    if (x.n < x.cap)
    {
        x.ids[x.n++] = id;
    }
    else
    {
        x.overflow = true;
    }
}
} // namespace

// The state was lost (damaged checkpoint or state log): the outbox as far
// as it was read stays, every part not final becomes unknown (it may have
// been sent after the damaged record: never sent again), and every ob/
// message without an entry comes back with its parts unknown. Archived
// as such; no ob/ file is deleted as "never accepted" this boot
bool MessageStore::markStateLost(const Clock &now)
{
    stateLost_ = true;
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        OutEntry &e = outbox_.slot(i);
        for (size_t k = 0; e.id && k < e.parts; k++)
        {
            if (e.part(k) == Part::Queued || e.part(k) == Part::Sending)
            {
                e.set(k, Part::Unknown, e.attempts(k));
            }
        }
    }
    uint32_t *ids = (uint32_t *)(void *)work_;
    ObList l{ids, sizeof(work_) / sizeof(uint32_t), 0, false};
    if (!fs_.list(DIR_OB, listOb, &l))
    {
        ioError("listing ob/");
        return false;
    }
    for (size_t k = 0; k < l.n; k++)
    {
        const uint32_t id = ids[k];
        if (id >= nextOutId_)
        {
            nextOutId_ = id + 1;
        }
        if (outbox_.find(id))
        {
            continue;
        }
        char p[32];
        obPath(p, sizeof(p), id);
        size_t n = 0, len = 0;
        bool io = false;
        OutView v;
        const uint8_t *b = readWhole(p, rec_, sizeof(rec_), n, &io) ? unwrapFile(rec_, n, MAGIC_OB, len) : nullptr;
        if (io)
        {
            ioError("reading ob/ after a state loss");
            return false;
        }
        if (!b || !parseOut(b, len, v))
        {
            st_.alarmCorrupt = true;
            logf(2, "Store: ob/%" PRIu32 " unreadable after a state loss - kept, not sent", id);
            continue;
        }
        OutEntry *e = outbox_.add(id);
        if (!e)
        {
            logf(2, "Store: outbox full while rebuilding after a state loss - ob/%" PRIu32 " kept", id);
            continue;
        }
        e->createdAt = v.createdAt ? v.createdAt : now.uptimeS;
        e->flags = (uint8_t)(v.flags | (v.createdAt ? 0 : OutEntry::F_TIME_UPTIME));
        e->ttlMin = v.ttlMin;
        e->validityMin = v.validityMin;
        e->keyId = v.keyId;
        e->parts = v.parts;
        for (size_t i = 0; i < v.parts; i++)
        {
            e->set(i, Part::Unknown, 0);
            e->sentOff[i] = OutEntry::NO_TIME;
        }
    }
    // Written down at once (and a new log started)
    return checkpoint();
}

bool MessageStore::syncSidecarReports(uint32_t id, uint32_t seg, uint32_t ordinal)
{
    char sp[40];
    sidecarPath(sp, sizeof(sp), seg);
    for (size_t k = 0; k < Reports::CAPACITY; k++)
    {
        const RepEntry &r = reports_.slot(k);
        if (r.id != id || !r.finalStatus() || r.part >= MAX_PARTS)
        {
            continue;
        }
        if (!fsWriteAt(sp, ordinal * SIDECAR_ENTRY + 4 + r.part, &r.status, 1))
        {
            ioError("writing a report into a sidecar");
            return false;
        }
    }
    return true;
}

// --- reconciliation (design 4.5) -------------------------------------------------------------

bool MessageStore::reconcileOutbox(const Clock &now)
{
    // ob/ files present
    uint32_t *ids = (uint32_t *)(void *)work_;
    ObList l{ids, sizeof(work_) / sizeof(uint32_t), 0, false};
    if (!fs_.list(DIR_OB, listOb, &l))
    {
        ioError("listing ob/");
        return false;
    }
    // 1. ob/<id> without its queued record: the client got no 202 (its id
    //    stays used: meta is written with the new high-water mark). Not
    //    after a state loss: then the record may be what was lost
    bool burned = false;
    for (size_t k = 0; k < l.n; k++)
    {
        if (ids[k] >= nextOutId_)
        {
            nextOutId_ = ids[k] + 1; // never reused
            burned = true;
        }
        if (!outbox_.find(ids[k]) && !stateLost_)
        {
            char p[32];
            obPath(p, sizeof(p), ids[k]);
            logf(1, "Store: ob/%" PRIu32 " without a queued record - deleted (never accepted)", ids[k]);
            fsRemove(p);
            st_.reconciled++;
            burned = true;
        }
    }
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        OutEntry &e = outbox_.slot(i);
        if (!e.id)
        {
            continue;
        }
        // 2. Snapshot already archived (crash before "archived"): keep the
        //    archive. Any out/ segment whose id range holds it (archiving
        //    may have gone on in a newer segment)
        if (e.final())
        {
            uint32_t seg = 0;
            int found = -1;
            for (size_t si = 0; si < Segments::CAPACITY && found < 0; si++)
            {
                const SegSum &sum = segs_.slot(si);
                if (!sum.seg || sum.stream() != Stream::Out || e.id < sum.minId || e.id > sum.maxId)
                {
                    continue;
                }
                const long sideN = sidecarCount(sum.seg);
                if (sideN == Fs::IO_ERROR)
                {
                    ioError("the size of a sidecar");
                    return false;
                }
                for (long k = sideN; k-- > 0 && found < 0;)
                {
                    SideEntry s;
                    if (!readSidecar(sum.seg, (uint32_t)k, s))
                    {
                        ioError("reading a sidecar");
                        return false;
                    }
                    if (s.id == e.id)
                    {
                        found = (int)k;
                        seg = sum.seg;
                    }
                }
            }
            if (found >= 0)
            {
                uint8_t pl[10];
                putLe32(pl, e.id);
                putLe32(pl + 4, seg);
                putLe16(pl + 8, (uint16_t)found);
                const uint32_t id = e.id;
                // Reports that came while it was half archived go into its
                // sidecar entry before "archived" drops them from RAM
                if (!syncSidecarReports(id, seg, (uint32_t)found) || !logRecord(LogType::Archived, pl, sizeof(pl)))
                {
                    return false;
                }
                applyLog(LogType::Archived, pl, sizeof(pl), now, true);
                char p[32];
                obPath(p, sizeof(p), id);
                fsRemove(p);
                st_.reconciled++;
                logf(1, "Store: message %" PRIu32 " was archived already - outbox entry dropped", id);
                continue;
            }
        }
        // 3. A part still sending: unknown (design 3.5)
        const int s = e.sendingPart();
        if (s >= 0)
        {
            applyRestart(e);
            if (!logPart(e, (size_t)s, 0, 0))
            {
                return false;
            }
            // Counted like a replayed unknown part (applyLog): it may have been sent
            cost_.count(e.keyId, now.epoch);
            st_.reconciled++;
            logf(1, "Store: message %" PRIu32 " part %d was being sent at the restart - unknown", e.id, s + 1);
        }
        // 4. ob/<id> missing: failed (storage)
        bool present = false;
        for (size_t k = 0; k < l.n && !present; k++)
        {
            present = ids[k] == e.id;
        }
        if (!present && !l.overflow && !(e.flags & OutEntry::F_NO_CONTENT))
        {
            e.flags |= OutEntry::F_NO_CONTENT;
            st_.alarmMissingOb = true;
            const int q = e.nextPart();
            if (q >= 0)
            {
                applyPart(e, (size_t)q, Part::Failed, e.attempts((size_t)q), 0, STORAGE_ERROR, 0);
                if (!logPart(e, (size_t)q, 0, 0))
                {
                    return false;
                }
            }
            st_.reconciled++;
            logf(2, "Store: ob/%" PRIu32 " is missing - the message failed (storage)", e.id);
        }
    }
    // Last: writeMeta() uses work_, which holds the ob/ list until here
    return !burned || writeMeta();
}

// One pass over reasm/: parts not in the index yet are added; a part that
// does not fit (the index full, or another part with the same group and
// sequence) ends the pass with conflict = the group to close first (its
// snapshot frees the slots; the file list in work_ is gone then, so the
// next pass lists again). false = I/O error
bool MessageStore::loadReasmPass(const Clock &now, uint32_t &conflict)
{
    conflict = 0;
    struct L
    {
        uint64_t names[Reasm::CAPACITY * 2];
        size_t n;
        bool overflow;
    };
    static_assert(sizeof(L) <= sizeof(work_), "reasm list in the scratch buffer");
    L &l = *new (work_) L(); // ~1 kB in the scratch buffer, not on the task stack
    if (!fs_.list(
            DIR_REASM,
            [](void *ctx, const char *name, long) {
                L &x = *(L *)ctx;
                if (strlen(name) != 16)
                {
                    return;
                }
                uint64_t v = 0;
                for (int i = 0; i < 16; i++)
                {
                    const char c = name[i];
                    const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                    if (d < 0)
                    {
                        return;
                    }
                    v = v << 4 | (uint64_t)d;
                }
                if (x.n < sizeof(x.names) / sizeof(x.names[0]))
                {
                    x.names[x.n++] = v;
                }
                else
                {
                    x.overflow = true;
                }
            },
            &l))
    {
        ioError("listing reasm/");
        return false;
    }
    for (size_t k = 0; k < l.n; k++)
    {
        if (reasm_.hasHash(l.names[k]))
        {
            continue; // loaded by an earlier pass
        }
        char p[48];
        reasmPath(p, sizeof(p), l.names[k]);
        size_t n = 0, len = 0;
        bool io = false;
        InView v;
        const uint8_t *b = readWhole(p, rec_, sizeof(rec_), n, &io) ? unwrapFile(rec_, n, MAGIC_PART, len) : nullptr;
        if (io)
        {
            ioError("reading a reasm/ part");
            return false; // nothing concluded: the open is retried
        }
        Pdu::Decoded m;
        const bool good = b && parseIn(b, len, v) && v.kind == InKind::Part && v.parts == 1 &&
                          Pdu::decodeTpdu(v.tpdu[0], v.len[0], m, nullptr, 0) == Pdu::Error::None &&
                          m.concat.present && tpduHash(v.tpdu[0], v.len[0]) == l.names[k];
        if (!good && fs_.size(p) == 0)
        {
            // Empty (size 0, decided on the size: an oversized, vanished or
            // garbled file keeps the alarm below): a create cut by a restart
            // (LittleFS commits a new file's entry at open, its data at
            // close). Never acknowledged, so the modem still holds the part:
            // no damage (M7)
            st_.tornTails++;
            logf(1, "Store: reasm/%016" PRIx64 " empty (a write cut by a restart) - deleted", l.names[k]);
            fsRemove(p);
            st_.reconciled++;
            continue;
        }
        if (!good)
        {
            // Damaged (it was acknowledged: the modem deleted it): counted
            st_.alarmCorrupt = true;
            st_.corruptBytes += (uint32_t)n;
            logf(2, "Store: reasm/%016" PRIx64 " damaged - deleted", l.names[k]);
            fsRemove(p);
            st_.reconciled++;
            continue;
        }
        // Already in the archive (crash after the group snapshot)
        if (dedup_.has(l.names[k]))
        {
            fsRemove(p);
            st_.reconciled++;
            continue;
        }
        const uint32_t g = groupKey(m.address.text, m.concat.ref, m.concat.ref16, m.concat.total);
        if (reasm_.find(g, m.concat.seq) >= 0)
        {
            conflict = g;
            return true;
        }
        if (reasm_.full())
        {
            conflict = reasm_.oldestGroup();
            return true;
        }
        // The 1 h timeout keeps counting across the restart when both clocks are known
        uint32_t since = now.uptimeS;
        if (now.valid() && v.receivedAt && now.epoch > v.receivedAt)
        {
            const uint32_t age = now.epoch - v.receivedAt;
            since = age < now.uptimeS ? now.uptimeS - age : 0;
        }
        reasm_.add(l.names[k], g, m.concat.seq, m.concat.total, since);
    }
    if (l.overflow)
    {
        logf(1, "Store: more files in reasm/ than listed at once - the rest at the next boot");
    }
    return true;
}

bool MessageStore::loadReasm(const Clock &now)
{
    reasm_.clear();
    for (int pass = 0; pass < 2 * (int)Reasm::CAPACITY; pass++)
    {
        uint32_t conflict = 0;
        if (!loadReasmPass(now, conflict))
        {
            return false;
        }
        if (!conflict)
        {
            return true;
        }
        if (!closeGroup(conflict, now))
        {
            return false;
        }
    }
    return true;
}

// --- open ------------------------------------------------------------------------------------

bool MessageStore::open(const Clock &now, uint64_t freshInstanceId)
{
    closeCached();
    ready_ = false;
    const Stats keep = st_;
    st_ = Stats();
    st_.fsWrites = keep.fsWrites;
    st_.fsBytes = keep.fsBytes;
    segs_.clear();
    dedup_.clear();
    reasm_.clear();
    flight_ = Flight();
    for (auto &h : half_)
    {
        h = Arch();
    }
    open_[0] = open_[1] = OpenSeg();
    bootUptime_ = now.uptimeS;
    nextInId_ = nextOutId_ = nextSeg_ = 1;
    instanceId_ = 0;
    unackedEvicted_ = evictions_ = 0;
    eventCeil_ = 0;
    countedSeg_ = 0;
    idLost_[0] = idLost_[1] = idLostMax_[0] = idLostMax_[1] = 0;
    baseSeg_[0] = baseSeg_[1] = baseSeq_[0] = baseSeq_[1] = baseId_[0] = baseId_[1] = 0;
    stateLost_ = false;
    acksRaised_ = false;
    for (int i = 0; i < (int)Step::Count; i++)
    {
        holdOn_[i] = false;
    }
    sendHoldUntil_ = 0;

    fs_.mkdir(ROOT);
    fs_.mkdir(DIR_OB);
    fs_.mkdir(DIR_IN);
    fs_.mkdir(DIR_OUT);
    fs_.mkdir(DIR_REASM);
    fs_.remove(META_TMP);
    fs_.remove(ACKS_TMP);
    fs_.remove(CKP_TMP);

    bool fresh = false;
    const Load meta = loadMeta();
    if (meta == Load::Io)
    {
        ioError("reading meta");
        return false; // nothing concluded: retried
    }
    if (meta != Load::Ok)
    {
        segs_.clear();
        unackedEvicted_ = evictions_ = countedSeg_ = 0;
        if (meta == Load::Damaged)
        {
            logf(2, "Store: meta damaged - rebuilt from the archive (new instance id)");
            st_.alarmCorrupt = true;
        }
        instanceId_ = freshInstanceId;
        fresh = true;
    }
    if (!scanSegments(now))
    {
        return false;
    }
    // An eviction of in/ cut after its unacknowledged messages were counted
    if (countedSeg_ && segs_.find(countedSeg_) && unackedEvicted_)
    {
        st_.alarmUnacked = true;
    }
    // Ids never go back: the archive's newest ids (and above a damaged
    // tail: after this loop)
    bool floorRaised = false;
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        const SegSum &s = segs_.slot(i);
        if (!s.seg || !s.maxId)
        {
            continue;
        }
        uint32_t &next = s.stream() == Stream::In ? nextInId_ : nextOutId_;
        if (s.maxId >= next)
        {
            next = s.maxId + 1;
        }
    }
    // A damaged segment end may have held ids above everything readable:
    // floor = the highest id the data shows (every segment's records, the
    // id before the open segment) + 1 + the lost ones. Computed from the
    // data only - never from the next id of meta, which holds this floor
    // after the first boot - so every boot finds the same floor and the
    // next id is raised to it at most once (idempotent)
    for (int si = 0; si < 2; si++)
    {
        if (!idLost_[si])
        {
            continue;
        }
        uint32_t known = idLostMax_[si];
        for (size_t i = 0; i < Segments::CAPACITY; i++)
        {
            const SegSum &s = segs_.slot(i);
            if (s.seg && (int)s.stream() == si && s.maxId > known)
            {
                known = s.maxId;
            }
        }
        const uint32_t floor = known + 1 + idLost_[si];
        uint32_t &next = si == (int)Stream::In ? nextInId_ : nextOutId_;
        if (next < floor)
        {
            next = floor;
            floorRaised = true;
        }
    }
    if (!rebuildDedup())
    {
        return false;
    }
    const bool ckpOk = loadCheckpoint(now);
    if (!ckpOk && !st_.alarmStateLost)
    {
        return false;
    }
    if (!replayLog(now))
    {
        return false;
    }
    if (st_.alarmStateLost)
    {
        // The state (a damaged checkpoint, or the log damaged mid-file) may
        // have lost event ids that were handed out: the next id goes to the
        // reserved ceiling in meta, above every id ever handed out (never
        // reused; the queued events go, counted as dropped). A store from
        // before the ceiling existed (0): the clock if valid
        const uint32_t floor = eventCeil_ ? eventCeil_ : now.epoch;
        if (floor > whq_.nextId())
        {
            logf(1, "Store: state lost - event ids continue at %" PRIu32, floor);
            whq_.raiseNextId(floor, (uint8_t)(wantChannels_ | whq_.channels()));
        }
    }
    // Pending reports of segments that are gone
    for (size_t i = 0; i < Reports::CAPACITY; i++)
    {
        RepEntry &r = reports_.slot(i);
        if (r.id && r.archived() && !segs_.find(r.seg))
        {
            reports_.remove(&r);
        }
    }
    // Before anything assigns an id (the acks file raises the next id)
    const Load acks = loadAcks();
    if (acks == Load::Io)
    {
        ioError("reading acks");
        return false;
    }
    if (acks == Load::Damaged)
    {
        st_.alarmCorrupt = true;
        logf(2, "Store: acks damaged - every received message counts as unacknowledged");
    }
    if (st_.alarmStateLost && !markStateLost(now))
    {
        return false;
    }
    if (!reconcileOutbox(now) || !loadReasm(now))
    {
        return false;
    }
    // meta keeps a next id raised by this boot (the resync's id ceiling);
    // a boot that raised nothing writes nothing
    if ((fresh || floorRaised || acksRaised_) && !writeMeta())
    {
        return false;
    }
    if ((logTorn_ || logBytes_ > LOG_CHECKPOINT_BYTES) && !checkpoint())
    {
        return false;
    }
    // Notifications: the enabled channels of the settings (logged when
    // they changed while the gateway was off), then the sms.received a
    // power cut may have lost: an event is logged right after its
    // snapshot, one message at a time, so at most the newest message can
    // miss its event (its id is then exactly one above the last one
    // decided). A larger gap means the messages came while no channel
    // wanted them: nothing is sent for those
    if (whq_.channels() != wantChannels_)
    {
        logChannels();
    }
    if (nextInId_ > 1 && nextInId_ - 1 == whq_.lastInId() + 1 && wants(Notify::Ev::SmsReceived))
    {
        logf(1, "Store: message %" PRIu32 " had no sms.received event (power cut) - queued now", nextInId_ - 1);
        queueEvent(Notify::Ev::SmsReceived, nextInId_ - 1, 0, now);
    }
    whq_.setLastInId(nextInId_ - 1);
    ready_ = true;
    logf(0,
         "Store: ready - in %u segments (next id %" PRIu32 "), out %u segments (next id %" PRIu32
         "), outbox %u, reasm %u, pending reports %u, reconciled %" PRIu32,
         (unsigned)segs_.count(Stream::In), nextInId_, (unsigned)segs_.count(Stream::Out), nextOutId_,
         (unsigned)outbox_.count(), (unsigned)reasm_.count(), (unsigned)reports_.count(), st_.reconciled);
    return true;
}

namespace
{
struct RmCtx
{
    char names[32][Fs::NAME_LEN + 1];
    size_t n;
    bool more;
};

void collect(void *ctx, const char *name, long)
{
    RmCtx &c = *(RmCtx *)ctx;
    if (c.n < 32)
    {
        snprintf(c.names[c.n++], Fs::NAME_LEN + 1, "%s", name);
    }
    else
    {
        c.more = true;
    }
}
} // namespace

bool MessageStore::wipe(const Clock &now, uint64_t freshInstanceId)
{
    ready_ = false;
    static_assert(sizeof(RmCtx) <= sizeof(work_), "wipe list in the scratch buffer");
    RmCtx &c = *new (work_) RmCtx(); // 2 kB in the scratch buffer, not on the task stack
    const char *const dirs[] = {DIR_OB, DIR_IN, DIR_OUT, DIR_REASM};
    bool ok = true;
    for (const char *d : dirs)
    {
        do
        {
            c.n = 0;
            c.more = false;
            if (!fs_.list(d, collect, &c))
            {
                ok = false;
                break;
            }
            for (size_t i = 0; i < c.n; i++)
            {
                char p[64];
                snprintf(p, sizeof(p), "%s/%s", d, c.names[i]);
                ok = fsRemove(p) && ok;
            }
        } while (c.more && ok);
    }
    const char *const files[] = {META, META_TMP, ACKS, ACKS_TMP, LOG, CKP, CKP_TMP};
    for (const char *f : files)
    {
        ok = fsRemove(f) && ok;
    }
    if (!ok)
    {
        ioError("wiping the message store");
        return false;
    }
    logf(1, "Store: message store wiped");
    return open(now, freshInstanceId);
}

// --- inbound ---------------------------------------------------------------------------------

MessageStore::InResult MessageStore::storeInbound(const uint8_t *tpdu, size_t n, uint8_t origin, const Clock &now,
                                                  uint32_t *id)
{
    if (!ready_)
    {
        return InResult::NotReady;
    }
    if (n == 0 || n > Pdu::MAX_TPDU)
    {
        return InResult::Duplicate; // cannot happen (validated by the modem task): nothing to keep
    }
    const uint64_t h = tpduHash(tpdu, n);
    if (dedup_.has(h) || reasm_.hasHash(h))
    {
        st_.duplicates++;
        return InResult::Duplicate;
    }
    Pdu::Decoded m;
    const Pdu::Error e = Pdu::decodeTpdu(tpdu, n, m, nullptr, 0);
    if (e == Pdu::Error::None && m.kind == Pdu::Kind::StatusReport)
    {
        return applyReport(m, tpdu, n, origin, h, now);
    }
    if (e == Pdu::Error::None && m.concat.present && m.concat.total > 1 && m.concat.seq >= 1 &&
        m.concat.seq <= m.concat.total)
    {
        return storePart(m, tpdu, n, origin, h, now);
    }
    // A single message (or one that does not decode: kept raw)
    return storeSnapshot(InKind::Message, tpdu, n, origin, h, now, id);
}

MessageStore::InResult MessageStore::storeSnapshot(InKind kind, const uint8_t *tpdu, size_t n, uint8_t origin,
                                                   uint64_t hash, const Clock &now, uint32_t *id)
{
    if (!ensureRoom(Stream::In, REC_HEADER + IN_HEAD + 1 + n, now))
    {
        return InResult::IoError;
    }
    uint8_t *body = rec_ + REC_HEADER;
    const uint32_t newId = kind == InKind::Report ? 0 : nextInId_;
    size_t len = putInHead(body, kind, now.valid() ? 1 : 0, origin, 1, newId, now.epoch);
    len = addInPart(body, len, MAX_RECORD - REC_HEADER, tpdu, n);
    uint32_t off = 0;
    if (!len || !appendRecord(Stream::In, rec_, len, off))
    {
        return InResult::IoError;
    }
    SegSum *sum = segs_.find(open_[(int)Stream::In].seg);
    if (newId)
    {
        nextInId_++;
        acks_.fresh(newId);
        if (sum)
        {
            sum->addId(newId);
        }
        st_.stored++;
    }
    if (sum && dayOf(now.epoch) > sum->newestDay)
    {
        sum->newestDay = dayOf(now.epoch);
    }
    dedup_.add(hash);
    if (newId)
    {
        noteReceived(newId, now);
    }
    if (id)
    {
        *id = newId;
    }
    return kind == InKind::Report ? InResult::Report : InResult::Stored;
}

MessageStore::InResult MessageStore::storePart(const Pdu::Decoded &m, const uint8_t *tpdu, size_t n, uint8_t origin,
                                               uint64_t hash, const Clock &now)
{
    const uint32_t g = groupKey(m.address.text, m.concat.ref, m.concat.ref16, m.concat.total);
    // The same part again with other content (the sender reused the reference)
    if (reasm_.find(g, m.concat.seq) >= 0 && !closeGroup(g, now))
    {
        return InResult::IoError;
    }
    if (reasm_.full() && !closeGroup(reasm_.oldestGroup(), now))
    {
        return InResult::IoError;
    }
    uint8_t *body = work_ + FILE_HEAD;
    size_t len = putInHead(body, InKind::Part, now.valid() ? 1 : 0, origin, 1, 0, now.epoch);
    len = addInPart(body, len, sizeof(work_) - FILE_HEAD, tpdu, n);
    const size_t fileLen = wrapFile(work_, MAGIC_PART, len);
    char p[48];
    reasmPath(p, sizeof(p), hash);
    if (!fsCreate(p, work_, fileLen))
    {
        ioError("writing a reasm/ part");
        return InResult::IoError;
    }
    reasm_.add(hash, g, m.concat.seq, m.concat.total, now.uptimeS);
    st_.stored++;
    // Complete, or as many parts as one snapshot holds
    if (reasm_.complete(g, m.concat.total) || reasm_.partsOf(g) >= MAX_IN_PARTS)
    {
        closeGroup(g, now); // a failure leaves the parts in reasm/ (housekeeping retries)
    }
    return InResult::Stored;
}

// Writes the group's parts (up to MAX_IN_PARTS, in seq order) as one in/
// snapshot, then deletes their files
bool MessageStore::closeGroup(uint32_t group, const Clock &now)
{
    uint8_t slots[MAX_IN_PARTS];
    const size_t k = reasm_.ordered(group, slots, MAX_IN_PARTS);
    if (k == 0)
    {
        return true;
    }
    const uint8_t total = reasm_.slot(slots[0]).total;
    bool complete = k == total && reasm_.partsOf(group) == total;
    uint8_t *body = rec_ + REC_HEADER;
    const uint32_t newId = nextInId_;
    size_t len = IN_HEAD;
    uint32_t received = 0;
    uint8_t flags = 0, origin = 0;
    size_t used = 0; // slots[0..used) are in the snapshot
    for (size_t i = 0; i < k; i++)
    {
        char p[48];
        reasmPath(p, sizeof(p), reasm_.slot(slots[i]).hash);
        size_t n = 0, bl = 0;
        bool io = false;
        InView v;
        const uint8_t *b =
            readWhole(p, work_, sizeof(work_), n, &io) ? unwrapFile(work_, n, MAGIC_PART, bl) : nullptr;
        if (io)
        {
            ioError("reading a reasm/ part");
            hold(Step::Reasm, now);
            return false;
        }
        if (!b || !parseIn(b, bl, v) || v.parts != 1)
        {
            // Damaged: deleted, the rest of the group stored as incomplete
            st_.alarmCorrupt = true;
            st_.corruptBytes += (uint32_t)n;
            logf(2, "Store: reasm/%016" PRIx64 " damaged - deleted, its group stored incomplete",
                 reasm_.slot(slots[i]).hash);
            fsRemove(p);
            reasm_.removeSlot(slots[i]);
            complete = false;
            continue;
        }
        if (used == 0 || (v.receivedAt && v.receivedAt < received))
        {
            received = v.receivedAt;
            flags = v.flags;
            origin = v.origin;
        }
        len = addInPart(body, len, MAX_RECORD - REC_HEADER, v.tpdu[0], v.len[0]);
        if (!len)
        {
            ioError("reasm group too large");
            hold(Step::Reasm, now);
            return false;
        }
        slots[used++] = slots[i];
    }
    if (used == 0)
    {
        return true; // nothing readable left of the group
    }
    putInHead(body, complete ? InKind::Message : InKind::Incomplete, flags, origin, (uint8_t)used, newId, received);
    if (!ensureRoom(Stream::In, REC_HEADER + len, now))
    {
        hold(Step::Reasm, now);
        return false;
    }
    uint32_t off = 0;
    if (!appendRecord(Stream::In, rec_, len, off))
    {
        hold(Step::Reasm, now);
        return false;
    }
    nextInId_++;
    acks_.fresh(newId);
    SegSum *sum = segs_.find(open_[(int)Stream::In].seg);
    if (sum)
    {
        sum->addId(newId);
        if (dayOf(received) > sum->newestDay)
        {
            sum->newestDay = dayOf(received);
        }
    }
    for (size_t i = 0; i < used; i++)
    {
        dedup_.add(reasm_.slot(slots[i]).hash);
    }
    noteReceived(newId, now);
    fault("reasm.snapshot");
    for (size_t i = 0; i < used; i++)
    {
        char p[48];
        reasmPath(p, sizeof(p), reasm_.slot(slots[i]).hash);
        if (fsRemove(p))
        {
            reasm_.removeSlot(slots[i]);
        }
        else
        {
            // Kept as "done" (its hash still counts for dedup), deleted by
            // housekeeping; a restart meanwhile finds its hash in the in/ tail
            reasm_.markDone(slots[i]);
            ioError("deleting a reasm/ part");
        }
        if (i == 0)
        {
            fault("reasm.partdel");
        }
    }
    logf(0, "Store: multi-part message %" PRIu32 " stored (%u of %u parts%s)", newId, (unsigned)used, (unsigned)total,
         complete ? "" : ", incomplete");
    return true;
}

MessageStore::InResult MessageStore::applyReport(const Pdu::Decoded &m, const uint8_t *tpdu, size_t n, uint8_t origin,
                                                 uint64_t hash, const Clock &now)
{
    StatusReport::Key k;
    StatusReport::key(m, COUNTRY_CODE, NATIONAL_DIGITS, k);
    // TP-ST 0x80..0xFF are reserved (23.040 9.2.3.15; StatusReport.h counts
    // them as failed) and would collide with the sidecar's own markers
    // (0xFD..0xFF): stored as 0x7F, "failed"
    if (k.status > 0x7F)
    {
        k.status = 0x7F;
    }
    Reports::Key rk;
    rk.mr = k.mr;
    rk.recipHash = numberHash(k.recipient);
    rk.sctsUtc = k.sctsUtc;
    rk.now = now.epoch;
    RepEntry *e = reports_.match(rk);
    if (e)
    {
        if (e->archived())
        {
            char sp[40];
            sidecarPath(sp, sizeof(sp), e->seg);
            const uint8_t status = k.status;
            if (!fsWriteAt(sp, (uint32_t)e->ordinal * SIDECAR_ENTRY + 4 + e->part, &status, 1))
            {
                ioError("updating a sidecar entry");
                return InResult::IoError;
            }
            fault("report.sidecar");
        }
        uint8_t pl[6];
        putLe32(pl, e->id);
        pl[4] = e->part;
        pl[5] = k.status;
        const uint32_t id = e->id;
        const uint8_t part = e->part;
        if (!logRecord(LogType::Report, pl, sizeof(pl)))
        {
            return InResult::IoError;
        }
        applyLog(LogType::Report, pl, sizeof(pl), now, true);
        st_.reportsMatched++;
        queueEvent(Notify::Ev::SmsStatus, id, 0, now); // live or archived: rendered at send time
        char masked[Numbers::MAX_TEXT];
        Numbers::mask(k.recipient, masked, sizeof(masked));
        logf(0, "Store: report for message %" PRIu32 " part %u (MR %u, %s): 0x%02X", id, (unsigned)part + 1, k.mr,
             masked, k.status);
    }
    else
    {
        st_.reportsUnmatched++;
        char masked[Numbers::MAX_TEXT];
        Numbers::mask(k.recipient, masked, sizeof(masked));
        logf(0, "Store: status report MR %u to %s (0x%02X) matches no sent part - kept in in/", k.mr, masked, k.status);
    }
    fault("report.applied");
    return storeSnapshot(InKind::Report, tpdu, n, origin, hash, now, nullptr);
}

// --- outbound --------------------------------------------------------------------------------

bool MessageStore::logPart(const OutEntry &e, size_t i, uint32_t sentAt, uint32_t recipHash)
{
    uint8_t pl[19];
    putLe32(pl, e.id);
    pl[4] = (uint8_t)i;
    pl[5] = e.st[i];
    pl[6] = e.mr[i];
    putLe16(pl + 7, e.lastError);
    putLe16(pl + 9, e.sentOff[i]);
    putLe32(pl + 11, sentAt);
    putLe32(pl + 15, recipHash);
    return logRecord(LogType::Part, pl, sizeof(pl));
}

MessageStore::EnqResult MessageStore::enqueue(const NewMessage &m, const Clock &now, uint32_t &id)
{
    id = 0;
    if (!ready_)
    {
        return EnqResult::NotReady;
    }
    if (m.count == 0 || m.count > MAX_PARTS || !m.parts || !m.to || strlen(m.to) > TO_MAX ||
        (m.ref && strlen(m.ref) > REF_MAX) || m.ttlMin == 0 || m.ttlMin > 72 * 60 || m.validityMin == 0 ||
        m.validityMin > 72 * 60)
    {
        return EnqResult::Invalid;
    }
    if (m.idemKey && !m.idemChecked)
    {
        const IdemEntry *x = idem_.find(m.idemKey);
        if (x)
        {
            id = x->id;
            return x->body == m.idemBody ? EnqResult::Replay : EnqResult::Conflict;
        }
    }
    if (outbox_.full())
    {
        return EnqResult::Full;
    }
    const uint32_t newId = nextOutId_;
    OutNew o;
    o.flags = (uint8_t)((m.high ? OutEntry::F_HIGH : 0) | (m.report ? OutEntry::F_REPORT : 0) |
                        (now.valid() ? 0 : OutEntry::F_TIME_UPTIME));
    o.encoding = (uint8_t)m.encoding;
    o.id = newId;
    o.createdAt = now.valid() ? now.epoch : 0;
    o.ttlMin = m.ttlMin;
    o.validityMin = m.validityMin;
    o.keyId = m.keyId;
    o.concatRef = m.concatRef;
    o.idemKey = m.idemKey;
    o.idemBody = m.idemBody;
    o.to = m.to;
    o.ref = m.ref ? m.ref : "";
    o.parts = m.count;
    for (size_t i = 0; i < m.count; i++)
    {
        o.tpdu[i] = m.parts[i].tpdu;
        o.len[i] = m.parts[i].len;
    }
    const size_t bl = putOut(rec_ + FILE_HEAD, sizeof(rec_) - FILE_HEAD, o);
    if (!bl)
    {
        return EnqResult::Invalid;
    }
    const size_t fl = wrapFile(rec_, MAGIC_OB, bl);
    char p[32];
    obPath(p, sizeof(p), newId);
    nextOutId_++; // never reused, even when the write fails
    if (!fsCreate(p, rec_, fl))
    {
        ioError("writing ob/");
        fsRemove(p);
        return EnqResult::IoError;
    }
    fault("enqueue.ob");
    uint8_t pl[23];
    putLe32(pl, newId);
    putLe32(pl + 4, now.valid() ? now.epoch : now.uptimeS);
    putLe16(pl + 8, m.ttlMin);
    putLe16(pl + 10, m.validityMin);
    pl[12] = m.count;
    pl[13] = o.flags;
    pl[14] = m.keyId;
    putLe32(pl + 15, m.idemKey);
    putLe32(pl + 19, m.idemBody);
    if (!logRecord(LogType::Queued, pl, sizeof(pl)))
    {
        fsRemove(p);
        return EnqResult::IoError;
    }
    applyLog(LogType::Queued, pl, sizeof(pl), now, true);
    id = newId;
    char masked[Numbers::MAX_TEXT];
    Numbers::mask(m.to, masked, sizeof(masked));
    logf(0, "Store: message %" PRIu32 " queued to %s, %u parts%s", newId, masked, (unsigned)m.count,
         m.report ? ", report" : "");
    return EnqResult::Ok;
}

bool MessageStore::beginSend(const Clock &now, PduSubmit::Part &part, uint32_t &id, uint8_t &index)
{
    if (!ready_ || flight_.id || (int32_t)(now.uptimeS - sendHoldUntil_) < 0)
    {
        return false;
    }
    int pi = -1;
    // Expired messages are skipped (housekeeping expires them; they never
    // block the ones behind them)
    OutEntry *e = outbox_.pick(now, pi);
    if (!e)
    {
        return false;
    }
    char p[32];
    obPath(p, sizeof(p), e->id);
    size_t n = 0, len = 0;
    bool io = false;
    OutView v;
    const uint8_t *b = readWhole(p, rec_, sizeof(rec_), n, &io) ? unwrapFile(rec_, n, MAGIC_OB, len) : nullptr;
    if (io)
    {
        // A read error proves nothing: tried again later
        ioError("reading ob/ for a send");
        sendHoldUntil_ = now.uptimeS + IO_BACKOFF_S;
        return false;
    }
    if (!b || !parseOut(b, len, v) || v.id != e->id || (size_t)pi >= v.parts ||
        v.head[pi].tpduLen > sizeof(part.tpdu) || v.head[pi].tpduLen == 0)
    {
        st_.alarmCorrupt = true;
        ioError("ob/ damaged or missing for a send");
        e->flags |= OutEntry::F_NO_CONTENT;
        applyPart(*e, (size_t)pi, Part::Failed, e->attempts((size_t)pi), 0, STORAGE_ERROR, 0);
        logPart(*e, (size_t)pi, 0, 0);
        return false;
    }
    char recip[Numbers::MAX_TEXT];
    Numbers::normalize(v.to, 1, COUNTRY_CODE, NATIONAL_DIGITS, recip, sizeof(recip));
    // "sending" durably before AT+CMGS (design 3.5)
    const uint8_t before = e->st[pi];
    e->set((size_t)pi, Part::Sending, e->attempts((size_t)pi));
    if (!logPart(*e, (size_t)pi, 0, 0))
    {
        e->st[pi] = before;
        sendHoldUntil_ = now.uptimeS + IO_BACKOFF_S;
        return false;
    }
    fault("send.sending");
    memcpy(part.tpdu, v.tpdu[pi], v.head[pi].tpduLen);
    part.len = v.head[pi].tpduLen;
    part.udOffset = 0;
    part.units = 0;
    flight_.id = e->id;
    flight_.index = (uint8_t)pi;
    flight_.recipHash = numberHash(recip);
    id = e->id;
    index = (uint8_t)pi;
    return true;
}

void MessageStore::sendResult(uint32_t id, uint8_t index, const SendOutcome &o, const Clock &now)
{
    OutEntry *e = outbox_.find(id);
    const uint32_t recip = flight_.id == id ? flight_.recipHash : 0;
    flight_ = Flight();
    if (!e || index >= e->parts || e->part(index) != Part::Sending)
    {
        return;
    }
    const PartDecision d = decide(o, e->attempts(index));
    uint32_t sentAt = 0;
    uint16_t off = OutEntry::NO_TIME;
    if (d.state == Part::Sent && now.valid())
    {
        sentAt = now.epoch;
        const uint32_t c = e->createdEpoch();
        if (c && sentAt >= c && (sentAt - c) / 4 < OutEntry::NO_TIME)
        {
            off = (uint16_t)((sentAt - c) / 4);
        }
    }
    OutEntry next = *e;
    next.set(index, d.state, d.attempts);
    if (d.error)
    {
        next.lastError = d.error;
    }
    next.mr[index] = d.state == Part::Sent && o.mr >= 0 ? (uint8_t)o.mr : 0;
    next.sentOff[index] = off;
    uint8_t pl[19];
    putLe32(pl, id);
    pl[4] = index;
    pl[5] = next.st[index];
    pl[6] = next.mr[index];
    putLe16(pl + 7, d.error);
    putLe16(pl + 9, off);
    putLe32(pl + 11, sentAt);
    putLe32(pl + 15, recip);
    if (!logRecord(LogType::Part, pl, sizeof(pl)))
    {
        // Not durable: RAM keeps "sending" -> unknown at the next boot (never resent)
        applyRestart(*e);
        sendHoldUntil_ = now.uptimeS + IO_BACKOFF_S;
        hold(Step::Archive, now);
        return;
    }
    applyLog(LogType::Part, pl, sizeof(pl), now, true);
    if (d.state == Part::Queued)
    {
        e->nextTryUp = now.uptimeS + d.backoffS;
    }
    noteStatus(*e, now, false);
    if (e->final())
    {
        archive(*e, now);
    }
}

bool MessageStore::resetKeyCost(uint8_t key)
{
    if (!ready_ || key >= Cost::KEYS)
    {
        return false;
    }
    cost_.raw()[key] = Cost::Counter();
    return checkpoint();
}

MessageStore::CancelResult MessageStore::cancel(uint32_t id, const Clock &now)
{
    OutEntry *e = outbox_.find(id);
    if (!e)
    {
        return CancelResult::NotFound;
    }
    if (canCancel(*e) != CancelCheck::Ok || (flight_.id == id))
    {
        return CancelResult::Conflict;
    }
    uint8_t pl[4];
    putLe32(pl, id);
    if (!logRecord(LogType::Cancel, pl, sizeof(pl)))
    {
        return CancelResult::IoError;
    }
    applyLog(LogType::Cancel, pl, sizeof(pl), now, true);
    noteStatus(*e, now, true);
    if (e->final())
    {
        archive(*e, now);
    }
    return CancelResult::Ok;
}

bool MessageStore::archive(OutEntry &e, const Clock &now)
{
    const uint32_t id = e.id;
    OpenSeg &o = open_[(int)Stream::Out];
    // A sidecar entry missing after an earlier failure: completed first
    // (fillSidecar reads records into rec_, where the snapshot is built next)
    if (o.seg && sidecarCount(o.seg) != (long)o.records && !fillSidecar(o.seg, o))
    {
        hold(Step::Archive, now);
        return false;
    }
    char p[32];
    obPath(p, sizeof(p), id);
    uint32_t seg = 0, ordinal = 0;
    Arch *half = nullptr, *freeHalf = nullptr;
    for (auto &h : half_)
    {
        if (h.id == id)
        {
            half = &h;
        }
        else if (!h.id && !freeHalf)
        {
            freeHalf = &h;
        }
    }
    if (half && !segs_.find(half->seg))
    {
        *half = Arch(); // its segment is gone (evicted): archived again
        freeHalf = half;
        half = nullptr;
    }
    if (half)
    {
        // The snapshot was written by an earlier try (then the sidecar entry
        // or the "archived" record failed): never a second snapshot
        seg = half->seg;
        ordinal = half->ordinal;
    }
    else if (!freeHalf)
    {
        hold(Step::Archive, now);
        return false;
    }
    else
    {
        // The snapshot body: ob/<id> read straight into rec_ (its file
        // head is as long as the record header, so the body is in place)
        // with the final part heads
        static_assert(FILE_HEAD == REC_HEADER, "ob/ body lands where the record body goes");
        uint8_t *body = rec_ + REC_HEADER;
        size_t n = 0, len = 0;
        const uint8_t *b = nullptr;
        bool io = false;
        if (!(e.flags & OutEntry::F_NO_CONTENT) && readWhole(p, rec_, sizeof(rec_), n, &io))
        {
            b = unwrapFile(rec_, n, MAGIC_OB, len);
        }
        if (io)
        {
            ioError("reading ob/ for the archive");
            hold(Step::Archive, now); // a read error proves nothing: tried again
            return false;
        }
        OutView v;
        if (b && parseOut(b, len, v) && v.id == id)
        {
            // in place
        }
        else
        {
            if (!(e.flags & OutEntry::F_NO_CONTENT))
            {
                logf(2, "Store: ob/%" PRIu32 " unreadable at archiving - archived without content", id);
                e.flags |= OutEntry::F_NO_CONTENT;
            }
            OutNew on;
            on.flags = e.flags;
            on.id = id;
            on.createdAt = e.createdEpoch();
            on.ttlMin = e.ttlMin;
            on.validityMin = e.validityMin;
            on.keyId = e.keyId;
            on.parts = e.parts;
            static const uint8_t none[1] = {0};
            for (size_t i = 0; i < e.parts; i++)
            {
                on.tpdu[i] = none;
                on.len[i] = 0;
            }
            len = putOut(body, MAX_RECORD - REC_HEADER, on);
            if (!len || !parseOut(body, len, v))
            {
                hold(Step::Archive, now);
                return false;
            }
        }
        uint8_t reports[MAX_PARTS];
        for (size_t i = 0; i < MAX_PARTS; i++)
        {
            reports[i] = Report::NONE;
            if (i < e.parts && e.report() && e.part(i) == Part::Sent)
            {
                const RepEntry *r = reports_.find(id, (uint8_t)i);
                reports[i] = !r ? Report::DROPPED : r->finalStatus() ? r->status : Report::AWAITING;
            }
        }
        patchOut(body, v, e, reports, now.epoch);
        // 1. snapshot + sidecar entry
        if (!ensureRoom(Stream::Out, REC_HEADER + len, now))
        {
            hold(Step::Archive, now);
            return false;
        }
        uint32_t off = 0;
        if (!appendRecord(Stream::Out, rec_, len, off))
        {
            hold(Step::Archive, now);
            return false;
        }
        seg = o.seg;
        ordinal = o.records - 1;
        freeHalf->id = id;
        freeHalf->seg = seg;
        freeHalf->ordinal = ordinal;
        half = freeHalf;
        SegSum *sum = segs_.find(seg);
        if (sum)
        {
            sum->addId(id);
            if (dayOf(now.epoch) > sum->newestDay)
            {
                sum->newestDay = dayOf(now.epoch);
            }
        }
        fault("archive.snapshot");
        SideEntry sd;
        sd.id = id;
        sd.offset = off;
        memcpy(sd.report, reports, MAX_PARTS);
        uint8_t sb[SIDECAR_ENTRY];
        putSide(sb, sd);
        char sp[40];
        sidecarPath(sp, sizeof(sp), seg);
        if (!fsAppend(sp, sb, sizeof(sb)))
        {
            ioError("appending a sidecar entry");
            hold(Step::Archive, now);
            return false; // the next try fills it from the segment first and goes on from the snapshot
        }
        if (sum)
        {
            sum->setSidecarBlocks(blocksFor(o.records * SIDECAR_ENTRY));
        }
        fault("archive.sidecar");
    }
    // 2. "archived" - reports that came while it was half archived go into
    //    the sidecar entry first ("archived" drops them from RAM)
    if (!syncSidecarReports(id, seg, ordinal))
    {
        hold(Step::Archive, now);
        return false;
    }
    uint8_t pl[10];
    putLe32(pl, id);
    putLe32(pl + 4, seg);
    putLe16(pl + 8, (uint16_t)ordinal);
    if (!logRecord(LogType::Archived, pl, sizeof(pl)))
    {
        hold(Step::Archive, now);
        return false;
    }
    *half = Arch();
    fault("archive.logged");
    applyLog(LogType::Archived, pl, sizeof(pl), now, true);
    // 3. ob/<id>
    if (!fsRemove(p))
    {
        logf(1, "Store: ob/%" PRIu32 " not deleted (deleted at the next boot)", id);
    }
    return true;
}

// --- acks ------------------------------------------------------------------------------------

bool MessageStore::ack(const uint32_t *ids, size_t n, uint32_t &changed)
{
    changed = 0;
    if (!ready_)
    {
        return false;
    }
    const uint32_t lo = segs_.minLiveId(Stream::In);
    for (size_t i = 0; i < n; i++)
    {
        const uint32_t id = ids[i];
        if (!id || !lo || id < lo || id >= nextInId_ || acks_.acked(id))
        {
            continue; // evicted / not assigned / already acked: ignored (design 4.3)
        }
        acks_.set(id);
        changed++;
    }
    return changed == 0 || writeAcks();
}

bool MessageStore::acked(uint32_t id)
{
    const uint32_t lo = segs_.minLiveId(Stream::In);
    return lo && id >= lo && id < nextInId_ && acks_.acked(id);
}

// --- housekeeping ----------------------------------------------------------------------------

void MessageStore::hold(Step s, const Clock &now)
{
    holdUntil_[(int)s] = now.uptimeS + IO_BACKOFF_S;
    holdOn_[(int)s] = true;
}

bool MessageStore::held(Step s, const Clock &now) const
{
    return holdOn_[(int)s] && (int32_t)(now.uptimeS - holdUntil_[(int)s]) < 0;
}

// One small step. A step that fails holds itself (IO_BACKOFF_S) and the
// next steps still run: a persistently failing one never starves TTL,
// eviction, report deadlines or the checkpoint
bool MessageStore::housekeeping(const Clock &now)
{
    if (!ready_)
    {
        return false;
    }
    outbox_.rebase(now);
    // 1. final messages to the archive (round robin: one that keeps
    //    failing does not hold back the others)
    if (!held(Step::Archive, now))
    {
        for (size_t k = 0; k < Outbox::CAPACITY; k++)
        {
            const size_t i = (archiveCursor_ + k) % Outbox::CAPACITY;
            OutEntry &e = outbox_.slot(i);
            if (e.id && e.final() && flight_.id != e.id)
            {
                archiveCursor_ = (uint16_t)((i + 1) % Outbox::CAPACITY);
                if (archive(e, now))
                {
                    return true;
                }
                break; // held (archive() set it)
            }
        }
    }
    // 2. reassembly: part files left after an archived group, complete
    //    groups (after a restart), timeouts
    if (!held(Step::Reasm, now))
    {
        bool failed = false;
        const int done = reasm_.nextDone();
        if (done >= 0)
        {
            char p[48];
            reasmPath(p, sizeof(p), reasm_.slot((size_t)done).hash);
            if (fsRemove(p))
            {
                reasm_.removeSlot((size_t)done);
                return true;
            }
            hold(Step::Reasm, now);
            failed = true;
        }
        for (size_t i = 0; i < Reasm::CAPACITY && !failed; i++)
        {
            const ReasmEntry &r = reasm_.slot(i);
            if (r.group && !r.done && (reasm_.complete(r.group, r.total) || reasm_.partsOf(r.group) >= MAX_IN_PARTS))
            {
                if (closeGroup(r.group, now))
                {
                    return true;
                }
                failed = true; // held (closeGroup() set it)
            }
        }
        const uint32_t g = failed ? 0 : reasm_.timedOut(now.uptimeS);
        if (g)
        {
            if (closeGroup(g, now))
            {
                return true;
            }
        }
    }
    // 3. TTL
    OutEntry *x = held(Step::Ttl, now) ? nullptr : outbox_.expired(now);
    if (x && flight_.id != x->id)
    {
        uint8_t pl[4];
        putLe32(pl, x->id);
        if (logRecord(LogType::Expire, pl, sizeof(pl)))
        {
            applyLog(LogType::Expire, pl, sizeof(pl), now, true);
            noteStatus(*x, now, true);
            logf(0, "Store: message %" PRIu32 " expired (TTL)", x->id);
            return true;
        }
        hold(Step::Ttl, now);
    }
    // 4. eviction
    for (int si = 0; si < 2 && !held(Step::Evict, now); si++)
    {
        const Stream s = (Stream)si;
        uint32_t victim = 0;
        const Evict e = segs_.decide(s, quota_, open_[si].seg, s == Stream::In ? nextInId_ : nextOutId_,
                                     dayOf(now.epoch), victim);
        if (victim)
        {
            logf(0, "Store: evicting (%s)", evictName(e));
            if (evictOne(s, victim))
            {
                return true;
            }
            hold(Step::Evict, now);
        }
    }
    // 4b. the whole partition: at most 60 % occupied (design 4.4; the
    //     quotas above keep it there, this catches what they do not see,
    //     e.g. LittleFS metadata). Checked every 10 min: usage() walks
    //     the file system
    if (!held(Step::Usage, now) && (now.uptimeS - lastUsageUp_ >= USAGE_CHECK_S || !usageChecked_))
    {
        usageChecked_ = true;
        lastUsageUp_ = now.uptimeS;
        uint64_t used = 0, total = 0;
        if (fs_.usage(used, total) && total && used * 100 > total * PARTITION_MAX_PERCENT)
        {
            const Stream s = segs_.blocks(Stream::In) >= segs_.blocks(Stream::Out) ? Stream::In : Stream::Out;
            SegSum *o = segs_.oldest(s);
            if (o && o->seg != open_[(int)s].seg && !segs_.held(o->seg))
            {
                logf(1, "Store: the partition is %u %% full - evicting", (unsigned)(used * 100 / total));
                usageChecked_ = false; // again at the next step
                if (evictOne(s, o->seg))
                {
                    return true;
                }
                hold(Step::Usage, now);
            }
        }
    }
    // 5. reports past their deadline (RAM only: a final "sent")
    bool dropped = false;
    for (RepEntry *r = reports_.overdue(now.epoch); r; r = reports_.overdue(now.epoch))
    {
        reports_.remove(r);
        dropped = true;
    }
    // 6. checkpoint
    if (checkpointDue() && !held(Step::Checkpoint, now))
    {
        if (checkpoint())
        {
            return true;
        }
        hold(Step::Checkpoint, now);
    }
    return dropped;
}

// --- reads -----------------------------------------------------------------------------------

StatusResult MessageStore::outboxStatus(const OutEntry &e, const Clock &now) const
{
    Part parts[MAX_PARTS];
    uint8_t reps[MAX_PARTS];
    e.partStates(parts);
    uint32_t newest = 0;
    for (size_t i = 0; i < e.parts; i++)
    {
        reps[i] = Report::NONE;
        if (parts[i] == Part::Sent && e.report())
        {
            const RepEntry *r = const_cast<Reports &>(reports_).find(e.id, (uint8_t)i);
            reps[i] = !r ? Report::DROPPED : r->status;
        }
        const uint32_t s = e.sentAt(i);
        newest = s > newest ? s : newest;
    }
    const bool passed = now.valid() && newest && now.epoch > newest + (uint32_t)e.validityMin * 60 + 3600;
    return messageStatus(parts, e.parts, reps, e.report(), passed);
}

StatusResult MessageStore::archivedStatus(const OutView &v, const SideEntry &side, const Clock &now) const
{
    Part parts[MAX_PARTS];
    uint8_t reps[MAX_PARTS];
    uint32_t newest = 0;
    for (size_t i = 0; i < v.parts; i++)
    {
        parts[i] = (Part)(v.head[i].st & 0x0F);
        reps[i] = side.report[i];
        if (reps[i] == Report::AWAITING || Report::pending(reps[i]))
        {
            const RepEntry *r = const_cast<Reports &>(reports_).find(v.id, (uint8_t)i);
            reps[i] = !r ? Report::DROPPED : r->status;
        }
        newest = v.head[i].sentAt > newest ? v.head[i].sentAt : newest;
    }
    const bool passed = now.valid() && newest && now.epoch > newest + (uint32_t)v.validityMin * 60 + 3600;
    return messageStatus(parts, v.parts, reps, (v.flags & OutEntry::F_REPORT) != 0, passed);
}

// --- notification events (design 5.7) ---------------------------------------------------------

void MessageStore::setNotifyWanted(uint8_t channels, const uint8_t classes[Notify::CHANNELS])
{
    const bool rxBefore = wants(Notify::Ev::SmsReceived);
    wantChannels_ = (uint8_t)(channels & ((1u << Notify::CHANNELS) - 1));
    for (size_t c = 0; c < Notify::CHANNELS; c++)
    {
        wantClasses_[c] = classes[c];
    }
    // logged when the channels change, or when sms.received becomes wanted
    // (the record carries the newest inbox id decided, see logChannels)
    if (ready_ && (whq_.channels() != wantChannels_ || (!rxBefore && wants(Notify::Ev::SmsReceived))))
    {
        logChannels();
    }
}

bool MessageStore::wants(Notify::Ev type) const
{
    const uint8_t cls = Notify::evClass(type);
    for (size_t c = 0; c < Notify::CHANNELS; c++)
    {
        if (((wantChannels_ >> c) & 1) && (wantClasses_[c] & cls))
        {
            return true;
        }
    }
    return false;
}

// The enabled channels into the log (kind 1) and the queue
bool MessageStore::logChannels()
{
    // + the newest inbox id decided so far: a message that came while no
    // channel wanted it is never "repaired" at a later boot
    uint8_t pl[6] = {1, wantChannels_, 0, 0, 0, 0};
    putLe32(pl + 2, nextInId_ - 1);
    if (!logRecord(LogType::WhqDone, pl, sizeof(pl)))
    {
        return false; // the queue keeps the old mask: tried again with the next change / boot
    }
    whq_.setChannels(wantChannels_);
    whq_.setLastInId(nextInId_ - 1); // as the replay of the record does (live = replayed)
    return true;
}

bool MessageStore::queueEvent(Notify::Ev type, uint32_t ref, uint8_t aux, const Clock &now)
{
    if (!wants(type) || !whq_.channels())
    {
        return false;
    }
    if (type == Notify::Ev::SmsStatus && whq_.pendingStatus(ref))
    {
        return true; // one not started yet shows the state at send time
    }
    uint8_t pl[14];
    const uint32_t id = whq_.nextId();
    if (id >= eventCeil_)
    {
        // Reserve the next block of ids in meta first (at most one meta
        // write every EVENT_RESERVE events): after a lost state the ids
        // continue above it, never reused
        const uint32_t keep = eventCeil_;
        eventCeil_ = id + EVENT_RESERVE;
        if (!writeMeta())
        {
            eventCeil_ = keep;
            st_.eventsLost++;
            return false;
        }
    }
    putLe32(pl, id);
    pl[4] = (uint8_t)type;
    pl[5] = aux;
    putLe32(pl + 6, ref);
    putLe32(pl + 10, now.epoch);
    if (!logRecord(LogType::WhqAdd, pl, sizeof(pl)))
    {
        st_.eventsLost++;
        return false;
    }
    applyLog(LogType::WhqAdd, pl, sizeof(pl), now, true);
    st_.eventsQueued++;
    return true;
}

void MessageStore::noteReceived(uint32_t id, const Clock &now)
{
    if (wants(Notify::Ev::SmsReceived))
    {
        // the record raises lastInId; a failed append leaves it, so the
        // next boot queues the event (the repair in open())
        queueEvent(Notify::Ev::SmsReceived, id, 0, now);
        return;
    }
    whq_.setLastInId(id); // decided: no channel wants it
}

// A state change of an outgoing message: an sms.status unless it is still
// only queued / sending (always: cancel, expiry, reports)
void MessageStore::noteStatus(const OutEntry &e, const Clock &now, bool always)
{
    if (!always)
    {
        const StatusResult r = outboxStatus(e, now);
        if (r.status == Status::Queued || r.status == Status::Sending)
        {
            return;
        }
    }
    queueEvent(Notify::Ev::SmsStatus, e.id, 0, now);
}

bool MessageStore::notifyEvent(Notify::Ev type, uint32_t ref, uint8_t aux, const Clock &now)
{
    if (!ready_ || Notify::evClass(type) != Notify::F_SYSTEM)
    {
        return false;
    }
    return queueEvent(type, ref, aux, now);
}

bool MessageStore::notifyDone(uint8_t channel, uint32_t next)
{
    if (!ready_ || channel >= Notify::CHANNELS)
    {
        return false;
    }
    if (next <= whq_.cursor(channel))
    {
        whq_.done(channel, next); // nothing to log; clears the in-flight drop count of a delivered batch
        return true;
    }
    uint8_t pl[6];
    pl[0] = 0;
    pl[1] = channel;
    putLe32(pl + 2, next);
    if (!logRecord(LogType::WhqDone, pl, sizeof(pl)))
    {
        return false;
    }
    whq_.done(channel, next);
    return true;
}

const Stats &MessageStore::stats()
{
    st_.instanceId = instanceId_;
    st_.ready = ready_;
    st_.inSegments = (uint32_t)segs_.count(Stream::In);
    st_.outSegments = (uint32_t)segs_.count(Stream::Out);
    st_.inBlocks = segs_.blocks(Stream::In);
    st_.outBlocks = segs_.blocks(Stream::Out);
    st_.inQuota = quota_.inBlocks;
    st_.outQuota = quota_.outBlocks;
    st_.outbox = (uint32_t)outbox_.count();
    st_.reasm = (uint32_t)reasm_.count();
    st_.reports = (uint32_t)reports_.count();
    st_.idem = (uint32_t)idem_.count();
    st_.dedup = (uint32_t)dedup_.count();
    st_.nextInId = nextInId_;
    st_.nextOutId = nextOutId_;
    st_.nextSeg = nextSeg_;
    st_.logBytes = logBytes_;
    st_.seq = seq_;
    st_.unackedEvicted = unackedEvicted_;
    st_.evictions = evictions_;
    return st_;
}
} // namespace Store
