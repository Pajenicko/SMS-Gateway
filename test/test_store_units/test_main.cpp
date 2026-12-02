/**
 * Native tests of the pure parts of the message store: record codecs and
 * CRC (Store/Records.h, Store/Bytes.h), the outbox rules (retry / backoff
 * per CMS class, scheduler, TTL, cancel), report matching, reassembly,
 * dedup / acks / idempotency / cost indexes, segment summaries with the
 * quota / retention / eviction decisions, and the text of joined parts
 * (UCS-2 surrogate pairs and GSM-7 escapes split across parts, the
 * gateway's own SUBMIT parts).
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <string>
#include <vector>

#include "../../src/Sms/PduSubmit.h"
#include "../../src/Store/Indexes.h"
#include "../../src/Store/Outbox.h"
#include "../../src/Store/Reasm.h"
#include "../../src/Store/Records.h"
#include "../../src/Store/Reports.h"
#include "../../src/Store/Segments.h"
#include "../../src/Store/TextJoin.h"
#include "../store_support/Fixtures.h"

using namespace Store;

void setUp(void) {}
void tearDown(void) {}

// --- codec -----------------------------------------------------------------------------------

static void test_crc32(void)
{
    TEST_ASSERT_EQUAL_HEX32(0xCBF43926, crc32("123456789", 9));
    TEST_ASSERT_EQUAL_HEX32(0, crc32("", 0));
    // Incremental = whole
    TEST_ASSERT_EQUAL_HEX32(crc32("123456789", 9), crc32("6789", 4, crc32("12345", 5)));
}

static void test_record_framing(void)
{
    uint8_t rec[MAX_RECORD];
    const char *body = "hello record";
    memcpy(rec + REC_HEADER, body, 12);
    const size_t n = frameRecord(rec, sizeof(rec), 12, 42);
    TEST_ASSERT_EQUAL_UINT32(24, n); // 12 + 12, already a multiple of 4
    RecHeader h;
    TEST_ASSERT_TRUE(parseRecHeader(rec, h));
    TEST_ASSERT_EQUAL_UINT16(12, h.len);
    TEST_ASSERT_EQUAL_UINT32(42, h.seq);
    TEST_ASSERT_TRUE(checkRecord(rec, rec + REC_HEADER, h));
    rec[REC_HEADER + 3] ^= 1;
    TEST_ASSERT_FALSE(checkRecord(rec, rec + REC_HEADER, h));
    rec[REC_HEADER + 3] ^= 1;
    rec[4] ^= 1; // seq is covered
    TEST_ASSERT_TRUE(parseRecHeader(rec, h));
    TEST_ASSERT_FALSE(checkRecord(rec, rec + REC_HEADER, h));
    // Padding, size limit, magic
    memcpy(rec + REC_HEADER, body, 5);
    TEST_ASSERT_EQUAL_UINT32(20, frameRecord(rec, sizeof(rec), 5, 1));
    TEST_ASSERT_EQUAL_UINT8(0, rec[REC_HEADER + 5]);
    TEST_ASSERT_EQUAL_UINT32(0, frameRecord(rec, sizeof(rec), MAX_RECORD, 1));
    rec[0] = 0;
    TEST_ASSERT_FALSE(parseRecHeader(rec, h));
}

static void test_log_record(void)
{
    uint8_t b[LOG_MAX];
    const uint8_t pl[6] = {1, 2, 3, 4, 5, 6};
    const size_t n = frameLog(b, LogType::Report, 77, pl, sizeof(pl));
    TEST_ASSERT_EQUAL_UINT32(16, n);
    LogType t;
    uint32_t seq;
    const uint8_t *p;
    size_t len;
    TEST_ASSERT_EQUAL_UINT32(n, parseLog(b, n, t, seq, p, len));
    TEST_ASSERT_EQUAL(LogType::Report, t);
    TEST_ASSERT_EQUAL_UINT32(77, seq);
    TEST_ASSERT_EQUAL_MEMORY(pl, p, 6);
    TEST_ASSERT_EQUAL_UINT32(0, parseLog(b, n - 1, t, seq, p, len)); // torn
    b[3] ^= 0x10;
    TEST_ASSERT_EQUAL_UINT32(0, parseLog(b, n, t, seq, p, len));
}

static void test_in_and_out_bodies(void)
{
    uint8_t b[MAX_RECORD];
    const uint8_t t1[] = {0x04, 0x01, 0x02}, t2[] = {0x44, 9};
    size_t len = putInHead(b, InKind::Message, 1, 0, 2, 5, 1000);
    len = addInPart(b, len, sizeof(b), t1, 3);
    len = addInPart(b, len, sizeof(b), t2, 2);
    InView v;
    TEST_ASSERT_TRUE(parseIn(b, len, v));
    TEST_ASSERT_EQUAL_UINT32(5, v.id);
    TEST_ASSERT_EQUAL_UINT8(2, v.parts);
    TEST_ASSERT_EQUAL_MEMORY(t2, v.tpdu[1], 2);
    TEST_ASSERT_FALSE(parseIn(b, len - 1, v));

    OutNew o;
    o.id = 9;
    o.to = "+420700000001";
    o.ref = "order-17";
    o.parts = 2;
    o.tpdu[0] = t1;
    o.len[0] = 3;
    o.tpdu[1] = t2;
    o.len[1] = 2;
    o.flags = OutEntry::F_REPORT;
    const size_t ol = putOut(b, sizeof(b), o);
    OutView ov;
    TEST_ASSERT_TRUE(parseOut(b, ol, ov));
    TEST_ASSERT_EQUAL_STRING("+420700000001", ov.to);
    TEST_ASSERT_EQUAL_STRING("order-17", ov.ref);
    TEST_ASSERT_EQUAL(Part::Queued, (Part)ov.head[1].st);
    OutEntry e;
    e.id = 9;
    e.parts = 2;
    e.createdAt = 1000;
    e.flags = OutEntry::F_REPORT;
    e.set(0, Part::Sent, 1);
    e.mr[0] = 33;
    e.sentOff[0] = 5;
    e.set(1, Part::Failed, 2);
    e.lastError = 21;
    const uint8_t reps[MAX_PARTS] = {Report::AWAITING, Report::NONE};
    patchOut(b, ov, e, reps, 5000);
    OutView pv;
    TEST_ASSERT_TRUE(parseOut(b, ol, pv));
    TEST_ASSERT_EQUAL(Part::Sent, (Part)(pv.head[0].st & 0x0F));
    TEST_ASSERT_EQUAL_UINT8(1, pv.head[0].st >> 4);
    TEST_ASSERT_EQUAL_UINT8(33, pv.head[0].mr);
    TEST_ASSERT_EQUAL_UINT32(1020, pv.head[0].sentAt);
    TEST_ASSERT_EQUAL_UINT8(Report::AWAITING, pv.head[0].report);
    TEST_ASSERT_EQUAL_UINT16(21, pv.lastError);
    TEST_ASSERT_EQUAL_UINT32(5000, pv.archivedAt);
    TEST_ASSERT_EQUAL_MEMORY(t2, pv.tpdu[1], 2); // the TPDUs untouched
}

static void test_small_file_and_sidecar(void)
{
    uint8_t b[64];
    memcpy(b + FILE_HEAD, "abcdef", 6);
    const size_t n = wrapFile(b, MAGIC_META, 6);
    size_t len = 0;
    TEST_ASSERT_NOT_NULL(unwrapFile(b, n, MAGIC_META, len));
    TEST_ASSERT_NULL(unwrapFile(b, n, MAGIC_ACKS, len));
    TEST_ASSERT_NULL(unwrapFile(b, n - 1, MAGIC_META, len));
    b[FILE_HEAD] ^= 1;
    TEST_ASSERT_NULL(unwrapFile(b, n, MAGIC_META, len));

    SideEntry s, r;
    s.id = 123456;
    s.report[0] = 0x00;
    s.report[9] = 0x45;
    s.offset = 65532;
    uint8_t e[SIDECAR_ENTRY];
    putSide(e, s);
    getSide(e, r);
    TEST_ASSERT_EQUAL_UINT32(123456, r.id);
    TEST_ASSERT_EQUAL_UINT32(65532, r.offset);
    TEST_ASSERT_EQUAL_MEMORY(s.report, r.report, MAX_PARTS);
}

// --- outbox ----------------------------------------------------------------------------------

static SendOutcome out(CmsClass::Result r, int cms = -1, bool before = false)
{
    SendOutcome o;
    o.attempted = true;
    o.result = r;
    o.cms = cms;
    o.beforePrompt = before;
    return o;
}

static void test_decide(void)
{
    // Sent
    PartDecision d = decide(out(CmsClass::Result::Sent), 0);
    TEST_ASSERT_EQUAL(Part::Sent, d.state);
    TEST_ASSERT_EQUAL_UINT8(1, d.attempts);
    // Not attempted (modem not ready): queued, no attempt counted
    d = decide(SendOutcome(), 3);
    TEST_ASSERT_EQUAL(Part::Queued, d.state);
    TEST_ASSERT_EQUAL_UINT8(3, d.attempts);
    // 38: two attempts in all
    d = decide(out(CmsClass::Result::NotSentRetry, 38), 0);
    TEST_ASSERT_EQUAL(Part::Queued, d.state);
    TEST_ASSERT_EQUAL_UINT32(BACKOFF_BASE_S, d.backoffS);
    d = decide(out(CmsClass::Result::NotSentRetry, 38), 1);
    TEST_ASSERT_EQUAL(Part::Failed, d.state);
    TEST_ASSERT_EQUAL_UINT16(38, d.error);
    // Other retryable codes: 5 attempts, exponential backoff
    for (uint8_t a = 0; a < 4; a++)
    {
        d = decide(out(CmsClass::Result::NotSentRetry, 41), a);
        TEST_ASSERT_EQUAL(Part::Queued, d.state);
        TEST_ASSERT_EQUAL_UINT32(BACKOFF_BASE_S << a, d.backoffS);
    }
    d = decide(out(CmsClass::Result::NotSentRetry, 41), 4);
    TEST_ASSERT_EQUAL(Part::Failed, d.state);
    TEST_ASSERT_EQUAL_UINT32(BACKOFF_MAX_S, backoffFor(15));
    // Retryable before the prompt: no attempt counted
    d = decide(out(CmsClass::Result::NotSentRetry, 331, true), 4);
    TEST_ASSERT_EQUAL(Part::Queued, d.state);
    TEST_ASSERT_EQUAL_UINT8(4, d.attempts);
    // Permanent / ambiguous
    TEST_ASSERT_EQUAL(Part::Failed, decide(out(CmsClass::Result::NotSentPermanent, 21), 0).state);
    TEST_ASSERT_EQUAL(Part::Unknown, decide(out(CmsClass::Result::Ambiguous, 332), 0).state);
    // Every code goes somewhere sensible
    for (int code = 0; code < 600; code++)
    {
        d = decide(out(CmsClass::classify(code), code), 0);
        TEST_ASSERT_TRUE(d.state == Part::Queued || d.state == Part::Failed || d.state == Part::Unknown);
    }
}

static OutEntry entry(uint32_t id, uint8_t parts, bool high = false)
{
    OutEntry e;
    e.id = id;
    e.parts = parts;
    e.ttlMin = 60;
    e.createdAt = 1000;
    e.flags = high ? OutEntry::F_HIGH : 0;
    return e;
}

static void test_transitions(void)
{
    OutEntry e = entry(1, 3);
    applyPart(e, 0, Part::Sent, 1, 5, 0, 0);
    TEST_ASSERT_EQUAL(1, e.nextPart());
    applyPart(e, 1, Part::Unknown, 1, 0, 332, 0);
    TEST_ASSERT_EQUAL(Part::Skipped, e.part(2));
    TEST_ASSERT_TRUE(e.final());
    TEST_ASSERT_EQUAL(-1, e.nextPart());
    // Expire: first queued expired, rest skipped
    OutEntry x = entry(2, 3);
    applyPart(x, 0, Part::Sent, 1, 5, 0, 0);
    TEST_ASSERT_TRUE(applyExpire(x));
    TEST_ASSERT_EQUAL(Part::Expired, x.part(1));
    TEST_ASSERT_EQUAL(Part::Skipped, x.part(2));
    // Cancel: queued only, never while sending
    OutEntry c = entry(3, 2);
    c.set(0, Part::Sending, 0);
    TEST_ASSERT_EQUAL(CancelCheck::Conflict, canCancel(c));
    c.set(0, Part::Sent, 1);
    TEST_ASSERT_EQUAL(CancelCheck::Ok, canCancel(c));
    applyCancel(c);
    TEST_ASSERT_EQUAL(Part::Canceled, c.part(1));
    TEST_ASSERT_EQUAL(CancelCheck::Conflict, canCancel(c));
    // Restart while sending: unknown
    OutEntry r = entry(4, 2);
    r.set(0, Part::Sending, 0);
    TEST_ASSERT_TRUE(applyRestart(r));
    TEST_ASSERT_EQUAL(Part::Unknown, r.part(0));
    TEST_ASSERT_EQUAL(Part::Skipped, r.part(1));
}

static void test_scheduler_and_ttl(void)
{
    static Outbox ob;
    ob.clear();
    *ob.add(5) = entry(5, 1);
    *ob.add(3) = entry(3, 1);
    *ob.add(9) = entry(9, 1, true);
    int part = -1;
    auto up = [](uint32_t u) {
        Clock c;
        c.uptimeS = u;
        return c;
    };
    TEST_ASSERT_EQUAL_UINT32(9, ob.pick(up(100), part)->id); // priority first
    ob.find(9)->set(0, Part::Sending, 0);
    TEST_ASSERT_EQUAL_UINT32(3, ob.pick(up(100), part)->id); // then the oldest
    ob.find(3)->nextTryUp = 200;                        // backoff: not blocking
    TEST_ASSERT_EQUAL_UINT32(5, ob.pick(up(100), part)->id);
    TEST_ASSERT_EQUAL_UINT32(3, ob.pick(up(250), part)->id);
    // An expired message never blocks the ones behind it
    Clock late = up(300);
    late.epoch = 1000 + 3600;
    ob.find(9)->set(0, Part::Queued, 0);
    TEST_ASSERT_NULL(ob.pick(late, part)); // all three created at 1000 with a 60 min TTL
    ob.find(5)->createdAt = 2000;
    TEST_ASSERT_EQUAL_UINT32(5, ob.pick(late, part)->id);
    // TTL by the wall clock; none without a clock
    Clock c;
    c.epoch = 1000 + 3599;
    TEST_ASSERT_NULL(ob.expired(c));
    c.epoch = 1000 + 3600;
    TEST_ASSERT_NOT_NULL(ob.expired(c));
    c.epoch = 0;
    TEST_ASSERT_NULL(ob.expired(c));
    // Uptime-based (no clock at creation): by uptime, rebased once a clock exists
    ob.clear();
    OutEntry u = entry(7, 1);
    u.flags = OutEntry::F_TIME_UPTIME;
    u.createdAt = 50;
    *ob.add(7) = u;
    c.uptimeS = 50 + 3600;
    TEST_ASSERT_NOT_NULL(ob.expired(c));
    c.uptimeS = 100;
    c.epoch = 2000000000;
    ob.rebase(c);
    TEST_ASSERT_EQUAL_UINT32(2000000000 - 50, ob.find(7)->createdAt);
    TEST_ASSERT_EQUAL_UINT32(2000000000 - 50, ob.find(7)->createdEpoch());
}

// --- reports ---------------------------------------------------------------------------------

static RepEntry rep(uint32_t id, uint8_t part, uint8_t mr, uint32_t sentAt, const char *to = "+420700000001")
{
    RepEntry r;
    r.id = id;
    r.part = part;
    r.mr = mr;
    r.sentAt = sentAt;
    r.recipHash = numberHash(to);
    r.validityMin = 60;
    return r;
}

static void test_report_matching(void)
{
    static Reports t;
    t.clear();
    RepEntry dropped;
    t.add(rep(1, 0, 7, 10000), dropped);
    t.add(rep(2, 0, 7, 20000), dropped); // MR reused (wrapped)
    t.add(rep(3, 0, 8, 20000), dropped);
    Reports::Key k;
    k.mr = 7;
    k.recipHash = numberHash("+420700000001");
    // Window: only entry 2 sent before the report time
    k.now = 15000;
    TEST_ASSERT_EQUAL_UINT32(1, t.match(k)->id);
    k.now = 20010;
    // Both inside their window? entry 1's deadline = 10000 + 3600 + 3600
    TEST_ASSERT_EQUAL_UINT32(2, t.match(k)->id);
    // Two candidates: SCTS within 2 min decides
    t.add(rep(4, 0, 7, 19950), dropped);
    k.sctsUtc = 19955;
    TEST_ASSERT_EQUAL_UINT32(4, t.match(k)->id);
    k.sctsUtc = 20003;
    TEST_ASSERT_EQUAL_UINT32(2, t.match(k)->id);
    // SCTS far off: the newest
    k.sctsUtc = 5000;
    TEST_ASSERT_EQUAL_UINT32(2, t.match(k)->id);
    // No clock: no window, the newest
    k.now = 0;
    k.sctsUtc = 0;
    TEST_ASSERT_EQUAL_UINT32(2, t.match(k)->id);
    // Another recipient / MR: none
    k.recipHash = numberHash("+420111111111");
    TEST_ASSERT_NULL(t.match(k));
    // A final status is not matched again
    k.recipHash = numberHash("+420700000001");
    t.match(k)->status = 0x00;
    TEST_ASSERT_EQUAL_UINT32(4, t.match(k)->id);
}

static void test_report_table(void)
{
    static Reports t;
    t.clear();
    RepEntry dropped;
    for (uint32_t i = 1; i <= Reports::CAPACITY; i++)
    {
        t.add(rep(i, 0, (uint8_t)i, 1000 + i), dropped);
        TEST_ASSERT_EQUAL_UINT32(0, dropped.id);
    }
    t.add(rep(1000, 0, 1, 5000), dropped);
    TEST_ASSERT_EQUAL_UINT32(1, dropped.id); // the oldest
    TEST_ASSERT_EQUAL_UINT32(Reports::CAPACITY, t.count());
    t.archived(2, 77, 4);
    t.archived(3, 77, 5);
    TEST_ASSERT_EQUAL_UINT32(2, t.dropSegment(77));
    TEST_ASSERT_NULL(t.find(2, 0));
    // Overdue (deadline = sentAt + validity + 1 h), archived only
    t.archived(10, 78, 0);
    TEST_ASSERT_NULL(t.overdue(1010 + 7200));
    TEST_ASSERT_EQUAL_UINT32(10, t.overdue(1010 + 7201)->id);
}

// --- reasm / indexes -------------------------------------------------------------------------

static void test_reasm(void)
{
    static Reasm r;
    r.clear();
    const uint32_t g = groupKey("+420600", 5, false, 3);
    TEST_ASSERT_TRUE(g != groupKey("+420600", 5, true, 3));
    TEST_ASSERT_TRUE(g != groupKey("+420778", 5, false, 3));
    TEST_ASSERT_TRUE(r.add(0x11, g, 3, 3, 100) >= 0);
    TEST_ASSERT_TRUE(r.add(0x22, g, 1, 3, 120) >= 0);
    TEST_ASSERT_FALSE(r.complete(g, 3));
    TEST_ASSERT_TRUE(r.hasHash(0x22));
    TEST_ASSERT_TRUE(r.add(0x33, g, 2, 3, 130) >= 0);
    TEST_ASSERT_TRUE(r.complete(g, 3));
    uint8_t slots[10];
    TEST_ASSERT_EQUAL_UINT32(3, r.ordered(g, slots, 10));
    TEST_ASSERT_EQUAL_HEX64(0x22, r.slot(slots[0]).hash);
    TEST_ASSERT_EQUAL_HEX64(0x11, r.slot(slots[2]).hash);
    TEST_ASSERT_EQUAL_UINT32(g, r.oldestGroup());
    TEST_ASSERT_EQUAL_UINT32(0, r.timedOut(100 + Reasm::TIMEOUT_S - 1));
    TEST_ASSERT_EQUAL_UINT32(g, r.timedOut(100 + Reasm::TIMEOUT_S));
    // Archived, but deleting a file failed: still a dedup hash, no longer a part of the group
    r.markDone(slots[0]);
    TEST_ASSERT_TRUE(r.hasHash(0x22));
    TEST_ASSERT_EQUAL_UINT32(2, r.partsOf(g));
    TEST_ASSERT_EQUAL(-1, r.find(g, 1));
    TEST_ASSERT_EQUAL(slots[0], r.nextDone());
    TEST_ASSERT_FALSE(r.complete(g, 3));
    for (size_t i = 0; i < 3; i++)
    {
        r.removeSlot(slots[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(0, r.count());
    TEST_ASSERT_EQUAL(-1, r.nextDone());
}

static void test_indexes(void)
{
    static Dedup d;
    d.clear();
    for (uint64_t i = 1; i <= 300; i++)
    {
        d.add(i);
    }
    TEST_ASSERT_FALSE(d.has(44)); // only the last 256
    TEST_ASSERT_TRUE(d.has(45));
    TEST_ASSERT_TRUE(d.has(300));

    static Acks a;
    a.clear();
    for (uint32_t id = 1; id <= 10; id++)
    {
        a.fresh(id);
    }
    a.set(3);
    a.set(4);
    TEST_ASSERT_TRUE(a.acked(3));
    TEST_ASSERT_EQUAL_UINT32(8, a.unacked(1, 10));
    // The same bit for id + 32768 (an evicted id): fresh clears it
    a.fresh(3 + Acks::BITS);
    TEST_ASSERT_FALSE(a.acked(3 + Acks::BITS));
    // Loaded file covering up to 4: later ids unacked
    a.clear();
    a.set(4);
    a.set(6);
    a.loaded(4, 8);
    TEST_ASSERT_TRUE(a.acked(4));
    TEST_ASSERT_FALSE(a.acked(6));

    static Idem i;
    i.clear();
    i.add(10, 1, 100);
    i.add(10, 2, 101);
    TEST_ASSERT_EQUAL_UINT32(101, i.find(10)->id);
    TEST_ASSERT_NULL(i.find(11));
    for (uint32_t k = 0; k < Idem::CAPACITY; k++)
    {
        i.add(1000 + k, 0, k);
    }
    TEST_ASSERT_NULL(i.find(10)); // the ring forgot it

    Cost c;
    c.clear();
    const uint32_t t = 1795521600;
    c.count(0, t);
    c.count(0, t + 10);
    c.count(1, t + 20);
    TEST_ASSERT_EQUAL_UINT32(2, c.hour(0, t));
    TEST_ASSERT_EQUAL_UINT32(3, c.hour(Cost::KEYS, t));
    c.count(0, t + 3600);
    TEST_ASSERT_EQUAL_UINT32(1, c.hour(0, t + 3600));
    TEST_ASSERT_EQUAL_UINT32(3, c.day(0, t + 3600));
    TEST_ASSERT_EQUAL_UINT32(0, c.day(0, t + 86400));
}

// --- segments --------------------------------------------------------------------------------

static void test_segments(void)
{
    static Segments s;
    s.clear();
    TEST_ASSERT_EQUAL_UINT32(0, blocksFor(0));
    TEST_ASSERT_EQUAL_UINT32(1, blocksFor(4088));
    TEST_ASSERT_EQUAL_UINT32(2, blocksFor(4089));
    TEST_ASSERT_EQUAL_UINT32(17, blocksFor(65536));
    for (uint32_t seg = 1; seg <= 5; seg++)
    {
        SegSum *x = s.add(seg, Stream::In);
        x->setSize(65536);
        x->addId(seg * 100);
        x->addId(seg * 100 + 99);
        x->newestDay = (uint16_t)(1000 + seg);
    }
    SegSum *o = s.add(6, Stream::Out);
    o->setSize(1000);
    o->setSidecarBlocks(1);
    TEST_ASSERT_EQUAL_UINT32(85, s.blocks(Stream::In));
    TEST_ASSERT_EQUAL_UINT32(2, s.blocks(Stream::Out));
    TEST_ASSERT_EQUAL_UINT32(300, s.holding(Stream::In, 305)->minId);
    TEST_ASSERT_EQUAL_UINT32(100, s.minLiveId(Stream::In));
    Quota q;
    uint32_t victim = 0;
    TEST_ASSERT_EQUAL(Evict::None, s.decide(Stream::In, q, 5, 600, 1010, victim));
    q.inBlocks = 80;
    TEST_ASSERT_EQUAL(Evict::Quota, s.decide(Stream::In, q, 5, 600, 1010, victim));
    TEST_ASSERT_EQUAL_UINT32(1, victim); // the oldest, never the open one
    q.inBlocks = 1000;
    TEST_ASSERT_EQUAL(Evict::Age, s.decide(Stream::In, q, 5, 600, 1001 + 91, victim));
    TEST_ASSERT_EQUAL(Evict::None, s.decide(Stream::In, q, 5, 600, 1001 + 90, victim));
    TEST_ASSERT_EQUAL(Evict::None, s.decide(Stream::In, q, 5, 600, 0, victim)); // no clock
    TEST_ASSERT_EQUAL(Evict::LiveIds, s.decide(Stream::In, q, 5, 100 + 32768, 1010, victim));
    TEST_ASSERT_EQUAL(Evict::None, s.decide(Stream::In, q, 5, 100 + 32767, 1010, victim));
    // A reader holds the oldest: deferred
    q.inBlocks = 80;
    TEST_ASSERT_TRUE(s.acquire(1));
    TEST_ASSERT_EQUAL(Evict::Deferred, s.decide(Stream::In, q, 5, 600, 1010, victim));
    TEST_ASSERT_EQUAL_UINT32(0, victim);
    s.release(1);
    TEST_ASSERT_EQUAL(Evict::Quota, s.decide(Stream::In, q, 5, 600, 1010, victim));
    // Only the open segment left: never evicted
    for (uint32_t seg = 1; seg <= 4; seg++)
    {
        s.remove(seg);
    }
    q.inBlocks = 1;
    TEST_ASSERT_EQUAL(Evict::None, s.decide(Stream::In, q, 5, 600, 1010, victim));
    // Live ids counted from the lowest live id, even when the oldest
    // segment holds only status reports (no id): the bitmap never aliases
    {
        static Segments r;
        r.clear();
        SegSum *a = r.add(1, Stream::In); // reports only
        a->setSize(65536);
        SegSum *b = r.add(2, Stream::In);
        b->addId(100);
        b->addId(200);
        r.add(3, Stream::In)->addId(201);
        Quota big;
        uint32_t v = 0;
        TEST_ASSERT_EQUAL(Evict::LiveIds, r.decide(Stream::In, big, 3, 100 + 32768, 0, v));
        TEST_ASSERT_EQUAL_UINT32(1, v);
        TEST_ASSERT_EQUAL(Evict::None, r.decide(Stream::In, big, 3, 100 + 32767, 0, v));
    }
    // Cursor order
    TEST_ASSERT_EQUAL_UINT32(5, s.after(Stream::In, 0)->seg);
    TEST_ASSERT_NULL(s.after(Stream::In, 5));
}

// --- text ------------------------------------------------------------------------------------

static void emit(void *ctx, uint32_t cp)
{
    std::string &s = *(std::string *)ctx;
    char b[5];
    size_t n = 0;
    Gsm7::putUtf8(b, sizeof(b), n, cp);
    s.append(b, n);
}

static std::string joinDeliver(const std::vector<std::vector<uint8_t>> &parts, bool *lone = nullptr)
{
    std::string out;
    TextJoin j(emit, &out);
    for (auto &p : parts)
    {
        Pdu::Decoded m;
        TEST_ASSERT_EQUAL(Pdu::Error::None, Pdu::decodeTpdu(p.data(), p.size(), m, nullptr, 0));
        j.part(p.data(), m);
    }
    j.finish();
    if (lone)
    {
        *lone = j.loneSurrogate();
    }
    return out;
}

static void test_text_surrogate_split(void)
{
    // U+1F600 split: high surrogate ends part 1, low starts part 2 (M2: phones do this)
    const auto p1 = Fx::deliverUcs2("+420600", {0x0041, 0xD83D}, 1, 1, 2);
    const auto p2 = Fx::deliverUcs2("+420600", {0xDE00, 0x0042}, 1, 2, 2);
    bool lone = true;
    TEST_ASSERT_EQUAL_STRING("A\xF0\x9F\x98\x80" "B", joinDeliver({p1, p2}, &lone).c_str());
    TEST_ASSERT_FALSE(lone);
    // Alone, part 1 ends with a lone surrogate
    TEST_ASSERT_EQUAL_STRING("A\xEF\xBF\xBD", joinDeliver({p1}, &lone).c_str());
    TEST_ASSERT_TRUE(lone);
}

static void test_text_gsm7_escape_split(void)
{
    // ESC at the end of part 1, 'e' (-> euro) at the start of part 2
    std::vector<uint8_t> a = Fx::septetsOf("ab");
    a.push_back(0x1B);
    const auto p1 = Fx::deliverGsm7("+420600", a, 2, 1, 2);
    const auto p2 = Fx::deliverGsm7("+420600", {0x65, 'c'}, 2, 2, 2);
    TEST_ASSERT_EQUAL_STRING("ab\xE2\x82\xAC" "c", joinDeliver({p1, p2}).c_str());
}

static std::string joinSubmit(const char *text, PduSubmit::Encoding enc, size_t &parts)
{
    static PduSubmit::Part p[PduSubmit::MAX_PARTS];
    PduSubmit::Options o;
    o.to = "+420700000001";
    o.encoding = enc;
    o.concatRef = 3;
    PduSubmit::Plan plan;
    TEST_ASSERT_EQUAL(PduSubmit::Error::None, PduSubmit::encode(text, strlen(text), o, p, PduSubmit::MAX_PARTS, plan));
    parts = plan.parts;
    std::string out;
    TextJoin j(emit, &out);
    for (size_t i = 0; i < plan.parts; i++)
    {
        Pdu::Decoded m;
        TEST_ASSERT_TRUE(decodeSubmit(p[i].tpdu, p[i].len, m));
        TEST_ASSERT_EQUAL_STRING("+420700000001", m.address.text);
        j.part(p[i].tpdu, m);
    }
    j.finish();
    return out;
}

static void test_text_submit_roundtrip(void)
{
    size_t parts = 0;
    const char *g =
        "GSM text with extension characters {[~]} and the euro sign \xE2\x82\xAC, long enough to need two parts: "
        "this sentence makes it longer than one hundred and sixty septets.";
    TEST_ASSERT_EQUAL_STRING(g, joinSubmit(g, PduSubmit::Encoding::Auto, parts).c_str());
    TEST_ASSERT_EQUAL_UINT32(2, parts);
    const char *u = "P\xC5\x99\xC3\xADli\xC5\xA1 \xC5\xBElu\xC5\xA5ou\xC4\x8Dk\xC3\xBD k\xC5\xAF\xC5\x88 "
                    "\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80"
                    "\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80"
                    "\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80"
                    "\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80"
                    "\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80";
    TEST_ASSERT_EQUAL_STRING(u, joinSubmit(u, PduSubmit::Encoding::Auto, parts).c_str());
    TEST_ASSERT_EQUAL_UINT32(2, parts);
    // Malformed SUBMIT
    Pdu::Decoded m;
    const uint8_t bad[] = {0x11, 0x00, 0x30};
    TEST_ASSERT_FALSE(decodeSubmit(bad, sizeof(bad), m));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_crc32);
    RUN_TEST(test_record_framing);
    RUN_TEST(test_log_record);
    RUN_TEST(test_in_and_out_bodies);
    RUN_TEST(test_small_file_and_sidecar);
    RUN_TEST(test_decide);
    RUN_TEST(test_transitions);
    RUN_TEST(test_scheduler_and_ttl);
    RUN_TEST(test_report_matching);
    RUN_TEST(test_report_table);
    RUN_TEST(test_reasm);
    RUN_TEST(test_indexes);
    RUN_TEST(test_segments);
    RUN_TEST(test_text_surrogate_split);
    RUN_TEST(test_text_gsm7_escape_split);
    RUN_TEST(test_text_submit_roundtrip);
    return UNITY_END();
}
