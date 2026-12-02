/**
 * Native tests of the message store engine (src/Store/MessageStore.h)
 * on an in-memory file system: inbound (single, multi-part, duplicates,
 * status reports), outbound (queue, send results, retry / failure /
 * unknown, TTL, cancel, archive, sidecars, late reports), checkpoint and
 * replay, eviction, torn tails, and the reconciliation rules of design
 * 4.5. The crash sweeps are in test/test_store_crash.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <memory>

#include "../../src/Store/MessageStore.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static const char *TO = "+420700000001";

static Clock at(uint32_t dt, uint32_t up = 0)
{
    Clock c;
    c.epoch = Fx::T0 + dt;
    c.uptimeS = 100 + (up ? up : dt);
    return c;
}

struct Rig
{
    MemFs fs;
    std::unique_ptr<MessageStore> st;
    Rig() { reopen(at(0)); }
    void reopen(const Clock &c)
    {
        st.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE(st->open(c, 0x1122334455667788ull));
    }
    MessageStore &s() { return *st; }
};

static MessageStore::InResult in(Rig &r, const std::vector<uint8_t> &t, const Clock &c, uint32_t *id = nullptr)
{
    return r.s().storeInbound(t.data(), t.size(), 0, c, id);
}

static uint32_t enqueueText(Rig &r, const char *text, bool report, const Clock &c, uint16_t ttl = 60,
                            bool high = false, PduSubmit::Encoding enc = PduSubmit::Encoding::Auto)
{
    static PduSubmit::Part parts[PduSubmit::MAX_PARTS];
    PduSubmit::Options o;
    o.to = TO;
    o.report = report;
    o.validityMin = 60;
    o.encoding = enc;
    o.concatRef = 7;
    PduSubmit::Plan plan;
    TEST_ASSERT_EQUAL(PduSubmit::Error::None, PduSubmit::encode(text, strlen(text), o, parts, PduSubmit::MAX_PARTS, plan));
    MessageStore::NewMessage m;
    m.to = TO;
    m.parts = parts;
    m.count = (uint8_t)plan.parts;
    m.encoding = plan.encoding;
    m.report = report;
    m.validityMin = 60;
    m.ttlMin = ttl;
    m.high = high;
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.s().enqueue(m, c, id));
    return id;
}

static SendOutcome sent(int mr)
{
    SendOutcome o;
    o.attempted = true;
    o.result = CmsClass::Result::Sent;
    o.mr = mr;
    return o;
}

static SendOutcome cms(int code)
{
    SendOutcome o;
    o.attempted = true;
    o.result = CmsClass::classify(code);
    o.cms = code;
    return o;
}

// Sends the next part with outcome o; returns false when nothing was ready
static bool sendNext(Rig &r, const SendOutcome &o, const Clock &c, uint32_t *idOut = nullptr, uint8_t *partOut = nullptr)
{
    PduSubmit::Part p;
    uint32_t id;
    uint8_t idx;
    if (!r.s().beginSend(c, p, id, idx))
    {
        return false;
    }
    TEST_ASSERT_TRUE(p.len > 0);
    r.s().sendResult(id, idx, o, c);
    if (idOut)
    {
        *idOut = id;
    }
    if (partOut)
    {
        *partOut = idx;
    }
    return true;
}

static void drain(Rig &r, const Clock &c)
{
    for (int i = 0; i < 100 && r.s().housekeeping(c); i++)
    {
    }
}

// The archived snapshot of id: status via the sidecar
static bool findArchived(Rig &r, uint32_t id, OutView &v, SideEntry &side)
{
    MessageStore &s = r.s();
    for (size_t i = 0; i < Segments::CAPACITY; i++)
    {
        SegSum &sum = s.segments().slot(i);
        if (!sum.seg || sum.stream() != Stream::Out)
        {
            continue;
        }
        const uint32_t n = s.sidecarCount(sum.seg);
        for (uint32_t k = 0; k < n; k++)
        {
            if (!s.readSidecar(sum.seg, k, side) || side.id != id)
            {
                continue;
            }
            static uint8_t rec[MAX_RECORD];
            uint32_t next;
            const size_t len = s.readRecord(Stream::Out, sum.seg, side.offset, rec, next);
            TEST_ASSERT_TRUE(len > 0);
            TEST_ASSERT_TRUE(parseOut(rec + REC_HEADER, len, v));
            TEST_ASSERT_EQUAL_UINT32(id, v.id);
            return true;
        }
    }
    return false;
}

static Status archivedStatus(Rig &r, uint32_t id, const Clock &c, bool *final = nullptr)
{
    OutView v;
    SideEntry side;
    TEST_ASSERT_TRUE_MESSAGE(findArchived(r, id, v, side), "not archived");
    const StatusResult sr = r.s().archivedStatus(v, side, c);
    if (final)
    {
        *final = sr.final;
    }
    return sr.status;
}

void setUp(void) {}
void tearDown(void) {}

// --- inbound ---------------------------------------------------------------------------------

static void test_fresh_store(void)
{
    Rig r;
    TEST_ASSERT_TRUE(r.s().ready());
    TEST_ASSERT_EQUAL_UINT64(0x1122334455667788ull, r.s().stats().instanceId);
    TEST_ASSERT_TRUE(r.fs.size("/ms/meta") > 0);
    // Reopened: the same instance (a new id only after a format)
    r.st.reset(new MessageStore(r.fs));
    TEST_ASSERT_TRUE(r.st->open(at(1), 0x99));
    TEST_ASSERT_EQUAL_UINT64(0x1122334455667788ull, r.s().stats().instanceId);
}

static void test_single_and_duplicate(void)
{
    Rig r;
    const auto t = Fx::deliverGsm7("+420600000123", Fx::septetsOf("Hello there"));
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t, at(1), &id));
    TEST_ASSERT_EQUAL_UINT32(1, id);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, t, at(2)));
    // The dedup window survives a restart
    r.reopen(at(3));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, t, at(4)));
    const auto t2 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("Second"));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t2, at(5), &id));
    TEST_ASSERT_EQUAL_UINT32(2, id);
    TEST_ASSERT_EQUAL_UINT32(3, r.s().nextInId());
}

static void test_multipart_reassembly(void)
{
    Rig r;
    const auto p1 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("part one "), 9, 1, 3);
    const auto p2 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("part two "), 9, 2, 3);
    const auto p3 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("part three"), 9, 3, 3);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p3, at(1)));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p1, at(2)));
    TEST_ASSERT_EQUAL_UINT32(2, r.fs.count("/ms/reasm/"));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, p1, at(3)));
    r.reopen(at(4)); // parts survive in reasm/
    TEST_ASSERT_EQUAL_UINT32(2, r.s().reasm().count());
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p2, at(5)));
    TEST_ASSERT_EQUAL_UINT32(0, r.fs.count("/ms/reasm/"));
    TEST_ASSERT_EQUAL_UINT32(0, r.s().reasm().count());
    TEST_ASSERT_EQUAL_UINT32(2, r.s().nextInId());
    // All three are duplicates now (the archive tail)
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, p2, at(6)));
    r.reopen(at(7));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, p3, at(8)));
    // The snapshot holds the parts in order
    uint8_t rec[MAX_RECORD];
    uint32_t next;
    const size_t len = r.s().readRecord(Stream::In, r.s().openSeg(Stream::In), 0, rec, next);
    InView v;
    TEST_ASSERT_TRUE(parseIn(rec + REC_HEADER, len, v));
    TEST_ASSERT_EQUAL(InKind::Message, v.kind);
    TEST_ASSERT_EQUAL_UINT8(3, v.parts);
    TEST_ASSERT_EQUAL_UINT32(1, v.id);
    TEST_ASSERT_EQUAL_MEMORY(p1.data(), v.tpdu[0], p1.size());
    TEST_ASSERT_EQUAL_MEMORY(p3.data(), v.tpdu[2], p3.size());
}

static void test_reasm_timeout_and_full(void)
{
    Rig r;
    const auto p1 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("lonely"), 4, 1, 2);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p1, at(1)));
    drain(r, at(1000));
    TEST_ASSERT_EQUAL_UINT32(1, r.s().reasm().count());
    drain(r, at(1 + 3600));
    TEST_ASSERT_EQUAL_UINT32(0, r.s().reasm().count());
    uint8_t rec[MAX_RECORD];
    uint32_t next;
    const size_t len = r.s().readRecord(Stream::In, r.s().openSeg(Stream::In), 0, rec, next);
    InView v;
    TEST_ASSERT_TRUE(parseIn(rec + REC_HEADER, len, v));
    TEST_ASSERT_EQUAL(InKind::Incomplete, v.kind);
    // A full reasm/ closes the oldest group
    for (int g = 0; g < 64; g++)
    {
        const auto p = Fx::deliverGsm7("+420600000123", Fx::septetsOf("x"), (uint8_t)(100 + g), 1, 2);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p, at(4000 + g)));
    }
    TEST_ASSERT_EQUAL_UINT32(64, r.s().reasm().count());
    const auto more = Fx::deliverGsm7("+420600000123", Fx::septetsOf("y"), 200, 1, 2);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, more, at(5000)));
    TEST_ASSERT_EQUAL_UINT32(64, r.s().reasm().count());
    TEST_ASSERT_EQUAL_UINT32(3, r.s().nextInId()); // incomplete #1, closed oldest #2
}

static void test_long_message_pieces(void)
{
    // 12 parts: the first 10 become one incomplete snapshot, the rest later
    Rig r;
    for (uint8_t i = 1; i <= 12; i++)
    {
        const auto p = Fx::deliverGsm7("+420600000123", Fx::septetsOf("piece"), 33, i, 12);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, p, at(i)));
    }
    TEST_ASSERT_EQUAL_UINT32(2, r.s().reasm().count());
    TEST_ASSERT_EQUAL_UINT32(2, r.s().nextInId());
}

// --- outbound --------------------------------------------------------------------------------

static void test_send_and_reports(void)
{
    Rig r;
    // 2 parts (UCS-2, > 70 units)
    const char *text = "Příliš žluťoučký kůň úpěl ďábelské ódy. Příliš žluťoučký kůň úpěl ďábelské ódy! 😀😀";
    const uint32_t id = enqueueText(r, text, true, at(1));
    TEST_ASSERT_EQUAL_UINT32(1, id);
    TEST_ASSERT_TRUE(r.fs.size("/ms/ob/1") > 0);
    const OutEntry *e = r.s().outbox().find(id);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT8(2, e->parts);
    TEST_ASSERT_EQUAL(Status::Queued, r.s().outboxStatus(*e, at(1)).status);
    uint32_t sid;
    uint8_t part;
    TEST_ASSERT_TRUE(sendNext(r, sent(14), at(2), &sid, &part));
    TEST_ASSERT_EQUAL_UINT8(0, part);
    TEST_ASSERT_EQUAL(Status::Sending, r.s().outboxStatus(*r.s().outbox().find(id), at(2)).status);
    TEST_ASSERT_TRUE(sendNext(r, sent(15), at(3), &sid, &part));
    TEST_ASSERT_EQUAL_UINT8(1, part);
    // Archived at once: ob/ gone, outbox empty, two pending reports
    TEST_ASSERT_NULL(r.s().outbox().find(id));
    TEST_ASSERT_EQUAL(-1, r.fs.size("/ms/ob/1"));
    TEST_ASSERT_EQUAL_UINT32(2, r.s().reports().count());
    bool final = true;
    TEST_ASSERT_EQUAL(Status::Sent, archivedStatus(r, id, at(4), &final));
    TEST_ASSERT_FALSE(final);
    // Report of part 2 (national format), then a restart, then part 1
    const auto rep2 = Fx::statusReport(15, "700000001", 0x00);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Report, in(r, rep2, at(8)));
    TEST_ASSERT_EQUAL_UINT32(1, r.s().reports().count());
    r.reopen(at(9));
    TEST_ASSERT_EQUAL_UINT32(1, r.s().reports().count());
    TEST_ASSERT_EQUAL(Status::Sent, archivedStatus(r, id, at(9), &final));
    TEST_ASSERT_FALSE(final);
    const auto rep1 = Fx::statusReport(14, "+420700000001", 0x00);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Report, in(r, rep1, at(10)));
    TEST_ASSERT_EQUAL_UINT32(0, r.s().reports().count());
    TEST_ASSERT_EQUAL(Status::Delivered, archivedStatus(r, id, at(10), &final));
    TEST_ASSERT_TRUE(final);
    // The same report again (the modem offered it twice): a duplicate
    TEST_ASSERT_EQUAL(MessageStore::InResult::Duplicate, in(r, rep1, at(11)));
    r.reopen(at(12));
    TEST_ASSERT_EQUAL(Status::Delivered, archivedStatus(r, id, at(12)));
    // Inbox ids untouched by reports
    TEST_ASSERT_EQUAL_UINT32(1, r.s().nextInId());
}

static void test_report_before_archive_and_failed(void)
{
    Rig r;
    const uint32_t id = enqueueText(r, "single part", true, at(1));
    PduSubmit::Part p;
    uint32_t sid;
    uint8_t idx;
    TEST_ASSERT_TRUE(r.s().beginSend(at(2), p, sid, idx));
    r.s().sendResult(sid, idx, sent(3), at(2));
    const auto rep = Fx::statusReport(3, TO, 0x45); // undelivered
    TEST_ASSERT_EQUAL(MessageStore::InResult::Report, in(r, rep, at(5)));
    bool final = false;
    TEST_ASSERT_EQUAL(Status::Undelivered, archivedStatus(r, id, at(5), &final));
    TEST_ASSERT_TRUE(final);
}

static void test_retry_38_then_failed(void)
{
    Rig r;
    const uint32_t id = enqueueText(r, "to an invalid national number", false, at(1));
    TEST_ASSERT_TRUE(sendNext(r, cms(38), at(2)));
    const OutEntry *e = r.s().outbox().find(id);
    TEST_ASSERT_EQUAL(Part::Queued, e->part(0));
    TEST_ASSERT_EQUAL_UINT8(1, e->attempts(0));
    // Backoff: not ready at once
    TEST_ASSERT_FALSE(sendNext(r, cms(38), at(3)));
    TEST_ASSERT_TRUE(sendNext(r, cms(38), at(2 + BACKOFF_BASE_S)));
    TEST_ASSERT_NULL(r.s().outbox().find(id)); // failed after 2 attempts: archived
    bool final = false;
    TEST_ASSERT_EQUAL(Status::Failed, archivedStatus(r, id, at(40), &final));
    TEST_ASSERT_TRUE(final);
}

static void test_failed_part_skips_rest(void)
{
    Rig r;
    const char *longText =
        "This is a long GSM text that needs more than one part because it is longer than one hundred and sixty "
        "characters in total, so the planner splits it into two parts with a UDH.";
    const uint32_t id = enqueueText(r, longText, false, at(1));
    TEST_ASSERT_TRUE(sendNext(r, sent(1), at(2)));
    TEST_ASSERT_TRUE(sendNext(r, cms(21), at(3))); // permanent
    bool final = false;
    TEST_ASSERT_EQUAL(Status::PartiallySent, archivedStatus(r, id, at(4), &final));
    TEST_ASSERT_TRUE(final);
    // Three parts, the first ambiguous: unknown, the rest skipped
    const char *longer =
        "Another long GSM text that needs three parts: it is longer than three hundred and six characters so the "
        "planner has to split it into three parts with a UDH each, which is what this test wants to check here, "
        "including the skipped state of the parts after an ambiguous result of the first part of all of them.";
    const uint32_t id2 = enqueueText(r, longer, false, at(5));
    SendOutcome amb;
    amb.attempted = true;
    amb.result = CmsClass::Result::Ambiguous;
    TEST_ASSERT_TRUE(sendNext(r, amb, at(6)));
    OutView v;
    SideEntry side;
    TEST_ASSERT_TRUE(findArchived(r, id2, v, side));
    TEST_ASSERT_EQUAL_UINT8(3, v.parts);
    TEST_ASSERT_EQUAL(Part::Unknown, (Part)(v.head[0].st & 0x0F));
    TEST_ASSERT_EQUAL(Part::Skipped, (Part)(v.head[1].st & 0x0F));
    TEST_ASSERT_EQUAL(Part::Skipped, (Part)(v.head[2].st & 0x0F));
    TEST_ASSERT_EQUAL(Status::Unknown, r.s().archivedStatus(v, side, at(7)).status);
}

static void test_not_attempted_keeps_attempts(void)
{
    Rig r;
    const uint32_t id = enqueueText(r, "hello", false, at(1));
    SendOutcome o; // not attempted (modem not ready)
    TEST_ASSERT_TRUE(sendNext(r, o, at(2)));
    const OutEntry *e = r.s().outbox().find(id);
    TEST_ASSERT_EQUAL(Part::Queued, e->part(0));
    TEST_ASSERT_EQUAL_UINT8(0, e->attempts(0));
}

static void test_restart_while_sending_is_unknown(void)
{
    Rig r;
    const uint32_t id = enqueueText(r, "never twice", false, at(1));
    PduSubmit::Part p;
    uint32_t sid;
    uint8_t idx;
    TEST_ASSERT_TRUE(r.s().beginSend(at(2), p, sid, idx));
    // Power cut during AT+CMGS
    r.reopen(at(3));
    TEST_ASSERT_FALSE(r.s().beginSend(at(4), p, sid, idx));
    drain(r, at(5));
    bool final = false;
    TEST_ASSERT_EQUAL(Status::Unknown, archivedStatus(r, id, at(5), &final));
    TEST_ASSERT_TRUE(final);
}

static void test_ttl_and_cancel(void)
{
    Rig r;
    const uint32_t a = enqueueText(r, "expires", false, at(1), 1);
    const uint32_t b = enqueueText(r, "canceled", false, at(1), 60);
    drain(r, at(30));
    TEST_ASSERT_NOT_NULL(r.s().outbox().find(a));
    drain(r, at(62));
    TEST_ASSERT_NULL(r.s().outbox().find(a));
    TEST_ASSERT_EQUAL(Status::Expired, archivedStatus(r, a, at(62)));
    TEST_ASSERT_EQUAL(MessageStore::CancelResult::Ok, r.s().cancel(b, at(63)));
    TEST_ASSERT_EQUAL(Status::Canceled, archivedStatus(r, b, at(63)));
    TEST_ASSERT_EQUAL(MessageStore::CancelResult::NotFound, r.s().cancel(b, at(64)));
}

static void test_priority_and_backoff_order(void)
{
    Rig r;
    const uint32_t a = enqueueText(r, "first normal", false, at(1));
    const uint32_t b = enqueueText(r, "second normal", false, at(2));
    const uint32_t c = enqueueText(r, "urgent", false, at(3), 60, true);
    uint32_t sid;
    TEST_ASSERT_TRUE(sendNext(r, sent(1), at(4), &sid));
    TEST_ASSERT_EQUAL_UINT32(c, sid);
    TEST_ASSERT_TRUE(sendNext(r, cms(41), at(5), &sid)); // a in backoff
    TEST_ASSERT_EQUAL_UINT32(a, sid);
    TEST_ASSERT_TRUE(sendNext(r, sent(2), at(6), &sid)); // b is not blocked
    TEST_ASSERT_EQUAL_UINT32(b, sid);
    TEST_ASSERT_FALSE(sendNext(r, sent(3), at(7)));
    TEST_ASSERT_TRUE(sendNext(r, sent(3), at(5 + BACKOFF_BASE_S), &sid));
    TEST_ASSERT_EQUAL_UINT32(a, sid);
}

static void test_idempotency_and_full(void)
{
    Rig r;
    PduSubmit::Part parts[1];
    PduSubmit::Options o;
    o.to = TO;
    PduSubmit::Plan plan;
    PduSubmit::encode("x", 1, o, parts, 1, plan);
    MessageStore::NewMessage m;
    m.to = TO;
    m.parts = parts;
    m.count = 1;
    m.idemKey = 77;
    m.idemBody = 5;
    uint32_t id = 0, id2 = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.s().enqueue(m, at(1), id));
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Replay, r.s().enqueue(m, at(2), id2));
    TEST_ASSERT_EQUAL_UINT32(id, id2);
    r.reopen(at(3));
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Replay, r.s().enqueue(m, at(4), id2));
    m.idemBody = 6;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Conflict, r.s().enqueue(m, at(5), id2));
    m.idemKey = 0;
    for (int i = 1; i < 150; i++)
    {
        TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.s().enqueue(m, at(6), id2));
    }
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Full, r.s().enqueue(m, at(7), id2));
}

// --- durability ------------------------------------------------------------------------------

static void test_checkpoint_and_replay(void)
{
    Rig r;
    uint32_t last = 0;
    // Enough state changes for a checkpoint (> 32 kB of log)
    for (int round = 0; round < 40; round++)
    {
        for (int k = 0; k < 20; k++)
        {
            last = enqueueText(r, "checkpoint me", true, at(round * 100 + k));
        }
        for (int k = 0; k < 20; k++)
        {
            TEST_ASSERT_TRUE(sendNext(r, sent((round * 20 + k) & 0xFF), at(round * 100 + 50 + k)));
        }
        drain(r, at(round * 100 + 90));
    }
    TEST_ASSERT_TRUE(r.s().stats().checkpoints >= 1);
    TEST_ASSERT_TRUE(r.fs.size("/ms/state.ckp") > 0);
    const uint32_t reports = (uint32_t)r.s().reports().count();
    TEST_ASSERT_EQUAL_UINT32(384, reports); // full table, oldest dropped
    TEST_ASSERT_TRUE(r.s().stats().reportsDropped > 0);
    r.reopen(at(5000));
    TEST_ASSERT_EQUAL_UINT32(reports, r.s().reports().count());
    TEST_ASSERT_EQUAL_UINT32(last + 1, r.s().nextOutId());
    TEST_ASSERT_EQUAL_UINT32(0, r.s().outbox().count());
    TEST_ASSERT_EQUAL(Status::Sent, archivedStatus(r, last, at(5000)));
    // A dropped report: the oldest message is final "sent"
    bool final = false;
    TEST_ASSERT_EQUAL(Status::Sent, archivedStatus(r, 1, at(5000), &final));
    TEST_ASSERT_TRUE(final);
}

static void test_torn_tails(void)
{
    Rig r;
    const auto t1 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("one"));
    const auto t2 = Fx::deliverGsm7("+420600000123", Fx::septetsOf("two"));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t1, at(1)));
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t2, at(2)));
    const uint32_t id = enqueueText(r, "a", false, at(3));
    // Garbage at the end of the in/ segment and of the state log
    char p[40];
    MessageStore::segPath(p, sizeof(p), Stream::In, r.s().openSeg(Stream::In));
    const size_t before = r.fs.files[p].size();
    r.fs.files[p].insert(r.fs.files[p].end(), {0x52, 0x53, 0x10, 0x00, 1, 2, 3});
    r.fs.files["/ms/state.log"].insert(r.fs.files["/ms/state.log"].end(), {0x05, 0x02, 0, 0});
    r.reopen(at(4));
    TEST_ASSERT_EQUAL_UINT32(before, r.fs.files[p].size());
    TEST_ASSERT_EQUAL_UINT32(2, r.s().stats().tornTails);
    TEST_ASSERT_NOT_NULL(r.s().outbox().find(id));
    TEST_ASSERT_EQUAL_UINT32(3, r.s().nextInId());
    // The log was compacted (checkpoint), appends work
    TEST_ASSERT_EQUAL_UINT32(0, r.s().stats().logBytes);
    TEST_ASSERT_TRUE(sendNext(r, sent(1), at(5)));
    r.reopen(at(6));
    TEST_ASSERT_NULL(r.s().outbox().find(id));
}

static void test_damaged_checkpoint_unknown(void)
{
    Rig r;
    const uint32_t a = enqueueText(r, "keep me", false, at(1));
    TEST_ASSERT_TRUE(r.s().checkpoint());
    r.fs.files["/ms/state.ckp"][40] ^= 0x55;
    r.st.reset(new MessageStore(r.fs));
    TEST_ASSERT_TRUE(r.st->open(at(2), 1));
    TEST_ASSERT_TRUE(r.s().stats().alarmStateLost);
    drain(r, at(3));
    // Never sent again: unknown
    TEST_ASSERT_EQUAL(Status::Unknown, archivedStatus(r, a, at(3)));
}

static void test_eviction_and_acks(void)
{
    Rig r;
    Quota q;
    q.inBlocks = 40; // ~160 kB: a few segments
    r.s().setQuota(q);
    std::vector<uint8_t> s(150, 'a');
    uint32_t id = 0;
    for (int i = 0; i < 1200; i++)
    {
        s[0] = (uint8_t)('A' + i % 26);
        s[1] = (uint8_t)('A' + (i / 26) % 26);
        s[2] = (uint8_t)('A' + (i / 676) % 26);
        const auto t = Fx::deliverGsm7("+420600000123", s);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t, at(i), &id));
        if (i == 10)
        {
            uint32_t ids[] = {1, 2, 3, 11, 999999};
            uint32_t changed = 0;
            TEST_ASSERT_TRUE(r.s().ack(ids, 5, changed));
            TEST_ASSERT_EQUAL_UINT32(4, changed);
        }
    }
    const Stats st = r.s().stats();
    TEST_ASSERT_TRUE(st.evictions > 0);
    TEST_ASSERT_TRUE(st.inBlocks <= q.inBlocks + 17);
    TEST_ASSERT_TRUE(st.unackedEvicted > 0);
    TEST_ASSERT_TRUE(st.alarmUnacked);
    TEST_ASSERT_FALSE(r.s().acked(1)); // evicted ids are not live
    r.reopen(at(2000));
    r.s().setQuota(q);
    TEST_ASSERT_EQUAL_UINT32(id + 1, r.s().nextInId());
    TEST_ASSERT_EQUAL_UINT32(st.inSegments, r.s().stats().inSegments);
    // Acks persisted for live ids
    uint32_t ids[] = {id};
    uint32_t changed = 0;
    TEST_ASSERT_TRUE(r.s().ack(ids, 1, changed));
    r.reopen(at(2001));
    TEST_ASSERT_TRUE(r.s().acked(id));
    TEST_ASSERT_FALSE(r.s().acked(id - 1));
}

static void test_out_eviction_drops_reports(void)
{
    Rig r;
    Quota q;
    q.outBlocks = 20;
    r.s().setQuota(q);
    for (int i = 0; i < 1000; i++)
    {
        enqueueText(r, "evict my reports, a somewhat longer text to fill the out segments faster", true, at(i));
        TEST_ASSERT_TRUE(sendNext(r, sent(i & 0xFF), at(i)));
        drain(r, at(i));
    }
    const Stats st = r.s().stats();
    TEST_ASSERT_TRUE(st.evictions > 0);
    TEST_ASSERT_TRUE(st.reportsDropped > 0);
    TEST_ASSERT_TRUE(st.outBlocks <= q.outBlocks + 18);
    // No pending report points to an evicted segment
    for (size_t i = 0; i < Reports::CAPACITY; i++)
    {
        const RepEntry &e = r.s().reports().slot(i);
        TEST_ASSERT_TRUE(!e.id || !e.seg || r.s().segments().find(e.seg));
    }
    const size_t reports = r.s().reports().count();
    r.reopen(at(500));
    TEST_ASSERT_EQUAL_UINT32(reports, r.s().reports().count());
}

static void test_ob_without_queued_and_missing_ob(void)
{
    Rig r;
    // ob/ written by a crash before its queued record: never accepted
    r.fs.files["/ms/ob/50"] = {1, 2, 3};
    const uint32_t a = enqueueText(r, "lost file", false, at(1));
    r.fs.files.erase("/ms/ob/" + std::to_string(a));
    r.reopen(at(2));
    TEST_ASSERT_EQUAL(-1, r.fs.size("/ms/ob/50"));
    TEST_ASSERT_TRUE(r.s().stats().alarmMissingOb);
    drain(r, at(3));
    OutView v;
    SideEntry side;
    TEST_ASSERT_TRUE(findArchived(r, a, v, side));
    TEST_ASSERT_EQUAL(Part::Failed, (Part)(v.head[0].st & 0x0F));
    // Ids never reused (ob/50 was seen)
    TEST_ASSERT_TRUE(r.s().nextOutId() > 50);
}

static void test_partition_guard(void)
{
    // Quotas larger than the partition can hold: the 60 % guard evicts
    Rig r;
    r.fs.maxBytes = 512 * 1024;
    std::vector<uint8_t> s(150, 'a');
    for (int i = 0; i < 2000; i++)
    {
        s[0] = (uint8_t)('A' + i % 26);
        s[1] = (uint8_t)('A' + (i / 26) % 26);
        s[2] = (uint8_t)('A' + (i / 676) % 26);
        const auto t = Fx::deliverGsm7("+420600000123", s);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, in(r, t, at(i)));
        if (i % 50 == 0)
        {
            drain(r, at(i, 1000 * (uint32_t)i)); // uptime moves on: the guard checks every 10 min
        }
    }
    TEST_ASSERT_TRUE(r.s().stats().evictions > 0);
    TEST_ASSERT_TRUE(r.fs.used() <= r.fs.maxBytes * 60 / 100 + 3 * 65536);
}

static void test_wipe(void)
{
    Rig r;
    in(r, Fx::deliverGsm7("+420600000123", Fx::septetsOf("bye")), at(1));
    enqueueText(r, "bye", false, at(1));
    TEST_ASSERT_TRUE(r.s().wipe(at(2), 0xABC));
    TEST_ASSERT_EQUAL_UINT64(0xABC, r.s().stats().instanceId);
    TEST_ASSERT_EQUAL_UINT32(1, r.s().nextInId());
    TEST_ASSERT_EQUAL_UINT32(0, r.s().outbox().count());
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_fresh_store);
    RUN_TEST(test_single_and_duplicate);
    RUN_TEST(test_multipart_reassembly);
    RUN_TEST(test_reasm_timeout_and_full);
    RUN_TEST(test_long_message_pieces);
    RUN_TEST(test_send_and_reports);
    RUN_TEST(test_report_before_archive_and_failed);
    RUN_TEST(test_retry_38_then_failed);
    RUN_TEST(test_failed_part_skips_rest);
    RUN_TEST(test_not_attempted_keeps_attempts);
    RUN_TEST(test_restart_while_sending_is_unknown);
    RUN_TEST(test_ttl_and_cancel);
    RUN_TEST(test_priority_and_backoff_order);
    RUN_TEST(test_idempotency_and_full);
    RUN_TEST(test_checkpoint_and_replay);
    RUN_TEST(test_torn_tails);
    RUN_TEST(test_damaged_checkpoint_unknown);
    RUN_TEST(test_eviction_and_acks);
    RUN_TEST(test_out_eviction_drops_reports);
    RUN_TEST(test_ob_without_queued_and_missing_ob);
    RUN_TEST(test_partition_guard);
    RUN_TEST(test_wipe);
    return UNITY_END();
}
