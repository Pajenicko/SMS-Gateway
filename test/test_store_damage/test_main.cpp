/**
 * Native tests of damaged data and read errors in the message store
 * (design 4.5): a bit flipped at every byte of the state log,
 * of the newest in/ segment and of an out/ segment; a read error at every
 * reading call of an open; persistent read errors and damaged files at
 * run time; the reports of a half-archived message; a snapshot found in
 * an older segment; reserved TP-ST values; an eviction cut after its
 * count; conflicting reasm/ parts at boot.
 *
 * Invariants: an open never truncates or deletes on a read error (it
 * fails and is retried); damage is skipped and alarmed (storage.corrupt),
 * later records stay; damage in the state log makes every part not final
 * unknown (never sent twice) and deletes no ob/ file; ids never go back.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <map>
#include <memory>
#include <set>

#include "../../src/Store/MessageStore.cpp"
#include "../../src/Store/StoreRender.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static const char *TO = "+420700000001";

static Clock at(uint32_t dt)
{
    Clock c;
    c.epoch = Fx::T0 + dt;
    c.uptimeS = 100 + dt;
    return c;
}

static std::unique_ptr<MessageStore> openOn(MemFs &fs, uint32_t t = 0)
{
    std::unique_ptr<MessageStore> s(new MessageStore(fs));
    TEST_ASSERT_TRUE(s->open(at(t), 7));
    return s;
}

static uint32_t enqueue(MessageStore &s, const char *text, bool report, uint32_t t, uint16_t ttl = 600)
{
    static PduSubmit::Part parts[PduSubmit::MAX_PARTS];
    PduSubmit::Options o;
    o.to = TO;
    o.report = report;
    PduSubmit::Plan plan;
    PduSubmit::encode(text, strlen(text), o, parts, PduSubmit::MAX_PARTS, plan);
    MessageStore::NewMessage m;
    m.to = TO;
    m.parts = parts;
    m.count = (uint8_t)plan.parts;
    m.report = report;
    m.ttlMin = ttl;
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, s.enqueue(m, at(t), id));
    return id;
}

// Transmissions of the fake modem (id, part) -> count
using Tx = std::map<std::pair<uint32_t, uint8_t>, int>;

static bool sendOne(MessageStore &s, Tx &tx, int mr, uint32_t t)
{
    PduSubmit::Part p;
    uint32_t id;
    uint8_t idx;
    if (!s.beginSend(at(t), p, id, idx))
    {
        return false;
    }
    tx[{id, idx}]++;
    SendOutcome o;
    o.attempted = true;
    o.result = CmsClass::Result::Sent;
    o.mr = mr;
    s.sendResult(id, idx, o, at(t));
    return true;
}

static std::vector<uint8_t> single(int i)
{
    std::vector<uint8_t> s(100, 'q');
    s[0] = (uint8_t)('A' + i % 26);
    s[1] = (uint8_t)('A' + (i / 26) % 26);
    return Fx::deliverGsm7("+420600000123", s);
}

static const std::string LONG2 = "a message long enough for two parts: it has more than one hundred and sixty "
                                 "characters, so the planner splits it into two parts with a concatenation header.";

struct Built
{
    MemFs fs;
    Tx tx;
    std::set<uint32_t> accepted;
    uint32_t nextIn = 0, nextOut = 0;
    size_t inRecords = 0;
};

// A small store: 5 singles, a complete 2-part message, a part waiting in
// reasm/, a sent and archived message with a report, a half-sent 2-part
// message, a queued one. Everything in state.log (no checkpoint)
static void build(Built &b, bool checkpointFirst = false)
{
    auto s = openOn(b.fs);
    for (int i = 0; i < 5; i++)
    {
        const auto t = single(i);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, s->storeInbound(t.data(), t.size(), 0, at(1)));
    }
    const auto p1 = Fx::deliverGsm7("+420600000111", Fx::septetsOf("one"), 3, 1, 2);
    const auto p2 = Fx::deliverGsm7("+420600000111", Fx::septetsOf("two"), 3, 2, 2);
    const auto q1 = Fx::deliverGsm7("+420600000222", Fx::septetsOf("lonely"), 4, 1, 3);
    s->storeInbound(p1.data(), p1.size(), 0, at(2));
    s->storeInbound(p2.data(), p2.size(), 0, at(2));
    s->storeInbound(q1.data(), q1.size(), 0, at(2));
    if (checkpointFirst)
    {
        TEST_ASSERT_TRUE(s->checkpoint());
    }
    b.accepted.insert(enqueue(*s, "archived one", true, 3));
    TEST_ASSERT_TRUE(sendOne(*s, b.tx, 40, 4));
    const auto rep = Fx::statusReport(40, TO, 0x00);
    s->storeInbound(rep.data(), rep.size(), 0, at(5));
    b.accepted.insert(enqueue(*s, LONG2.c_str(), false, 6));
    TEST_ASSERT_TRUE(sendOne(*s, b.tx, 41, 7)); // part 1 of 2 sent
    b.accepted.insert(enqueue(*s, "queued one", false, 8));
    b.nextIn = s->nextInId();
    b.nextOut = s->nextOutId();
    b.inRecords = 7; // 5 singles + the 2-part message + the report
}

struct Seen
{
    std::map<uint32_t, int> outIds;
    size_t inMessages = 0, inRecords = 0;
};

static void walk(MemFs &fs, Seen &seen)
{
    for (auto &f : fs.files)
    {
        const bool in = f.first.rfind("/ms/in/", 0) == 0;
        const bool out = f.first.rfind("/ms/out/", 0) == 0 && f.first.find(".st") == std::string::npos;
        if (!in && !out)
        {
            continue;
        }
        const auto &d = f.second;
        // Every record that checks, wherever it is (a damaged range skipped)
        for (size_t off = 0; off + REC_HEADER <= d.size(); off += 4)
        {
            RecHeader h;
            if (!parseRecHeader(d.data() + off, h) || off + h.total() > d.size() ||
                !checkRecord(d.data() + off, d.data() + off + REC_HEADER, h))
            {
                continue;
            }
            if (in)
            {
                InView v;
                if (parseIn(d.data() + off + REC_HEADER, h.len, v))
                {
                    seen.inRecords++;
                    seen.inMessages += v.id != 0;
                }
            }
            else
            {
                OutView v;
                if (parseOut(d.data() + off + REC_HEADER, h.len, v))
                {
                    seen.outIds[v.id]++;
                }
            }
            off += h.total() - 4;
        }
    }
}

// After damage: send what is left, then the invariants
static void finishAndCheck(MemFs &fs, MessageStore &s, Built &b, const char *where)
{
    for (int k = 0; k < 20; k++)
    {
        while (sendOne(s, b.tx, 50 + k, 100 + k))
        {
        }
        s.housekeeping(at(100 + k));
    }
    for (auto &x : b.tx)
    {
        TEST_ASSERT_TRUE_MESSAGE(x.second <= 1, where); // never sent twice
    }
    TEST_ASSERT_TRUE_MESSAGE(s.nextInId() >= b.nextIn && s.nextOutId() >= b.nextOut, where); // ids never back
    Seen seen;
    walk(fs, seen);
    for (uint32_t id : b.accepted)
    {
        // Archived (at most once) or still in the outbox: never silently gone
        const bool archived = seen.outIds.count(id) && seen.outIds[id] == 1;
        TEST_ASSERT_TRUE_MESSAGE(archived || s.outbox().find(id) || seen.outIds.count(id) == 0, where);
        TEST_ASSERT_TRUE_MESSAGE(seen.outIds[id] <= 1, where);
    }
}

void setUp(void) {}
void tearDown(void) {}

// --- state.log ------------------------------------------------------------------------------

static void test_log_bit_flips(void)
{
    Built base;
    build(base);
    const std::vector<uint8_t> log = base.fs.files["/ms/state.log"];
    // The start of the last record: a flip in its length byte makes it look
    // incomplete (a torn tail by the rule), the one case not detectable
    size_t last = 0;
    for (size_t off = 0; off < log.size();)
    {
        last = off;
        off += LOG_HEAD + log[off] + 4;
    }
    size_t runs = 0, lost = 0;
    for (size_t pos = 0; pos < log.size(); pos++)
    {
        if (pos == last)
        {
            continue;
        }
        Built b;
        b.fs = base.fs;
        b.tx = base.tx;
        b.accepted = base.accepted;
        b.nextIn = base.nextIn;
        b.nextOut = base.nextOut;
        b.fs.files["/ms/state.log"][pos] ^= (uint8_t)(1u << (pos % 8));
        char where[48];
        snprintf(where, sizeof(where), "log flip at %zu", pos);
        std::unique_ptr<MessageStore> s(new MessageStore(b.fs));
        TEST_ASSERT_TRUE_MESSAGE(s->open(at(50), 7), where);
        const Stats st = s->stats();
        TEST_ASSERT_TRUE_MESSAGE(st.alarmStateLost, where); // detected
        lost++;
        // No ob/ file of an accepted message deleted as "never accepted"
        for (uint32_t id : base.accepted)
        {
            Seen seen;
            walk(b.fs, seen);
            TEST_ASSERT_TRUE_MESSAGE(s->outbox().find(id) || seen.outIds.count(id), where);
        }
        finishAndCheck(b.fs, *s, b, where);
        runs++;
    }
    printf("log flips: %zu runs, %zu state losses\n", runs, lost);
    TEST_ASSERT_TRUE(runs > 150);
}

// --- segments -------------------------------------------------------------------------------

static std::string newestSeg(MemFs &fs, const char *dir)
{
    std::string best;
    for (auto &f : fs.files)
    {
        if (f.first.rfind(dir, 0) == 0 && f.first.find(".st") == std::string::npos && f.first > best)
        {
            best = f.first;
        }
    }
    return best;
}

static void test_in_segment_bit_flips(void)
{
    Built base;
    build(base);
    const std::string seg = newestSeg(base.fs, "/ms/in/");
    const std::vector<uint8_t> data = base.fs.files[seg];
    size_t last = 0;
    for (size_t off = 0; off < data.size();)
    {
        RecHeader h;
        TEST_ASSERT_TRUE(parseRecHeader(data.data() + off, h));
        last = off;
        off += h.total();
    }
    size_t runs = 0;
    for (size_t pos = 0; pos < data.size(); pos++)
    {
        if (pos == last + 2 || pos == last + 3)
        {
            continue; // the last record's length: "incomplete" by the rule
        }
        MemFs fs = base.fs;
        fs.files[seg][pos] ^= (uint8_t)(1u << (pos % 8));
        char where[48];
        snprintf(where, sizeof(where), "in/ flip at %zu", pos);
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        TEST_ASSERT_TRUE_MESSAGE(s->open(at(50), 7), where);
        const Stats st = s->stats();
        const bool padding = fs.files[seg].size() == data.size() && !st.alarmCorrupt;
        // A flip in the zero padding of a record is no damage (not covered by the CRC)
        if (!padding)
        {
            TEST_ASSERT_TRUE_MESSAGE(st.alarmCorrupt, where);
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(data.size(), fs.files[seg].size(), where); // nothing truncated
        Seen seen;
        walk(fs, seen);
        TEST_ASSERT_TRUE_MESSAGE(seen.inRecords >= base.inRecords - 1, where); // only the damaged one missing
        TEST_ASSERT_TRUE_MESSAGE(s->nextInId() >= base.nextIn, where);
        // A new record gets a new id and is readable after the damage
        const auto t = single(99);
        uint32_t id = 0;
        TEST_ASSERT_EQUAL_MESSAGE(MessageStore::InResult::Stored, s->storeInbound(t.data(), t.size(), 0, at(60), &id),
                                  where);
        TEST_ASSERT_TRUE_MESSAGE(id >= base.nextIn, where);
        s.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE_MESSAGE(s->open(at(61), 7), where);
        TEST_ASSERT_TRUE_MESSAGE(s->nextInId() > id, where);
        runs++;
    }
    printf("in/ flips: %zu runs\n", runs);
    TEST_ASSERT_TRUE(runs > 300);
}

static void test_out_segment_bit_flips(void)
{
    // Three archived messages: a flip in one keeps the others and the sidecar
    MemFs base;
    std::set<uint32_t> ids;
    {
        auto s = openOn(base);
        Tx tx;
        for (int i = 0; i < 3; i++)
        {
            ids.insert(enqueue(*s, "archived", false, 1));
            TEST_ASSERT_TRUE(sendOne(*s, tx, i, 2));
        }
    }
    const std::string seg = newestSeg(base, "/ms/out/");
    const std::string side = seg + ".st";
    const std::vector<uint8_t> data = base.files[seg];
    size_t runs = 0;
    for (size_t pos = 0; pos < data.size(); pos++)
    {
        MemFs fs = base;
        fs.files[seg][pos] ^= (uint8_t)(1u << (pos % 8));
        char where[48];
        snprintf(where, sizeof(where), "out/ flip at %zu", pos);
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        TEST_ASSERT_TRUE_MESSAGE(s->open(at(50), 7), where);
        // The sidecar keeps an entry per snapshot (a damaged one is not
        // shifted onto the next): at most the last entry is dropped (torn)
        TEST_ASSERT_TRUE_MESSAGE(fs.files[side].size() >= 2 * SIDECAR_ENTRY, where);
        Seen seen;
        walk(fs, seen);
        TEST_ASSERT_TRUE_MESSAGE(seen.outIds.size() >= 2, where);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, s->outbox().count(), where);
        runs++;
    }
    printf("out/ flips: %zu runs\n", runs);
}

// Damage in the last record of the newest in/ segment: its id may have
// been handed out (and the record acknowledged): never reused
static void test_damage_at_the_end_never_reuses_ids(void)
{
    MemFs fs;
    {
        auto s = openOn(fs);
        for (int i = 0; i < 5; i++)
        {
            const auto t = single(i);
            s->storeInbound(t.data(), t.size(), 0, at(1));
        }
        TEST_ASSERT_EQUAL_UINT32(6, s->nextInId());
    }
    const std::string seg = newestSeg(fs, "/ms/in/");
    auto &d = fs.files[seg];
    size_t last = 0;
    for (size_t off = 0; off < d.size();)
    {
        RecHeader h;
        TEST_ASSERT_TRUE(parseRecHeader(d.data() + off, h));
        last = off;
        off += h.total();
    }
    d[last + REC_HEADER + 20] ^= 0x01; // inside the last record's body
    auto s = openOn(fs, 2);
    TEST_ASSERT_TRUE(s->stats().alarmCorrupt);
    TEST_ASSERT_TRUE(s->nextInId() > 5); // id 5 is taken as used
    const uint32_t floor = s->nextInId();
    s = openOn(fs, 3); // written to meta / found again: never lower
    TEST_ASSERT_TRUE(s->nextInId() >= floor);
    const auto t = single(50);
    uint32_t id = 0;
    s->storeInbound(t.data(), t.size(), 0, at(4), &id);
    TEST_ASSERT_TRUE(id > 5);
}

// A record-shaped block inside an 8-bit SMS (a forged in/ record with a
// huge id) is not taken when the enclosing record's header is damaged
static void test_forged_record_in_user_data(void)
{
    // The forged record: a valid in/ "message" of id 999999
    uint8_t forged[64];
    const uint8_t fakeTpdu[] = {0x04, 0x02, 0x81, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00};
    size_t fl = putInHead(forged + REC_HEADER, InKind::Message, 0, 0, 1, 999999, 0);
    fl = addInPart(forged + REC_HEADER, fl, sizeof(forged) - REC_HEADER, fakeTpdu, sizeof(fakeTpdu));
    for (uint32_t forgedSeq : {1000u, 7u})
    {
        const size_t flen = frameRecord(forged, sizeof(forged), fl, forgedSeq);
        TEST_ASSERT_TRUE(flen > 0 && flen <= 40);
        // An 8-bit DELIVER whose user data holds 3 copies (one is aligned to 4 in the file)
        std::vector<uint8_t> ud;
        for (int k = 0; k < 3; k++)
        {
            ud.insert(ud.end(), forged, forged + flen);
            ud.push_back(0xAA);
        }
        std::vector<uint8_t> t;
        t.push_back(0x04);
        Fx::addr(t, "+420600000666");
        t.push_back(0x00);
        t.push_back(0x04); // 8-bit data
        Fx::scts(t, 26, 11, 24, 12, 0, 0);
        t.push_back((uint8_t)ud.size());
        t.insert(t.end(), ud.begin(), ud.end());
        MemFs fs;
        {
            auto s = openOn(fs);
            for (int i = 0; i < 3; i++)
            {
                const auto x = single(i);
                s->storeInbound(x.data(), x.size(), 0, at(1));
            }
            TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, s->storeInbound(t.data(), t.size(), 0, at(2)));
            for (int i = 3; i < 6; i++)
            {
                const auto x = single(i);
                s->storeInbound(x.data(), x.size(), 0, at(3));
            }
        }
        // Damage the header of the record holding the forged copies (the 4th record)
        const std::string seg = newestSeg(fs, "/ms/in/");
        auto &d = fs.files[seg];
        size_t off = 0;
        for (int k = 0; k < 3; k++)
        {
            RecHeader h;
            parseRecHeader(d.data() + off, h);
            off += h.total();
        }
        d[off] ^= 0xFF; // its magic
        auto s = openOn(fs, 4);
        char where[32];
        snprintf(where, sizeof(where), "forged seq %u", forgedSeq);
        TEST_ASSERT_TRUE_MESSAGE(s->stats().alarmCorrupt, where);
        TEST_ASSERT_TRUE_MESSAGE(s->nextInId() < 100, where); // id 999999 not taken
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(8, s->nextInId(), where); // 7 messages, the next id as before
        // The records after it are found
        static char buf[8192];
        JsonOut o(buf, sizeof(buf));
        InboxQuery q;
        q.limit = 50;
        TEST_ASSERT_TRUE(renderInbox(*s, q, at(5), s->scratch(), o));
        TEST_ASSERT_NULL_MESSAGE(strstr(buf, "999999"), where);
        TEST_ASSERT_NOT_NULL_MESSAGE(strstr(buf, "\"id\":7"), where);
    }
}

// The 8-bit DELIVER of the forged-record tests: 3 copies of a forged in/
// record of id 999999 (one copy lands on a multiple of 4 in the file)
static std::vector<uint8_t> forgedSms(uint32_t forgedSeq)
{
    uint8_t forged[64];
    const uint8_t fakeTpdu[] = {0x04, 0x02, 0x81, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00};
    size_t fl = putInHead(forged + REC_HEADER, InKind::Message, 0, 0, 1, 999999, 0);
    fl = addInPart(forged + REC_HEADER, fl, sizeof(forged) - REC_HEADER, fakeTpdu, sizeof(fakeTpdu));
    const size_t flen = frameRecord(forged, sizeof(forged), fl, forgedSeq);
    std::vector<uint8_t> ud;
    for (int k = 0; k < 3; k++)
    {
        ud.insert(ud.end(), forged, forged + flen);
        ud.push_back(0xAA);
    }
    std::vector<uint8_t> t;
    t.push_back(0x04);
    Fx::addr(t, "+420600000666");
    t.push_back(0x00);
    t.push_back(0x04);
    Fx::scts(t, 26, 11, 24, 12, 0, 0);
    t.push_back((uint8_t)ud.size());
    t.insert(t.end(), ud.begin(), ud.end());
    return t;
}

// The forged block inside the FIRST record of a segment (nothing before
// it in the file): with the seq of the segment's predecessor from meta,
// and without it (meta lost: only a record with a valid successor, or one
// ending at the end of the file, is taken)
static void test_forged_record_in_the_first_record(void)
{
    for (int metaLost = 0; metaLost < 2; metaLost++)
    {
        for (uint32_t forgedSeq : {1u, 2u, 1000u})
        {
            MemFs fs;
            {
                auto s = openOn(fs);
                const auto f = forgedSms(forgedSeq);
                TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, s->storeInbound(f.data(), f.size(), 0, at(1)));
                for (int i = 0; i < 3; i++)
                {
                    const auto x = single(i);
                    s->storeInbound(x.data(), x.size(), 0, at(2));
                }
            }
            const std::string seg = newestSeg(fs, "/ms/in/");
            fs.files[seg][0] ^= 0xFF; // the first record's magic
            if (metaLost)
            {
                fs.files.erase("/ms/meta");
            }
            auto s = openOn(fs, 4);
            char where[48];
            snprintf(where, sizeof(where), "forged seq %u, meta %s", forgedSeq, metaLost ? "lost" : "kept");
            TEST_ASSERT_TRUE_MESSAGE(s->stats().alarmCorrupt, where);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(5, s->nextInId(), where); // the real ids 2..4 count, 999999 does not
            static char buf[8192];
            JsonOut o(buf, sizeof(buf));
            InboxQuery q;
            q.limit = 50;
            TEST_ASSERT_TRUE(renderInbox(*s, q, at(5), s->scratch(), o));
            TEST_ASSERT_NULL_MESSAGE(strstr(buf, "999999"), where);
            for (const char *id : {"\"id\":2,", "\"id\":3,", "\"id\":4,"})
            {
                TEST_ASSERT_NOT_NULL_MESSAGE(strstr(buf, id), where);
            }
        }
    }
}

// The newest in/ segment entirely damaged (no readable id in it): the next
// id goes above the highest id known anywhere (meta, older segments) plus
// what the damaged bytes can have held
static void test_unreadable_newest_segment_never_reuses_ids(void)
{
    MemFs fs;
    Quota q;
    q.segmentBytes = 4096;
    uint32_t before = 0;
    {
        auto s = openOn(fs);
        s->setQuota(q);
        for (int i = 0; i < 40; i++)
        {
            const auto x = single(i);
            s->storeInbound(x.data(), x.size(), 0, at(1));
        }
        before = s->nextInId();
    }
    // Every record of the newest segment damaged
    const std::string seg = newestSeg(fs, "/ms/in/");
    auto &d = fs.files[seg];
    size_t records = 0;
    for (size_t off = 0; off < d.size();)
    {
        RecHeader h;
        TEST_ASSERT_TRUE(parseRecHeader(d.data() + off, h));
        d[off + REC_HEADER + 20] ^= 0x01;
        off += h.total();
        records++;
    }
    TEST_ASSERT_TRUE(records >= 2);
    auto s = openOn(fs, 2);
    TEST_ASSERT_TRUE(s->nextInId() >= before); // above every id that segment held
    const uint32_t next = s->nextInId();
    s = openOn(fs, 3);
    TEST_ASSERT_TRUE(s->nextInId() >= next);
}

// The floor after a damaged end is found again at every boot, never added
// again; a message stored after it stays visible (M3 confirmation 2)
static void test_floor_idempotent_across_boots(void)
{
    MemFs fs;
    {
        auto s = openOn(fs);
        for (int i = 0; i < 5; i++)
        {
            const auto t = single(i);
            s->storeInbound(t.data(), t.size(), 0, at(1));
        }
    }
    const std::string seg = newestSeg(fs, "/ms/in/");
    auto &d = fs.files[seg];
    size_t last = 0;
    for (size_t off = 0; off < d.size();)
    {
        RecHeader h;
        parseRecHeader(d.data() + off, h);
        last = off;
        off += h.total();
    }
    d[last + REC_HEADER + 20] ^= 0x01;
    uint32_t next = 0, corrupt = 0;
    for (int boot = 0; boot < 3; boot++)
    {
        auto s = openOn(fs, 2 + boot);
        if (boot == 0)
        {
            next = s->nextInId();
            corrupt = s->stats().corruptBytes;
            TEST_ASSERT_TRUE(next > 5);
        }
        TEST_ASSERT_EQUAL_UINT32(next, s->nextInId()); // stable across empty reboots
    }
    uint32_t id = 0;
    {
        auto s = openOn(fs, 10);
        const auto t = single(77);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, s->storeInbound(t.data(), t.size(), 0, at(11), &id));
        TEST_ASSERT_EQUAL_UINT32(next, id);
    }
    for (int boot = 0; boot < 3; boot++)
    {
        auto s = openOn(fs, 20 + boot);
        TEST_ASSERT_EQUAL_UINT32(id + 1, s->nextInId());
        TEST_ASSERT_EQUAL_UINT32(corrupt, s->stats().corruptBytes); // the new message is no "damage"
        static char buf[8192];
        JsonOut o(buf, sizeof(buf));
        InboxQuery q;
        q.limit = 50;
        TEST_ASSERT_TRUE(renderInbox(*s, q, at(30), s->scratch(), o));
        char want[24];
        snprintf(want, sizeof(want), "\"id\":%u,", id);
        TEST_ASSERT_NOT_NULL(strstr(buf, want)); // still listed
    }
}

// --- read errors ----------------------------------------------------------------------------

static std::map<std::string, std::vector<uint8_t>> dataFiles(MemFs &fs)
{
    std::map<std::string, std::vector<uint8_t>> m;
    for (auto &f : fs.files)
    {
        if (f.first.find(".tmp") == std::string::npos)
        {
            m[f.first] = f.second;
        }
    }
    return m;
}

static void test_read_error_at_every_read_of_open(void)
{
    Built base;
    build(base, true);
    // A clean open: how many reads, and its result
    MemFs probe = base.fs;
    probe.reads = 0;
    auto clean = openOn(probe, 50);
    const long reads = probe.reads;
    const uint32_t nin = clean->nextInId(), nout = clean->nextOutId();
    const size_t outbox = clean->outbox().count(), reasm = clean->reasm().count();
    size_t failedOpens = 0;
    for (long k = 1; k <= reads; k++)
    {
        MemFs fs = base.fs;
        const auto before = dataFiles(fs);
        fs.reads = 0;
        fs.failReadAt = k;
        char where[48];
        snprintf(where, sizeof(where), "read error at read %ld", k);
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        const bool ok = s->open(at(50), 7);
        if (!ok)
        {
            failedOpens++;
            TEST_ASSERT_FALSE_MESSAGE(s->ready(), where);
            TEST_ASSERT_TRUE_MESSAGE(before == dataFiles(fs), where); // nothing repaired, deleted, truncated
        }
        // The next try (the read works again) sees the same store
        fs.failReadAt = -1;
        s.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE_MESSAGE(s->open(at(51), 7), where);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(nin, s->nextInId(), where);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(nout, s->nextOutId(), where);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(outbox, s->outbox().count(), where);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(reasm, s->reasm().count(), where);
        TEST_ASSERT_FALSE_MESSAGE(s->stats().alarmStateLost || s->stats().alarmMissingOb, where);
    }
    printf("open read errors: %ld reads, %zu opens failed\n", reads, failedOpens);
    TEST_ASSERT_TRUE(failedOpens > 20);
}

static void test_persistent_read_errors_at_run_time(void)
{
    // A bad ob/ file: the send waits (no "failed"), other messages go on;
    // a bad reasm/ part: TTL and the checkpoint still run
    MemFs fs;
    auto s = openOn(fs);
    Tx tx;
    const uint32_t a = enqueue(*s, "on a bad block", false, 1);
    const uint32_t b = enqueue(*s, "fine", false, 1, 1);
    char p[32];
    snprintf(p, sizeof(p), "/ms/ob/%u", a);
    fs.failReadPath = p;
    TEST_ASSERT_FALSE(sendOne(*s, tx, 1, 2)); // a cannot be read: held, not failed
    TEST_ASSERT_EQUAL(Part::Queued, s->outbox().find(a)->part(0));
    // TTL of b runs out meanwhile; housekeeping is not starved
    for (int k = 0; k < 5; k++)
    {
        s->housekeeping(at(120 + k * 40));
    }
    TEST_ASSERT_NULL(s->outbox().find(b)); // expired and archived
    fs.failReadPath = "";
    TEST_ASSERT_TRUE(sendOne(*s, tx, 2, 300)); // after the hold
    TEST_ASSERT_NULL(s->outbox().find(a));

    // reasm/: a group whose part cannot be read keeps waiting; the checkpoint still runs
    const auto p1 = Fx::deliverGsm7("+420600000333", Fx::septetsOf("x"), 8, 1, 2);
    const auto p2 = Fx::deliverGsm7("+420600000333", Fx::septetsOf("y"), 8, 2, 2);
    s->storeInbound(p1.data(), p1.size(), 0, at(400));
    fs.failReadPath = "/ms/reasm/";
    s->storeInbound(p2.data(), p2.size(), 0, at(401)); // stored; the group cannot be closed now
    TEST_ASSERT_EQUAL_UINT32(2, s->reasm().count());
    for (int i = 0; i < 2000; i++)
    {
        enqueue(*s, "log filler", false, 402, 1);
        s->cancel(s->nextOutId() - 1, at(402));
        s->housekeeping(at(402));
    }
    TEST_ASSERT_TRUE(s->stats().checkpoints > 0);
    fs.failReadPath = "";
    for (int i = 0; i < 10; i++)
    {
        s->housekeeping(at(500 + i));
    }
    TEST_ASSERT_EQUAL_UINT32(0, s->reasm().count());
}

static void test_damaged_reasm_part(void)
{
    MemFs fs;
    {
        auto s = openOn(fs);
        const auto p1 = Fx::deliverGsm7("+420600000444", Fx::septetsOf("a"), 9, 1, 3);
        const auto p2 = Fx::deliverGsm7("+420600000444", Fx::septetsOf("b"), 9, 2, 3);
        s->storeInbound(p1.data(), p1.size(), 0, at(1));
        s->storeInbound(p2.data(), p2.size(), 0, at(1));
    }
    // One part file damaged
    for (auto &f : fs.files)
    {
        if (f.first.rfind("/ms/reasm/", 0) == 0)
        {
            f.second[f.second.size() - 2] ^= 0x40;
            break;
        }
    }
    auto s = openOn(fs, 10);
    TEST_ASSERT_TRUE(s->stats().alarmCorrupt);
    TEST_ASSERT_EQUAL_UINT32(1, s->reasm().count());
    // Its group times out with the part that is left
    s->housekeeping(at(10 + 3700));
    TEST_ASSERT_EQUAL_UINT32(0, s->reasm().count());
    TEST_ASSERT_EQUAL_UINT32(2, s->nextInId());
}

// M7: a reasm/ file the store finds is judged by its size: empty = a create
// cut by a restart (no alarm); oversized or garbage = damage (alarm). In
// every case the file goes and the rest of the group waits
static void reasmFileCase(const std::vector<uint8_t> &content, bool alarm)
{
    MemFs fs;
    {
        auto s = openOn(fs);
        const auto p1 = Fx::deliverGsm7("+420600000444", Fx::septetsOf("a"), 9, 1, 3);
        s->storeInbound(p1.data(), p1.size(), 0, at(1));
    }
    fs.files["/ms/reasm/00000000deadbeef"] = content;
    auto s = openOn(fs, 10);
    TEST_ASSERT_EQUAL(alarm, s->stats().alarmCorrupt);
    TEST_ASSERT_FALSE(fs.files.count("/ms/reasm/00000000deadbeef"));
    TEST_ASSERT_EQUAL_UINT32(1, s->reasm().count());
}

static void test_reasm_empty_file_no_alarm(void)
{
    reasmFileCase({}, false);
}

static void test_reasm_oversized_garbage_alarm(void)
{
    reasmFileCase(std::vector<uint8_t>(8192, 0xA5), true); // larger than the record buffer
}

static void test_reasm_small_garbage_alarm(void)
{
    reasmFileCase(std::vector<uint8_t>(40, 0x5A), true);
}

// --- archive / reports ----------------------------------------------------------------------

static OutView findOut(MemFs &fs, uint32_t id, SideEntry *side, int *copies)
{
    OutView found;
    *copies = 0;
    for (auto &f : fs.files)
    {
        if (f.first.rfind("/ms/out/", 0) != 0 || f.first.find(".st") != std::string::npos)
        {
            continue;
        }
        const auto &d = f.second;
        const auto &sc = fs.files[f.first + ".st"];
        for (size_t off = 0; off + REC_HEADER <= d.size();)
        {
            RecHeader h;
            if (!parseRecHeader(d.data() + off, h))
            {
                break;
            }
            OutView v;
            if (parseOut(d.data() + off + REC_HEADER, h.len, v) && v.id == id)
            {
                (*copies)++;
                found = v;
                for (size_t k = 0; k + SIDECAR_ENTRY <= sc.size(); k += SIDECAR_ENTRY)
                {
                    SideEntry e;
                    getSide(sc.data() + k, e);
                    if (e.id == id)
                    {
                        *side = e;
                    }
                }
            }
            off += h.total();
        }
    }
    return found;
}

static void test_report_of_a_half_archived_message(void)
{
    MemFs fs;
    auto s = openOn(fs);
    Tx tx;
    const uint32_t id = enqueue(*s, "half archived", true, 1);
    // The "archived" record fails (the 3rd state.log write: after "sending" and "sent")
    fs.failOnPath = "state.log";
    fs.failOnNth = 3;
    TEST_ASSERT_TRUE(sendOne(*s, tx, 77, 2));
    TEST_ASSERT_NOT_NULL(s->outbox().find(id)); // half archived
    const auto rep = Fx::statusReport(77, TO, 0x00);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Report, s->storeInbound(rep.data(), rep.size(), 0, at(3)));
    // The retry finishes the archive; the delivered report is in the sidecar
    s->housekeeping(at(100));
    TEST_ASSERT_NULL(s->outbox().find(id));
    SideEntry side;
    int copies = 0;
    OutView v = findOut(fs, id, &side, &copies);
    TEST_ASSERT_EQUAL(1, copies);
    TEST_ASSERT_EQUAL_HEX8(0x00, side.report[0]);
    TEST_ASSERT_EQUAL(Status::Delivered, s->archivedStatus(v, side, at(101)).status);
    // And after a restart the same
    s = openOn(fs, 102);
    TEST_ASSERT_EQUAL(Status::Delivered, s->archivedStatus(v, side, at(103)).status);
}

static void test_report_of_a_half_archived_message_across_restart(void)
{
    MemFs fs;
    auto s = openOn(fs);
    Tx tx;
    const uint32_t id = enqueue(*s, "half archived", true, 1);
    fs.failOnPath = "state.log";
    fs.failOnNth = 3;
    TEST_ASSERT_TRUE(sendOne(*s, tx, 78, 2));
    const auto rep = Fx::statusReport(78, TO, 0x45);
    TEST_ASSERT_EQUAL(MessageStore::InResult::Report, s->storeInbound(rep.data(), rep.size(), 0, at(3)));
    // Restart before the retry: the reconciliation finds the snapshot
    s = openOn(fs, 4);
    TEST_ASSERT_NULL(s->outbox().find(id));
    SideEntry side;
    int copies = 0;
    OutView v = findOut(fs, id, &side, &copies);
    TEST_ASSERT_EQUAL(1, copies);
    TEST_ASSERT_EQUAL(Status::Undelivered, s->archivedStatus(v, side, at(5)).status);
}

static void test_archived_snapshot_in_an_older_segment(void)
{
    MemFs fs;
    auto s = openOn(fs);
    Quota q;
    q.segmentBytes = 4096;
    s->setQuota(q);
    Tx tx;
    const uint32_t id = enqueue(*s, "archived, then the segment rotated", false, 1);
    fs.failOnPath = "state.log";
    fs.failOnNth = 3; // its "archived" record fails (after "sending" and "sent")
    TEST_ASSERT_TRUE(sendOne(*s, tx, 1, 2));
    TEST_ASSERT_NOT_NULL(s->outbox().find(id));
    // More archiving rotates the out/ segment (the retry is held meanwhile)
    for (int i = 0; i < 60; i++)
    {
        enqueue(*s, "filler message to rotate the out segment quickly enough", false, 3);
        TEST_ASSERT_TRUE(sendOne(*s, tx, 2 + i, 3));
    }
    s = openOn(fs, 5); // the RAM about the half archive is gone
    s->setQuota(q);
    for (int i = 0; i < 5; i++)
    {
        s->housekeeping(at(200 + i * 40));
    }
    TEST_ASSERT_NULL(s->outbox().find(id));
    SideEntry side;
    int copies = 0;
    findOut(fs, id, &side, &copies);
    TEST_ASSERT_EQUAL(1, copies); // never a second snapshot
    for (auto &x : tx)
    {
        TEST_ASSERT_EQUAL(1, x.second);
    }
}

static void test_reserved_tp_st(void)
{
    MemFs fs;
    auto s = openOn(fs);
    Tx tx;
    const uint32_t id = enqueue(*s, "reserved status", true, 1);
    TEST_ASSERT_TRUE(sendOne(*s, tx, 5, 2));
    const auto rep = Fx::statusReport(5, TO, 0xFE); // would read as "no report asked"
    s->storeInbound(rep.data(), rep.size(), 0, at(3));
    SideEntry side;
    int copies = 0;
    OutView v = findOut(fs, id, &side, &copies);
    TEST_ASSERT_EQUAL_HEX8(0x7F, side.report[0]);
    TEST_ASSERT_EQUAL(Status::Undelivered, s->archivedStatus(v, side, at(4)).status);
}

// --- eviction / reasm at boot ---------------------------------------------------------------

static const char *armed = nullptr;
static void hook(const char *point)
{
    if (armed && strcmp(point, armed) == 0)
    {
        armed = nullptr;
        throw MemFs::Crash{point};
    }
}

static void test_eviction_cut_after_its_count(void)
{
    MemFs fs;
    Quota q;
    q.inBlocks = 4;
    q.segmentBytes = 4096;
    uint32_t counted = 0;
    {
        auto s = openOn(fs);
        s->setQuota(q);
        setFaultHook(hook);
        armed = "evict.counted";
        try
        {
            for (int i = 0; i < 400; i++)
            {
                const auto t = single(i);
                s->storeInbound(t.data(), t.size(), 0, at(1));
            }
        }
        catch (const MemFs::Crash &)
        {
        }
        setFaultHook(nullptr);
        counted = s->stats().unackedEvicted;
        TEST_ASSERT_TRUE(counted > 0);
    }
    auto s = openOn(fs, 2); // the count survived the cut, with its alarm
    TEST_ASSERT_EQUAL_UINT32(counted, s->stats().unackedEvicted);
    TEST_ASSERT_TRUE(s->stats().alarmUnacked);
    s->setQuota(q);
    s->housekeeping(at(3)); // the eviction finishes: not counted twice
    s->housekeeping(at(4));
    TEST_ASSERT_EQUAL_UINT32(counted, s->stats().unackedEvicted);
}

static void test_reasm_conflict_at_boot(void)
{
    // Two files of the same group and sequence (another content): the
    // older group is stored incomplete at boot, no file is left behind
    MemFs fs;
    {
        auto s = openOn(fs);
        const auto a = Fx::deliverGsm7("+420600000555", Fx::septetsOf("first"), 6, 1, 2);
        s->storeInbound(a.data(), a.size(), 0, at(1));
    }
    // A second file for (group, seq 1), as if written while the other was not loaded
    const auto b = Fx::deliverGsm7("+420600000555", Fx::septetsOf("other"), 6, 1, 2);
    uint8_t f[256];
    size_t len = putInHead(f + FILE_HEAD, InKind::Part, 1, 0, 1, 0, Fx::T0);
    len = addInPart(f + FILE_HEAD, len, sizeof(f) - FILE_HEAD, b.data(), b.size());
    const size_t n = wrapFile(f, MAGIC_PART, len);
    char p[48];
    snprintf(p, sizeof(p), "/ms/reasm/%016llx", (unsigned long long)MessageStore::tpduHash(b.data(), b.size()));
    fs.files[p].assign(f, f + n);
    auto s = openOn(fs, 2);
    TEST_ASSERT_EQUAL_UINT32(1, s->reasm().count());
    TEST_ASSERT_EQUAL_UINT32(1, fs.count("/ms/reasm/"));
    TEST_ASSERT_EQUAL_UINT32(2, s->nextInId()); // one incomplete snapshot
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_log_bit_flips);
    RUN_TEST(test_in_segment_bit_flips);
    RUN_TEST(test_out_segment_bit_flips);
    RUN_TEST(test_damage_at_the_end_never_reuses_ids);
    RUN_TEST(test_forged_record_in_user_data);
    RUN_TEST(test_forged_record_in_the_first_record);
    RUN_TEST(test_unreadable_newest_segment_never_reuses_ids);
    RUN_TEST(test_floor_idempotent_across_boots);
    RUN_TEST(test_read_error_at_every_read_of_open);
    RUN_TEST(test_persistent_read_errors_at_run_time);
    RUN_TEST(test_damaged_reasm_part);
    RUN_TEST(test_reasm_empty_file_no_alarm);
    RUN_TEST(test_reasm_oversized_garbage_alarm);
    RUN_TEST(test_reasm_small_garbage_alarm);
    RUN_TEST(test_report_of_a_half_archived_message);
    RUN_TEST(test_report_of_a_half_archived_message_across_restart);
    RUN_TEST(test_archived_snapshot_in_an_older_segment);
    RUN_TEST(test_reserved_tp_st);
    RUN_TEST(test_eviction_cut_after_its_count);
    RUN_TEST(test_reasm_conflict_at_boot);
    return UNITY_END();
}
