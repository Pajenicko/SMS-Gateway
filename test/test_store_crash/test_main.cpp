/**
 * Crash consistency of the message store (design 4.5): a scenario of
 * received messages (single, multi-part, status reports), queued and sent
 * messages, acks, checkpoints, segment rotation and eviction is cut by a
 * power loss before every single file operation in turn (and, in a second
 * sweep, with the crashing append torn in half), and at every named fault
 * point of the multi-file sequences, and a single I/O error (a failed file
 * operation without a restart) is injected at every operation in turn.
 * After each cut a new store is opened
 * on the same files (the RAM is gone), the modem offers again what it
 * still holds, the outbox is sent to the end, and the invariants are
 * checked:
 *
 * - every received record the store acknowledged is stored exactly once
 *   (in/ or reasm/), nothing twice;
 * - every accepted message is archived exactly once (or still queued);
 * - no part is transmitted twice: a part cut during AT+CMGS ends unknown;
 * - sent parts are "sent", transmitted ones are "sent" or "unknown";
 * - sidecars match their segments, ids never go back;
 * - a second open of the recovered files changes nothing.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <map>
#include <memory>
#include <set>

#include "../../src/Store/MessageStore.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static const char *TO = "+420700000001";

struct Model
{
    std::vector<std::vector<uint8_t>> inbound; // every record the modem ever offered
    std::vector<bool> acked;
    std::set<uint32_t> accepted;
    std::map<std::pair<uint32_t, uint8_t>, int> transmitted;
    std::map<std::pair<uint32_t, uint8_t>, uint8_t> mrOf;
    uint32_t t = 0;
    int mr = 0;
    uint32_t maxIn = 0, maxOut = 0;
};

static Clock clk(Model &m)
{
    m.t += 2;
    Clock c;
    c.epoch = Fx::T0 + m.t;
    c.uptimeS = 50 + m.t;
    return c;
}

static void deliver(MessageStore &s, Model &m, size_t i)
{
    const auto &t = m.inbound[i];
    const MessageStore::InResult r = s.storeInbound(t.data(), t.size(), 0, clk(m));
    if (r == MessageStore::InResult::Stored || r == MessageStore::InResult::Duplicate ||
        r == MessageStore::InResult::Report)
    {
        m.acked[i] = true;
    }
}

static size_t offer(Model &m, const std::vector<uint8_t> &t)
{
    m.inbound.push_back(t);
    m.acked.push_back(false);
    return m.inbound.size() - 1;
}

static uint32_t enqueue(MessageStore &s, Model &m, const char *text, bool report)
{
    static PduSubmit::Part parts[PduSubmit::MAX_PARTS];
    PduSubmit::Options o;
    o.to = TO;
    o.report = report;
    o.concatRef = (uint8_t)m.t;
    PduSubmit::Plan plan;
    PduSubmit::encode(text, strlen(text), o, parts, PduSubmit::MAX_PARTS, plan);
    MessageStore::NewMessage n;
    n.to = TO;
    n.parts = parts;
    n.count = (uint8_t)plan.parts;
    n.report = report;
    n.ttlMin = 72 * 60;
    uint32_t id = 0;
    if (s.enqueue(n, clk(m), id) == MessageStore::EnqResult::Ok)
    {
        m.accepted.insert(id);
        m.maxOut = id + 1 > m.maxOut ? id + 1 : m.maxOut;
    }
    return id;
}

// Sends what is ready; every beginSend that returns is a real transmission
static void sendAll(MessageStore &s, Model &m, int max = 1000)
{
    for (int i = 0; i < max; i++)
    {
        PduSubmit::Part p;
        uint32_t id;
        uint8_t idx;
        const Clock c = clk(m);
        if (!s.beginSend(c, p, id, idx))
        {
            if (!s.housekeeping(c))
            {
                return;
            }
            continue;
        }
        m.transmitted[{id, idx}]++;
        SendOutcome o;
        o.attempted = true;
        o.result = CmsClass::Result::Sent;
        o.mr = m.mr++ & 0xFF;
        m.mrOf[{id, idx}] = (uint8_t)o.mr;
        s.sendResult(id, idx, o, clk(m));
    }
}

static std::vector<uint8_t> single(int i)
{
    std::vector<uint8_t> s(120, 'a');
    s[0] = (uint8_t)('A' + i % 26);
    s[1] = (uint8_t)('A' + (i / 26) % 26);
    s[2] = (uint8_t)('A' + (i / 676) % 26);
    return Fx::deliverGsm7("+420600000123", s);
}

// The scenario. big = enough received data for two segment rotations
static void scenario(MessageStore &s, Model &m, int singles, int outBulk = 0)
{
    for (int i = 0; i < outBulk; i++)
    {
        enqueue(s, m, "bulk outgoing message to fill more than one out segment", false);
        if (i % 100 == 99)
        {
            sendAll(s, m);
        }
    }
    sendAll(s, m);
    for (int i = 0; i < singles; i++)
    {
        deliver(s, m, offer(m, single(i)));
        if (i == singles / 2)
        {
            // A multi-part message, parts out of order, a duplicate between
            const size_t a = offer(m, Fx::deliverUcs2("+420600000111", {0x0041, 0xD83D}, 5, 1, 3));
            const size_t b = offer(m, Fx::deliverUcs2("+420600000111", {0xDE00, 0x0042}, 5, 2, 3));
            const size_t c = offer(m, Fx::deliverUcs2("+420600000111", {0x0043}, 5, 3, 3));
            deliver(s, m, c);
            deliver(s, m, a);
            deliver(s, m, c);
            deliver(s, m, b);
        }
    }
    const uint32_t a = enqueue(s, m, "first message", true);
    const uint32_t b = enqueue(s, m,
                               "second message, long enough for two parts: it has more than one hundred and sixty "
                               "characters so the planner splits it into two parts with a concatenation header.",
                               true);
    enqueue(s, m, "third, no report", false);
    sendAll(s, m);
    // A report for a's part (archived by now) and for b's second part
    if (m.mrOf.count({a, 0}))
    {
        deliver(s, m, offer(m, Fx::statusReport(m.mrOf[{a, 0}], TO, 0x00, 0, 0)));
    }
    if (m.mrOf.count({b, 1}))
    {
        deliver(s, m, offer(m, Fx::statusReport(m.mrOf[{b, 1}], "700000001", 0x41, 0, 0)));
    }
    uint32_t ids[] = {1, 2, 3, s.nextInId() - 1};
    uint32_t changed;
    s.ack(ids, 4, changed);
    s.checkpoint();
    for (int k = 0; k < 4; k++)
    {
        enqueue(s, m, "after the checkpoint", k & 1);
    }
    sendAll(s, m, 3);
    for (int i = 0; i < 4; i++)
    {
        deliver(s, m, offer(m, single(10000 + i)));
    }
    sendAll(s, m);
    for (int i = 0; i < 20; i++)
    {
        s.housekeeping(clk(m));
    }
}

// --- inspection of the files -----------------------------------------------------------------

struct Inventory
{
    std::map<uint64_t, int> inHashes; // TPDU hash -> occurrences (in/ + reasm/)
    std::map<uint32_t, int> inIds;
    std::map<uint32_t, int> outIds;
    std::map<uint32_t, OutView> outSnap;
    bool sidecarsOk = true;
};

static void walkSegment(MemFs &fs, const std::string &path, Stream s, Inventory &inv)
{
    const auto &f = fs.files[path];
    size_t off = 0, records = 0;
    while (off + REC_HEADER <= f.size())
    {
        RecHeader h;
        if (!parseRecHeader(f.data() + off, h) || off + h.total() > f.size() ||
            !checkRecord(f.data() + off, f.data() + off + REC_HEADER, h))
        {
            break;
        }
        const uint8_t *body = f.data() + off + REC_HEADER;
        if (s == Stream::In)
        {
            InView v;
            TEST_ASSERT_TRUE(parseIn(body, h.len, v));
            for (size_t i = 0; i < v.parts; i++)
            {
                inv.inHashes[MessageStore::tpduHash(v.tpdu[i], v.len[i])]++;
            }
            if (v.id)
            {
                inv.inIds[v.id]++;
            }
        }
        else
        {
            OutView v;
            TEST_ASSERT_TRUE(parseOut(body, h.len, v));
            inv.outIds[v.id]++;
            inv.outSnap[v.id] = v; // tpdu pointers not used
        }
        records++;
        off += h.total();
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(f.size(), off, "a segment with a damaged tail after recovery");
    if (s == Stream::Out)
    {
        const std::string side = path + ".st";
        const long n = fs.size(side.c_str());
        if (n < 0 || (size_t)n != records * SIDECAR_ENTRY)
        {
            inv.sidecarsOk = false;
        }
    }
}

static Inventory inventory(MemFs &fs)
{
    Inventory inv;
    std::vector<std::string> names;
    for (auto &f : fs.files)
    {
        names.push_back(f.first);
    }
    for (auto &n : names)
    {
        if (n.rfind("/ms/in/", 0) == 0)
        {
            walkSegment(fs, n, Stream::In, inv);
        }
        else if (n.rfind("/ms/out/", 0) == 0 && n.find(".st") == std::string::npos)
        {
            walkSegment(fs, n, Stream::Out, inv);
        }
        else if (n.rfind("/ms/reasm/", 0) == 0)
        {
            const auto &b = fs.files[n];
            size_t len = 0;
            const uint8_t *body = unwrapFile(b.data(), b.size(), MAGIC_PART, len);
            InView v;
            TEST_ASSERT_NOT_NULL(body);
            TEST_ASSERT_TRUE(parseIn(body, len, v));
            inv.inHashes[MessageStore::tpduHash(v.tpdu[0], v.len[0])]++;
        }
    }
    return inv;
}

// --- recovery + checks -----------------------------------------------------------------------

static void recoverAndCheck(MemFs &fs, Model &m, bool strictPresence, const char *where)
{
    fs.failAt = -1;
    fs.failReadAt = -1;
    fs.crashAt = -1;
    fs.tornAppend = false;
    const bool emptyCreate = fs.emptyCreate;
    fs.emptyCreate = false;
    setFaultHook(nullptr);
    std::unique_ptr<MessageStore> s(new MessageStore(fs));
    TEST_ASSERT_TRUE_MESSAGE(s->open(clk(m), 7), where);
    // A cut never loses an ob/ file of an accepted message
    TEST_ASSERT_FALSE_MESSAGE(s->stats().alarmMissingOb, where);
    TEST_ASSERT_FALSE_MESSAGE(s->stats().alarmStateLost, where);
    // A file left empty by a cut create is no damage (M7)
    if (emptyCreate)
    {
        TEST_ASSERT_FALSE_MESSAGE(s->stats().alarmCorrupt, where);
    }
    TEST_ASSERT_TRUE_MESSAGE(s->nextInId() >= m.maxIn && s->nextOutId() >= m.maxOut, where);
    // The modem offers again what it still holds: everything not acked,
    // and the newest acked ones (deleted only after a later clean list)
    size_t ackedSeen = 0;
    for (size_t i = m.inbound.size(); i-- > 0;)
    {
        if (!m.acked[i] || ackedSeen++ < 100)
        {
            deliver(*s, m, i);
        }
    }
    sendAll(*s, m);
    for (int i = 0; i < 50 && s->housekeeping(clk(m)); i++)
    {
    }
    const Inventory inv = inventory(fs);
    // Received: once, never twice
    for (size_t i = 0; i < m.inbound.size(); i++)
    {
        const uint64_t h = MessageStore::tpduHash(m.inbound[i].data(), m.inbound[i].size());
        auto it = inv.inHashes.find(h);
        const int n = it == inv.inHashes.end() ? 0 : it->second;
        TEST_ASSERT_TRUE_MESSAGE(n <= 1, where);
        if (strictPresence)
        {
            TEST_ASSERT_EQUAL_INT_MESSAGE(1, n, where);
        }
    }
    for (auto &x : inv.inIds)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, x.second, where);
    }
    // Sent: archived once; no part transmitted twice
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, s->outbox().count(), where);
    for (uint32_t id : m.accepted)
    {
        auto it = inv.outIds.find(id);
        // With eviction an old snapshot may be gone; never twice
        TEST_ASSERT_TRUE_MESSAGE(it == inv.outIds.end() ? !strictPresence : it->second == 1, where);
    }
    for (auto &x : inv.outIds)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(1, x.second, where);
        const OutView &v = inv.outSnap.at(x.first);
        for (uint8_t p = 0; p < v.parts; p++)
        {
            const int tx = m.transmitted.count({x.first, p}) ? m.transmitted[{x.first, p}] : 0;
            const Part st = (Part)(v.head[p].st & 0x0F);
            TEST_ASSERT_TRUE_MESSAGE(tx <= 1, where);
            if (st == Part::Sent)
            {
                TEST_ASSERT_EQUAL_INT_MESSAGE(1, tx, where);
            }
            if (tx == 1)
            {
                TEST_ASSERT_TRUE_MESSAGE(st == Part::Sent || st == Part::Unknown, where);
            }
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(inv.sidecarsOk, where);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0, fs.count("/ms/ob/"), where);
    // A second open changes nothing
    const uint32_t nin = s->nextInId(), nout = s->nextOutId();
    const size_t files = fs.files.size();
    const long ops = fs.ops;
    s.reset(new MessageStore(fs));
    TEST_ASSERT_TRUE_MESSAGE(s->open(clk(m), 8), where);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(nin, s->nextInId(), where);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(nout, s->nextOutId(), where);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(files, fs.files.size(), where);
    TEST_ASSERT_EQUAL_INT_MESSAGE(ops, fs.ops, where); // no repair needed the second time
}

// Runs the scenario with a crash before mutating call k; false = it completed
static bool runCut(long k, bool torn, int singles, const Quota *q, bool strict, bool emptyCreate = false)
{
    MemFs fs;
    Model m;
    {
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        TEST_ASSERT_TRUE(s->open(clk(m), 1));
        if (q)
        {
            s->setQuota(*q);
        }
        fs.ops = 0;
        fs.crashAt = k;
        fs.tornAppend = torn;
        fs.emptyCreate = emptyCreate;
        bool crashed = false;
        try
        {
            scenario(*s, m, singles);
        }
        catch (const MemFs::Crash &)
        {
            crashed = true;
        }
        if (!crashed)
        {
            return false;
        }
    }
    char where[64];
    snprintf(where, sizeof(where), "cut before op %ld%s%s", k, torn ? " (torn)" : "", emptyCreate ? " (empty new file)" : "");
    recoverAndCheck(fs, m, strict, where);
    return true;
}

void setUp(void) {}
void tearDown(void) {}

static void test_cut_before_every_operation(void)
{
    long k = 1;
    while (runCut(k, false, 40, nullptr, true))
    {
        k++;
    }
    printf("cuts: %ld\n", k - 1);
    TEST_ASSERT_TRUE(k > 100);
}

static void test_cut_torn_appends(void)
{
    long k = 1;
    while (runCut(k, true, 40, nullptr, true))
    {
        k++;
    }
    printf("torn cuts: %ld\n", k - 1);
    TEST_ASSERT_TRUE(k > 100);
}

// M7: a cut create / append of a new file leaves it empty (LittleFS commits
// the entry at open): never damage, nothing lost or doubled
static void test_cut_empty_new_files(void)
{
    long k = 1;
    while (runCut(k, false, 40, nullptr, true, true))
    {
        k++;
    }
    printf("empty-new-file cuts: %ld\n", k - 1);
    TEST_ASSERT_TRUE(k > 100);
}

// Enough received data to rotate segments (> 64 kB); every other cut tears
// the append, the others leave a new file (a new segment, sidecar, ob/) empty
static void test_cut_with_rotation(void)
{
    long k = 1;
    long cuts = 0;
    // every other cut tears the append, the others leave a new file empty
    while (runCut(k, k % 2, 520, nullptr, true, !(k % 2)))
    {
        k += 1;
        cuts++;
    }
    printf("rotation cuts: %ld\n", cuts);
    TEST_ASSERT_TRUE(cuts > 50);
}

// A small quota: rotation and eviction; received records may be evicted
// (then absent), never duplicated
static void test_cut_with_eviction(void)
{
    Quota q;
    q.inBlocks = 18;
    q.outBlocks = 2;
    long k = 1;
    long cuts = 0;
    while (runCut(k, false, 520, &q, false, k % 2))
    {
        k += 1;
        cuts++;
    }
    printf("eviction cuts: %ld\n", cuts);
    TEST_ASSERT_TRUE(cuts > 50);
}

// One I/O error (a failed file operation, no restart) at every operation
// in turn: the store goes on (retries after its backoff), nothing is
// acknowledged that is not stored, nothing is stored or archived twice;
// then a restart and the same checks
static long ioErrorSweep(long step, int singles, const Quota *q, bool strict)
{
    long k = 1, runs = 0;
    for (;; k += step, runs++)
    {
        MemFs fs;
        Model m;
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        TEST_ASSERT_TRUE(s->open(clk(m), 1));
        if (q)
        {
            s->setQuota(*q);
        }
        fs.ops = 0;
        fs.failAt = k;
        scenario(*s, m, singles);
        if (fs.ops < k)
        {
            break; // the scenario has fewer operations
        }
        // Without a restart: after the backoff the store catches up
        m.t += 120;
        for (size_t i = 0; i < m.inbound.size(); i++)
        {
            if (!m.acked[i])
            {
                deliver(*s, m, i);
            }
        }
        sendAll(*s, m);
        for (int i = 0; i < 50 && s->housekeeping(clk(m)); i++)
        {
        }
        TEST_ASSERT_EQUAL_UINT32(0, s->outbox().count());
        s.reset();
        char where[64];
        snprintf(where, sizeof(where), "I/O error at op %ld", k);
        recoverAndCheck(fs, m, strict, where);
    }
    return runs;
}

static void test_io_error_every_operation(void)
{
    const long n = ioErrorSweep(1, 40, nullptr, true);
    printf("I/O errors: %ld\n", n);
    TEST_ASSERT_TRUE(n > 100);
}

static void test_io_error_rotation_eviction(void)
{
    const long a = ioErrorSweep(1, 520, nullptr, true);
    Quota q;
    q.inBlocks = 18;
    q.outBlocks = 2;
    const long b = ioErrorSweep(1, 520, &q, false);
    printf("I/O errors with rotation: %ld, with eviction: %ld\n", a, b);
    TEST_ASSERT_TRUE(a > 50 && b > 50);
}

// One read error (a reading call fails) at every read of the scenario in
// turn: nothing acknowledged that is not stored, no part failed or sent
// twice because of it, nothing deleted; then a restart and the checks
static void test_read_error_every_read(void)
{
    long k = 1, runs = 0;
    for (;; k++, runs++)
    {
        MemFs fs;
        Model m;
        std::unique_ptr<MessageStore> s(new MessageStore(fs));
        TEST_ASSERT_TRUE(s->open(clk(m), 1));
        fs.reads = 0;
        fs.failReadAt = k;
        scenario(*s, m, 40);
        if (fs.reads < k)
        {
            break;
        }
        fs.failReadAt = -1;
        m.t += 120;
        for (size_t i = 0; i < m.inbound.size(); i++)
        {
            if (!m.acked[i])
            {
                deliver(*s, m, i);
            }
        }
        sendAll(*s, m);
        for (int i = 0; i < 50 && s->housekeeping(clk(m)); i++)
        {
        }
        TEST_ASSERT_FALSE(s->stats().alarmMissingOb);
        s.reset();
        char where[64];
        snprintf(where, sizeof(where), "read error at read %ld", k);
        recoverAndCheck(fs, m, true, where);
    }
    printf("read errors: %ld\n", runs);
    TEST_ASSERT_TRUE(runs > 30); // every reading call of the scenario
}

// --- named fault points ----------------------------------------------------------------------

static const char *armedPoint = nullptr;
static int armedLeft = 0;
static std::map<std::string, int> pointHits;

static void hook(const char *point)
{
    pointHits[point]++;
    if (armedPoint && strcmp(point, armedPoint) == 0 && --armedLeft == 0)
    {
        throw MemFs::Crash{point};
    }
}

static void test_named_fault_points(void)
{
    int pointRuns = 0;
    // Which points the scenario reaches (with rotation + eviction)
    Quota q;
    q.inBlocks = 18;
    q.outBlocks = 2;
    for (size_t p = 0; p < FAULT_POINT_COUNT; p++)
    {
        for (int occurrence = 1; occurrence <= 3; occurrence++)
        {
            MemFs fs;
            Model m;
            armedPoint = FAULT_POINTS[p];
            armedLeft = occurrence;
            bool crashed = false;
            {
                std::unique_ptr<MessageStore> s(new MessageStore(fs));
                TEST_ASSERT_TRUE(s->open(clk(m), 1));
                s->setQuota(q);
                setFaultHook(hook);
                try
                {
                    scenario(*s, m, 520, 700);
                }
                catch (const MemFs::Crash &)
                {
                    crashed = true;
                }
                setFaultHook(nullptr);
            }
            if (!crashed)
            {
                continue; // the scenario does not reach this point that often
            }
            char where[64];
            snprintf(where, sizeof(where), "fault point %s #%d", FAULT_POINTS[p], occurrence);
            recoverAndCheck(fs, m, false, where);
            pointRuns++;
        }
    }
    armedPoint = nullptr;
    printf("fault point runs: %d\n", pointRuns);
    // Every named point is reached by the scenario (except the send hook,
    // which the StoreTask sees; it is reached too)
    for (size_t p = 0; p < FAULT_POINT_COUNT; p++)
    {
        char msg[64];
        snprintf(msg, sizeof(msg), "point %s never reached", FAULT_POINTS[p]);
        TEST_ASSERT_TRUE_MESSAGE(pointHits[FAULT_POINTS[p]] > 0, msg);
    }
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_cut_before_every_operation);
    RUN_TEST(test_cut_torn_appends);
    RUN_TEST(test_cut_empty_new_files);
    RUN_TEST(test_cut_with_rotation);
    RUN_TEST(test_cut_with_eviction);
    RUN_TEST(test_io_error_every_operation);
    RUN_TEST(test_io_error_rotation_eviction);
    RUN_TEST(test_read_error_every_read);
    RUN_TEST(test_named_fault_points);
    return UNITY_END();
}
