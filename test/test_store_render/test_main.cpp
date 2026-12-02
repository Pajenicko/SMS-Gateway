/**
 * Native tests of the JSON pages rendered from the message store
 * (src/Store/StoreRender.h): every page parses as JSON (ArduinoJson), the
 * inbox pages by since_id and unacked, the sent log by cursor (also over
 * an evicted segment), a page ends with has_more when the buffer is full
 * and paging always advances, the text of joined parts (a surrogate pair
 * split across parts), the outbox / archive lookup and the active list.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <ArduinoJson.h>
#include <memory>

#include "../../src/Store/MessageStore.cpp"
#include "../../src/Store/StoreRender.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static const char *TO = "+420700000001";
static uint8_t rec[MAX_RECORD];
static char buf[8192];

static Clock at(uint32_t dt)
{
    Clock c;
    c.epoch = Fx::T0 + dt;
    c.uptimeS = 100 + dt;
    return c;
}

struct Rig
{
    MemFs fs;
    std::unique_ptr<MessageStore> st;
    Rig()
    {
        st.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE(st->open(at(0), 1));
    }
};

static DynamicJsonDocument parse(const JsonOut &o)
{
    DynamicJsonDocument d(65536);
    const DeserializationError e = deserializeJson(d, o.data(), o.size());
    TEST_ASSERT_EQUAL_STRING_MESSAGE("Ok", e.c_str(), o.data());
    return d;
}

static uint32_t send(Rig &r, const char *text, bool report, int mr, const Clock &c)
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
    m.encoding = plan.encoding;
    m.report = report;
    m.ref = "ref-1";
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.st->enqueue(m, c, id));
    for (size_t i = 0; i < plan.parts; i++)
    {
        PduSubmit::Part p;
        uint32_t sid;
        uint8_t idx;
        TEST_ASSERT_TRUE(r.st->beginSend(c, p, sid, idx));
        SendOutcome so;
        so.attempted = true;
        so.result = CmsClass::Result::Sent;
        so.mr = mr + (int)i;
        r.st->sendResult(sid, idx, so, c);
    }
    return id;
}

void setUp(void) {}
void tearDown(void) {}

static void test_json_writer(void)
{
    char b[128];
    JsonOut o(b, sizeof(b));
    o.beginObj();
    o.key("a");
    o.str("q\"\\\n\x01 \xC5\xBE");
    o.key("t");
    o.iso(Fx::T0);
    o.key("n");
    o.raw("null");
    o.endObj();
    TEST_ASSERT_FALSE(o.overflow());
    TEST_ASSERT_EQUAL_STRING("{\"a\":\"q\\\"\\\\\\u000A\\u0001 \xC5\xBE\",\"t\":\"2026-11-24T12:00:00Z\",\"n\":null}", b);
    // Overflow and rollback
    JsonOut s(b, 8);
    const size_t m = s.mark();
    s.str("too long for it");
    TEST_ASSERT_TRUE(s.overflow());
    s.rollback(m);
    TEST_ASSERT_FALSE(s.overflow());
    TEST_ASSERT_EQUAL_STRING("", b);
}

static void test_inbox_pages(void)
{
    Rig r;
    for (int i = 0; i < 30; i++)
    {
        auto t = Fx::deliverGsm7("+420600000123", Fx::septetsOf("message number xx"), 0, 0, 0, i % 60);
        t[t.size() - 1] ^= (uint8_t)i; // distinct
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, r.st->storeInbound(t.data(), t.size(), 0, at(i)));
    }
    // A multi-part UCS-2 with a split surrogate pair
    const auto p1 = Fx::deliverUcs2("+420600000111", {0x0041, 0xD83D}, 1, 1, 2);
    const auto p2 = Fx::deliverUcs2("+420600000111", {0xDE00, 0x0042}, 1, 2, 2);
    r.st->storeInbound(p1.data(), p1.size(), 0, at(40));
    r.st->storeInbound(p2.data(), p2.size(), 0, at(41));
    // Page 1: limit 20
    JsonOut o(buf, sizeof(buf));
    InboxQuery q;
    TEST_ASSERT_TRUE(renderInbox(*r.st, q, at(50), rec, o));
    DynamicJsonDocument d = parse(o);
    TEST_ASSERT_EQUAL_UINT32(20, d["messages"].size());
    TEST_ASSERT_TRUE(d["has_more"].as<bool>());
    TEST_ASSERT_EQUAL_UINT32(20, d["next_since_id"].as<uint32_t>());
    TEST_ASSERT_EQUAL_STRING("+420600000123", d["messages"][0]["from"]);
    TEST_ASSERT_EQUAL_STRING("gsm7", d["messages"][0]["encoding"]);
    TEST_ASSERT_EQUAL_STRING("2026-11-24T12:00:00Z", d["messages"][0]["received_at"]);
    TEST_ASSERT_EQUAL_STRING("2026-11-24T12:00:00+00:00", d["messages"][0]["scts"]);
    // Page 2
    q.sinceId = 20;
    JsonOut o2(buf, sizeof(buf));
    renderInbox(*r.st, q, at(50), rec, o2);
    d = parse(o2);
    TEST_ASSERT_EQUAL_UINT32(11, d["messages"].size());
    TEST_ASSERT_FALSE(d["has_more"].as<bool>());
    JsonObject last = d["messages"][10];
    TEST_ASSERT_EQUAL_UINT32(31, last["id"].as<uint32_t>());
    TEST_ASSERT_EQUAL_STRING("A\xF0\x9F\x98\x80" "B", last["text"]);
    TEST_ASSERT_EQUAL_UINT32(2, last["parts"].as<uint32_t>());
    // Unacked only
    uint32_t ids[30];
    for (uint32_t i = 0; i < 30; i++)
    {
        ids[i] = i + 1;
    }
    uint32_t changed;
    TEST_ASSERT_TRUE(r.st->ack(ids, 30, changed));
    q.sinceId = 0;
    q.unackedOnly = true;
    JsonOut o3(buf, sizeof(buf));
    renderInbox(*r.st, q, at(50), rec, o3);
    d = parse(o3);
    TEST_ASSERT_EQUAL_UINT32(1, d["messages"].size());
    TEST_ASSERT_EQUAL_UINT32(31, d["messages"][0]["id"].as<uint32_t>());
    // One message, raw
    JsonOut o4(buf, sizeof(buf));
    TEST_ASSERT_TRUE(renderInboxOne(*r.st, 31, true, at(50), rec, o4));
    d = parse(o4);
    TEST_ASSERT_EQUAL_UINT32(2, d["tpdu"].size());
    TEST_ASSERT_TRUE(d["text"].isNull());
    JsonOut o5(buf, sizeof(buf));
    TEST_ASSERT_FALSE(renderInboxOne(*r.st, 99, false, at(50), rec, o5));
}

static void test_small_buffer_advances(void)
{
    Rig r;
    for (int i = 0; i < 5; i++)
    {
        auto t = Fx::deliverGsm7("+420600000123", std::vector<uint8_t>(150, (uint8_t)('a' + i)));
        r.st->storeInbound(t.data(), t.size(), 0, at(i));
    }
    // Room for about one message per page: always at least one, has_more
    static char small[460];
    uint32_t since = 0, pages = 0;
    for (;;)
    {
        JsonOut o(small, sizeof(small));
        InboxQuery q;
        q.sinceId = since;
        renderInbox(*r.st, q, at(9), rec, o);
        DynamicJsonDocument d = parse(o);
        const uint32_t n = d["messages"].size();
        pages++;
        if (!d["has_more"].as<bool>())
        {
            break;
        }
        TEST_ASSERT_TRUE(n >= 1);
        since = d["next_since_id"];
        TEST_ASSERT_TRUE(pages < 10);
    }
    TEST_ASSERT_TRUE(pages >= 4);
}

static void test_sent_log_and_lookup(void)
{
    Rig r;
    // in/ takes segment 1, so out/ starts at 2 (a cursor at 1 points to no out/ segment)
    const auto first = Fx::deliverGsm7("+420600000123", Fx::septetsOf("hi"));
    r.st->storeInbound(first.data(), first.size(), 0, at(0));
    const uint32_t a = send(r, "first", true, 10, at(1));
    const uint32_t b = send(r, "second, without a report", false, 20, at(2));
    const auto rep = Fx::statusReport(10, TO, 0x00);
    r.st->storeInbound(rep.data(), rep.size(), 0, at(5));
    JsonOut o(buf, sizeof(buf));
    SentQuery q;
    TEST_ASSERT_TRUE(renderSent(*r.st, q, at(6), rec, o));
    DynamicJsonDocument d = parse(o);
    TEST_ASSERT_EQUAL_UINT32(2, d["messages"].size());
    TEST_ASSERT_EQUAL_UINT32(a, d["messages"][0]["id"].as<uint32_t>());
    TEST_ASSERT_EQUAL_STRING("delivered", d["messages"][0]["status"]);
    TEST_ASSERT_EQUAL_STRING("first", d["messages"][0]["text"]);
    TEST_ASSERT_EQUAL_STRING("ref-1", d["messages"][0]["ref"]);
    TEST_ASSERT_EQUAL_STRING("delivered", d["messages"][0]["parts"][0]["report"]);
    TEST_ASSERT_EQUAL_STRING("sent", d["messages"][1]["status"]);
    TEST_ASSERT_TRUE(d["messages"][1]["final"].as<bool>());
    TEST_ASSERT_FALSE(d["has_more"].as<bool>());
    const std::string cursorStr = d["next_cursor"].as<const char *>();
    const char *cursor = cursorStr.c_str();
    // From the cursor: nothing new, the cursor stays
    // The cursor is opaque (Api/Cursor.h): segment + ordinal + a check
    // over the store's instance id (the query's instance, 0 here)
    uint32_t seg = 0;
    uint16_t ord = 0;
    TEST_ASSERT_EQUAL(20, (int)strlen(cursor));
    TEST_ASSERT_TRUE(Api::decodeCursor(0, cursor, seg, ord));
    TEST_ASSERT_EQUAL_UINT32(2, ord);
    TEST_ASSERT_FALSE(Api::decodeCursor(1, cursor, seg, ord));
    SentQuery q2;
    q2.cursorSeg = seg;
    q2.cursorOrd = (uint16_t)ord;
    JsonOut o2(buf, sizeof(buf));
    renderSent(*r.st, q2, at(7), rec, o2);
    d = parse(o2);
    TEST_ASSERT_EQUAL_UINT32(0, d["messages"].size());
    TEST_ASSERT_EQUAL_STRING(cursor, d["next_cursor"]);
    // A cursor into a segment that is gone: the next existing one
    SentQuery q3;
    q3.cursorSeg = 1;
    q3.cursorOrd = 7;
    JsonOut o3(buf, sizeof(buf));
    renderSent(*r.st, q3, at(7), rec, o3);
    d = parse(o3);
    TEST_ASSERT_EQUAL_UINT32(2, d["messages"].size());
    // Lookup: archive, then a queued one from the outbox
    JsonOut o4(buf, sizeof(buf));
    TEST_ASSERT_TRUE(renderSms(*r.st, b, at(8), rec, o4));
    d = parse(o4);
    TEST_ASSERT_EQUAL_STRING("second, without a report", d["text"]);
    static PduSubmit::Part parts[1];
    PduSubmit::Options po;
    po.to = TO;
    PduSubmit::Plan plan;
    PduSubmit::encode("queued one", 10, po, parts, 1, plan);
    MessageStore::NewMessage m;
    m.to = TO;
    m.parts = parts;
    m.count = 1;
    m.high = true;
    uint32_t c = 0;
    r.st->enqueue(m, at(9), c);
    JsonOut o5(buf, sizeof(buf));
    TEST_ASSERT_TRUE(renderSms(*r.st, c, at(9), rec, o5));
    d = parse(o5);
    TEST_ASSERT_EQUAL_STRING("queued", d["status"]);
    TEST_ASSERT_EQUAL_STRING("high", d["priority"]);
    TEST_ASSERT_EQUAL_STRING("queued one", d["text"]);
    JsonOut o6(buf, sizeof(buf));
    TEST_ASSERT_FALSE(renderSms(*r.st, 999, at(9), rec, o6));
    // Active: the queued one; no pending report left (a delivered, b none)
    JsonOut o7(buf, sizeof(buf));
    TEST_ASSERT_TRUE(renderActive(*r.st, at(9), o7));
    d = parse(o7);
    TEST_ASSERT_EQUAL_UINT32(1, d["outbox"].size());
    TEST_ASSERT_EQUAL_UINT32(0, d["awaiting_reports"].size());
    // Diagnostics
    JsonOut o8(buf, sizeof(buf));
    renderStoreDiag(*r.st, o8);
    d = parse(o8);
    TEST_ASSERT_TRUE(d["ready"].as<bool>());
    TEST_ASSERT_EQUAL_UINT32(1, d["reports_matched"].as<uint32_t>());
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_json_writer);
    RUN_TEST(test_inbox_pages);
    RUN_TEST(test_small_buffer_advances);
    RUN_TEST(test_sent_log_and_lookup);
    return UNITY_END();
}
