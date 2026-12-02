/**
 * Native tests of the API operations inside the StoreTask
 * (src/Api/StoreOps.h) against the message store on the in-memory file
 * system: POST /sms (202 only after the durable write, validation,
 * idempotent replay - also after a restart - with the same / another body,
 * per API key, the 24 h retention), cost protection (numbers, hourly and
 * daily limits counting queued parts), cancel (200 / 409 / 404), inbox
 * acks, the sent log filters with the opaque cursor, /status, /healthz.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <ArduinoJson.h>
#include <memory>
#include <string>
#include <vector>

#include "../../src/Api/StoreOps.cpp"
#include "../../src/Store/MessageStore.cpp"
#include "../../src/Store/StoreRender.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static Api::JNode nodes[96];
static PduSubmit::Part parts[PduSubmit::MAX_PARTS];
static char body[4200];
static char out[4200];
static char page[8192];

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
        TEST_ASSERT_TRUE(st->open(at(0), 0x1234));
    }
    void reboot(const Clock &c)
    {
        st.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE(st->open(c, 0x9999));
    }
};

static Api::Workspace ws()
{
    Api::Workspace w;
    w.nodes = nodes;
    w.nodeCount = 96;
    w.parts = parts;
    return w;
}

static DynamicJsonDocument json(const char *text, size_t len)
{
    DynamicJsonDocument d(32768);
    TEST_ASSERT_EQUAL_STRING_MESSAGE("Ok", deserializeJson(d, text, len).c_str(), text);
    return d;
}

static Api::Reply post(Rig &r, const std::string &b, const Clock &c, Api::PostCtx ctx = Api::PostCtx(),
                       const char *idem = nullptr)
{
    TEST_ASSERT_TRUE(b.size() < sizeof(body));
    memcpy(body, b.data(), b.size());
    if (ctx.keySlot == 0xFF)
    {
        ctx.keySlot = 0;
        ctx.keyUid = 0xA1;
    }
    // The synthetic +420 700 numbers are personal numbers, blocked by
    // default (cost protection): the tests allow them explicitly
    if (!ctx.cost.exceptions[0][0])
    {
        strcpy(ctx.cost.exceptions[0], "+420700000001");
        strcpy(ctx.cost.exceptions[1], "+420700000002");
    }
    ctx.idemKey = idem;
    ctx.idemLen = idem ? strlen(idem) : 0;
    Api::Reply rp;
    Api::postSms(*r.st, c, ctx, body, b.size(), ws(), out, sizeof(out), rp);
    TEST_ASSERT_TRUE(rp.len > 0);
    out[rp.len] = '\0';
    return rp;
}

static const char *code()
{
    static std::string c;
    DynamicJsonDocument d = json(out, strlen(out));
    c = d["error"]["code"].as<const char *>() ? d["error"]["code"].as<const char *>() : "";
    return c.c_str();
}

static const std::string SMS = "{\"to\":\"+420700000001\",\"text\":\"Hello\"}";

void setUp(void) {}
void tearDown(void) {}

static void test_post_accepted_after_durable_write(void)
{
    Rig r;
    const long ops = r.fs.ops;
    Api::Reply rp = post(r, "{\"to\":\"00420 700 000 001\",\"text\":\"Hello\",\"report\":true,\"ref\":\"o-1\"}", at(1));
    TEST_ASSERT_EQUAL(202, rp.status);
    DynamicJsonDocument d = json(out, rp.len);
    const uint32_t id = d["id"];
    TEST_ASSERT_TRUE(id > 0);
    TEST_ASSERT_EQUAL_STRING("queued", d["status"]);
    TEST_ASSERT_EQUAL(1, d["parts"].as<int>());
    TEST_ASSERT_EQUAL_STRING("gsm7", d["encoding"]);
    // ob/<id> and the queued record are on "flash" before the reply
    TEST_ASSERT_TRUE(r.fs.ops >= ops + 2);
    TEST_ASSERT_NOT_NULL(r.st->outbox().find(id));
    TEST_ASSERT_EQUAL(0, r.st->outbox().find(id)->keyId);
    // Visible through GET /sms/{id} with its fields
    JsonOut o(page, sizeof(page));
    TEST_ASSERT_TRUE(renderSms(*r.st, id, at(2), r.st->scratch(), o));
    d = json(page, o.size());
    TEST_ASSERT_EQUAL_STRING("+420700000001", d["to"]);
    TEST_ASSERT_EQUAL_STRING("o-1", d["ref"]);
    TEST_ASSERT_EQUAL(0, d["key_id"].as<int>());
    TEST_ASSERT_TRUE(d["report"].as<bool>());
    TEST_ASSERT_TRUE(d["parts"][0]["error_code"].isNull());
    TEST_ASSERT_TRUE(d["time_valid"].as<bool>());
    // Survives a restart (a 202 is never lost)
    r.reboot(at(3));
    TEST_ASSERT_NOT_NULL(r.st->outbox().find(id));
    // UCS-2 and two parts
    rp = post(r, "{\"to\":\"+420700000001\",\"text\":\"" + std::string(80, 'x') + "\\u010d\"}", at(4));
    TEST_ASSERT_EQUAL(202, rp.status);
    d = json(out, rp.len);
    TEST_ASSERT_EQUAL(2, d["parts"].as<int>());
    TEST_ASSERT_EQUAL_STRING("ucs2", d["encoding"]);
}

static void test_post_validation_errors(void)
{
    Rig r;
    struct Case
    {
        std::string body;
        uint16_t status;
        const char *code;
    } cases[] = {
        {"", 400, "invalid_json"},
        {"{\"to\":", 400, "invalid_json"},
        {"{\"to\":\"+420700000001\",\"to\":\"+420700000002\",\"text\":\"x\"}", 400, "invalid_json"},
        {"{\"to\":\"+420700000001\",\"text\":\"\\ud800\"}", 400, "invalid_json"},
        {"{\"to\":1,\"text\":\"x\"}", 400, "invalid_request"},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"color\":\"red\"}", 400, "invalid_request"},
        {"{\"to\":\"700000001\",\"text\":\"x\"}", 422, "invalid_number"},
        {"{\"to\":\"+420700000001\",\"text\":\"\"}", 422, "invalid_text"},
        {"{\"to\":\"+420700000001\",\"text\":\"\\u010d\",\"encoding\":\"gsm7\"}", 422, "not_gsm7"},
        {"{\"to\":\"+420700000001\",\"text\":\"" + std::string(1531, 'a') + "\"}", 422, "text_too_long"},
        {"{\"to\":\"+420900000001\",\"text\":\"x\"}", 422, "number_not_allowed"},
        {"{\"to\":\"+421900000001\",\"text\":\"x\"}", 422, "number_not_allowed"},
        {"{\"to\":\"+4207000000\",\"text\":\"x\"}", 422, "number_not_allowed"},
    };
    for (const Case &c : cases)
    {
        const Api::Reply rp = post(r, c.body, at(1));
        TEST_ASSERT_EQUAL_MESSAGE(c.status, rp.status, c.body.c_str());
        TEST_ASSERT_EQUAL_STRING_MESSAGE(c.code, code(), c.body.c_str());
    }
    TEST_ASSERT_EQUAL(0, (int)r.st->outbox().count()); // nothing queued by any of them
    // 10 parts of GSM-7 fit (1530 septets)
    TEST_ASSERT_EQUAL(202, post(r, "{\"to\":\"+420700000001\",\"text\":\"" + std::string(1530, 'a') + "\"}", at(2)).status);
}

static bool benchOnly(const char *n)
{
    return strcmp(n, "+420700000001") == 0;
}

static void test_bench_allowlist(void)
{
    Rig r;
    Api::PostCtx ctx;
    ctx.keySlot = 1;
    ctx.keyUid = 5;
    ctx.benchAllowed = benchOnly;
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(1), ctx).status);
    TEST_ASSERT_EQUAL(422, post(r, "{\"to\":\"+420700000002\",\"text\":\"x\"}", at(1), ctx).status);
    TEST_ASSERT_EQUAL_STRING("number_not_allowed", code());
}

static void test_idempotent_replay(void)
{
    Rig r;
    Api::Reply a = post(r, SMS, at(1), Api::PostCtx(), "order-1");
    TEST_ASSERT_EQUAL(202, a.status);
    TEST_ASSERT_FALSE(a.replay);
    const std::string first(out, a.len);
    // The same request (other whitespace and field order, "00" form): the same answer, no new message
    Api::Reply b = post(r, " {\"text\":\"Hello\", \"to\":\"00420700000001\",\"report\":false} ", at(2), Api::PostCtx(),
                        "order-1");
    TEST_ASSERT_EQUAL(202, b.status);
    TEST_ASSERT_TRUE(b.replay);
    TEST_ASSERT_EQUAL_STRING(first.c_str(), out);
    TEST_ASSERT_EQUAL(1, (int)r.st->outbox().count());
    // The same key, another body: 422, nothing queued
    TEST_ASSERT_EQUAL(422, post(r, "{\"to\":\"+420700000001\",\"text\":\"Hello!\"}", at(3), Api::PostCtx(), "order-1").status);
    TEST_ASSERT_EQUAL_STRING("idempotency_conflict", code());
    TEST_ASSERT_EQUAL(1, (int)r.st->outbox().count());
    // Another key: a new message
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(4), Api::PostCtx(), "order-2").status);
    TEST_ASSERT_EQUAL(2, (int)r.st->outbox().count());
    // The same header of another API key is its own key
    Api::PostCtx other;
    other.keySlot = 1;
    other.keyUid = 0xB2;
    Api::Reply c = post(r, SMS, at(5), other, "order-1");
    TEST_ASSERT_EQUAL(202, c.status);
    TEST_ASSERT_FALSE(c.replay);
    TEST_ASSERT_EQUAL(3, (int)r.st->outbox().count());
    // A new key in the same slot (another uid) never sees the old key's entries
    Api::PostCtx renewed;
    renewed.keySlot = 0;
    renewed.keyUid = 0xC3;
    TEST_ASSERT_FALSE(post(r, SMS, at(6), renewed, "order-1").replay);
    TEST_ASSERT_EQUAL(4, (int)r.st->outbox().count());
    // After a restart the index is rebuilt (checkpoint / log): still a replay
    r.reboot(at(7));
    Api::Reply d = post(r, SMS, at(8), Api::PostCtx(), "order-1");
    TEST_ASSERT_TRUE(d.replay);
    TEST_ASSERT_EQUAL_STRING(first.c_str(), out);
    TEST_ASSERT_EQUAL(4, (int)r.st->outbox().count());
}

static void sendAll(Rig &r, const Clock &c)
{
    PduSubmit::Part p;
    uint32_t id;
    uint8_t idx;
    int mr = 1;
    while (r.st->beginSend(c, p, id, idx))
    {
        SendOutcome so;
        so.attempted = true;
        so.result = CmsClass::Result::Sent;
        so.mr = mr++;
        r.st->sendResult(id, idx, so, c);
    }
    while (r.st->housekeeping(c))
    {
    }
}

static void test_idempotency_retention(void)
{
    Rig r;
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(1), Api::PostCtx(), "k").status);
    sendAll(r, at(2)); // archived: the replay finds it in out/
    TEST_ASSERT_EQUAL(0, (int)r.st->outbox().count());
    TEST_ASSERT_TRUE(post(r, SMS, at(3600), Api::PostCtx(), "k").replay);
    TEST_ASSERT_TRUE(post(r, SMS, at(24 * 3600), Api::PostCtx(), "k").replay);
    // Older than 24 h: the key is free, a new message (and the new one is the replay target from now on)
    Api::Reply n = post(r, SMS, at(24 * 3600 + 2), Api::PostCtx(), "k");
    TEST_ASSERT_EQUAL(202, n.status);
    TEST_ASSERT_FALSE(n.replay);
    const uint32_t newId = json(out, n.len)["id"];
    Api::Reply again = post(r, SMS, at(24 * 3600 + 3), Api::PostCtx(), "k");
    TEST_ASSERT_TRUE(again.replay);
    TEST_ASSERT_EQUAL_UINT32(newId, json(out, again.len)["id"].as<uint32_t>());
    // Without a valid clock the age is unknown: still a replay (never a second message)
    Clock noClock;
    noClock.uptimeS = 50;
    TEST_ASSERT_TRUE(post(r, SMS, noClock, Api::PostCtx(), "k").replay);
}

static void test_limits(void)
{
    Rig r;
    Api::PostCtx ctx;
    ctx.keySlot = 2;
    ctx.keyUid = 9;
    ctx.cost.globalHour = 5;
    ctx.cost.globalDay = 0;
    ctx.keyHourLimit = 0;
    // 3 x 1 part queued (not sent yet): queued parts count
    for (int i = 0; i < 3; i++)
    {
        TEST_ASSERT_EQUAL(202, post(r, SMS, at(10 + i), ctx).status);
    }
    // a 3-part message would make 6 > 5
    const std::string three = "{\"to\":\"+420700000001\",\"text\":\"" + std::string(400, 'a') + "\"}";
    Api::Reply rp = post(r, three, at(20), ctx);
    TEST_ASSERT_EQUAL(429, rp.status);
    TEST_ASSERT_EQUAL_STRING("limit_exceeded", code());
    TEST_ASSERT_EQUAL_UINT32(3600 - (Fx::T0 + 20) % 3600, rp.retryAfterS);
    // sent parts count the same (cost counters)
    sendAll(r, at(30));
    TEST_ASSERT_EQUAL(429, post(r, three, at(40), ctx).status);
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(41), ctx).status); // 3 sent + 1 = 4
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(42), ctx).status); // 3 + 1 queued + 1 = 5
    TEST_ASSERT_EQUAL(429, post(r, SMS, at(42), ctx).status); // 6
    // The next hour: counters roll over
    const uint32_t nextHour = 3600 - (Fx::T0 + 42) % 3600 + 43;
    TEST_ASSERT_EQUAL(202, post(r, three, at(nextHour), ctx).status);
    // Per key: another key's parts do not count against it, the global ones do
    Api::PostCtx k2 = ctx;
    k2.keySlot = 3;
    k2.keyUid = 10;
    k2.cost.globalHour = 0;
    k2.keyHourLimit = 1;
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(nextHour + 1), k2).status);
    TEST_ASSERT_EQUAL(429, post(r, SMS, at(nextHour + 2), k2).status);
    // Daily
    Api::PostCtx day = ctx;
    day.cost.globalHour = 0;
    day.cost.globalDay = 9;
    rp = post(r, three, at(nextHour + 3), day);
    TEST_ASSERT_EQUAL(429, rp.status);
    TEST_ASSERT_EQUAL_UINT32(86400 - (Fx::T0 + nextHour + 3) % 86400, rp.retryAfterS);
}

static void test_unknown_parts_count_and_slot_reset(void)
{
    Rig r;
    Api::PostCtx ctx;
    ctx.keySlot = 2;
    ctx.keyUid = 9;
    ctx.cost.globalHour = 0;
    ctx.cost.globalDay = 0;
    ctx.keyHourLimit = 2;
    // A part whose outcome is unknown (modem timeout) counts like a sent one
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(10), ctx).status);
    PduSubmit::Part pp;
    uint32_t sid;
    uint8_t idx;
    TEST_ASSERT_TRUE(r.st->beginSend(at(11), pp, sid, idx));
    SendOutcome so;
    so.attempted = true;
    so.result = CmsClass::Result::Ambiguous;
    r.st->sendResult(sid, idx, so, at(11));
    TEST_ASSERT_EQUAL_UINT32(1, r.st->cost().hour(2, Fx::T0 + 12));
    TEST_ASSERT_EQUAL(202, post(r, SMS, at(12), ctx).status); // 1 unknown + 1 = 2
    TEST_ASSERT_EQUAL(429, post(r, SMS, at(13), ctx).status); // + 1 queued + 1 = 3 > 2
    // A part being sent at a restart becomes unknown: counted too
    TEST_ASSERT_TRUE(r.st->beginSend(at(14), pp, sid, idx));
    r.reboot(at(15));
    TEST_ASSERT_EQUAL_UINT32(2, r.st->cost().hour(2, Fx::T0 + 16));
    // A new key in the slot starts at 0; the global counters keep counting
    const uint32_t global = r.st->cost().hour(Cost::KEYS, Fx::T0 + 16);
    TEST_ASSERT_TRUE(r.st->resetKeyCost(2));
    TEST_ASSERT_EQUAL_UINT32(0, r.st->cost().hour(2, Fx::T0 + 16));
    TEST_ASSERT_EQUAL_UINT32(0, r.st->cost().day(2, Fx::T0 + 16));
    TEST_ASSERT_EQUAL_UINT32(global, r.st->cost().hour(Cost::KEYS, Fx::T0 + 16));
    r.reboot(at(17)); // persisted (checkpoint)
    TEST_ASSERT_EQUAL_UINT32(0, r.st->cost().hour(2, Fx::T0 + 18));
    TEST_ASSERT_EQUAL_UINT32(global, r.st->cost().hour(Cost::KEYS, Fx::T0 + 18));
    TEST_ASSERT_FALSE(r.st->resetKeyCost(Cost::KEYS)); // not a key slot
}

static void test_queue_full(void)
{
    Rig r;
    Api::PostCtx ctx;
    ctx.cost.globalHour = 0;
    ctx.cost.globalDay = 0;
    for (size_t i = 0; i < Outbox::CAPACITY; i++)
    {
        TEST_ASSERT_EQUAL(202, post(r, SMS, at(1), ctx).status);
    }
    Api::Reply rp = post(r, SMS, at(2), ctx);
    TEST_ASSERT_EQUAL(503, rp.status);
    TEST_ASSERT_EQUAL_STRING("queue_full", code());
    TEST_ASSERT_TRUE(rp.retryAfterS > 0);
}

static void test_storage_error_is_503_and_nothing_queued(void)
{
    Rig r;
    r.fs.failOnPath = "/ms/ob/";
    r.fs.failOnNth = 1;
    Api::Reply rp = post(r, SMS, at(1));
    TEST_ASSERT_EQUAL(503, rp.status);
    TEST_ASSERT_EQUAL_STRING("storage_error", code());
    TEST_ASSERT_EQUAL(0, (int)r.st->outbox().count());
}

static void test_cancel(void)
{
    Rig r;
    post(r, SMS, at(1));
    const uint32_t a = json(out, strlen(out))["id"];
    post(r, SMS, at(1));
    const uint32_t b = json(out, strlen(out))["id"];
    Api::Reply rp;
    Api::cancelSms(*r.st, at(2), a, out, sizeof(out), rp);
    TEST_ASSERT_EQUAL(200, rp.status);
    out[rp.len] = '\0';
    TEST_ASSERT_EQUAL_STRING("canceled", json(out, rp.len)["status"]);
    TEST_ASSERT_EQUAL(1, json(out, rp.len)["canceled_parts"].as<int>());
    // Once canceled (final, archived): 409; an id that never existed: 404
    Api::cancelSms(*r.st, at(3), a, out, sizeof(out), rp);
    out[rp.len] = '\0';
    TEST_ASSERT_EQUAL(409, rp.status);
    Api::cancelSms(*r.st, at(3), 9999, out, sizeof(out), rp);
    out[rp.len] = '\0';
    TEST_ASSERT_EQUAL(404, rp.status);
    TEST_ASSERT_EQUAL_STRING("not_found", code());
    // Part 1 of 3 sent, the rest queued: cancelled -> partially_sent
    post(r, "{\"to\":\"+420700000001\",\"text\":\"" + std::string(400, 'p') + "\"}", at(4));
    const uint32_t c = json(out, strlen(out))["id"];
    {
        PduSubmit::Part pp;
        uint32_t sid;
        uint8_t idx;
        // b goes first (older): send b's part, then c's first part
        for (int k = 0; k < 2; k++)
        {
            TEST_ASSERT_TRUE(r.st->beginSend(at(4), pp, sid, idx));
            SendOutcome so;
            so.attempted = true;
            so.result = CmsClass::Result::Sent;
            so.mr = 50 + k;
            r.st->sendResult(sid, idx, so, at(4));
        }
    }
    Api::cancelSms(*r.st, at(5), c, out, sizeof(out), rp);
    out[rp.len] = '\0';
    TEST_ASSERT_EQUAL(200, rp.status);
    TEST_ASSERT_EQUAL_STRING("partially_sent", json(out, rp.len)["status"]);
    TEST_ASSERT_EQUAL(2, json(out, rp.len)["canceled_parts"].as<int>());
    // Sent: 409
    sendAll(r, at(4));
    Api::cancelSms(*r.st, at(5), b, out, sizeof(out), rp);
    out[rp.len] = '\0';
    TEST_ASSERT_EQUAL(409, rp.status);
    TEST_ASSERT_EQUAL_STRING("conflict", code());
}

static void test_ack(void)
{
    Rig r;
    uint32_t ids[3];
    for (int i = 0; i < 3; i++)
    {
        auto t = Fx::deliverGsm7("+420600000001", Fx::septetsOf("in"), 0, 0, 0, i);
        TEST_ASSERT_EQUAL((int)MessageStore::InResult::Stored, (int)r.st->storeInbound(t.data(), t.size(), 0, at(1), &ids[i]));
    }
    std::string b = "{\"ids\":[" + std::to_string(ids[0]) + "," + std::to_string(ids[2]) + ",777777]}";
    memcpy(body, b.data(), b.size());
    Api::Reply rp;
    Api::ackInbox(*r.st, body, b.size(), ws(), out, sizeof(out), rp);
    TEST_ASSERT_EQUAL(200, rp.status);
    TEST_ASSERT_EQUAL(2, json(out, rp.len)["acked"].as<int>()); // the unknown id ignored
    TEST_ASSERT_TRUE(r.st->acked(ids[0]));
    TEST_ASSERT_FALSE(r.st->acked(ids[1]));
    // Again: nothing changes, still 200
    memcpy(body, b.data(), b.size());
    Api::ackInbox(*r.st, body, b.size(), ws(), out, sizeof(out), rp);
    TEST_ASSERT_EQUAL(0, json(out, rp.len)["acked"].as<int>());
    // Persisted
    r.reboot(at(2));
    TEST_ASSERT_TRUE(r.st->acked(ids[2]));
    const std::string bad = "{\"ids\":\"1\"}";
    memcpy(body, bad.data(), bad.size());
    Api::ackInbox(*r.st, body, bad.size(), ws(), out, sizeof(out), rp);
    TEST_ASSERT_EQUAL(400, rp.status);
}

static void test_sent_filters_and_cursor(void)
{
    Rig r;
    // ref a / b alternating, created one hour apart
    for (int i = 0; i < 6; i++)
    {
        post(r, std::string("{\"to\":\"+420700000001\",\"text\":\"m\",\"ref\":\"") + (i % 2 ? "b" : "a") + "\"}",
             at(3600 * (uint32_t)i));
        sendAll(r, at(3600 * (uint32_t)i + 1));
    }
    const uint64_t inst = r.st->stats().instanceId;
    SentQuery q;
    q.instance = inst;
    strcpy(q.ref, "b");
    JsonOut o(page, sizeof(page));
    TEST_ASSERT_TRUE(renderSent(*r.st, q, at(99999), r.st->scratch(), o));
    DynamicJsonDocument d = json(page, o.size());
    TEST_ASSERT_EQUAL(3, (int)d["messages"].size());
    for (JsonVariant m : d["messages"].as<JsonArray>())
    {
        TEST_ASSERT_EQUAL_STRING("b", m["ref"]);
    }
    // Time range [from, to)
    SentQuery t;
    t.instance = inst;
    t.from = Fx::T0 + 3600;
    t.to = Fx::T0 + 3 * 3600;
    JsonOut o2(page, sizeof(page));
    renderSent(*r.st, t, at(99999), r.st->scratch(), o2);
    d = json(page, o2.size());
    TEST_ASSERT_EQUAL(2, (int)d["messages"].size());
    // limit 1: has_more and a cursor that continues; it decodes with this store's instance only
    SentQuery l;
    l.instance = inst;
    l.limit = 1;
    JsonOut o3(page, sizeof(page));
    renderSent(*r.st, l, at(99999), r.st->scratch(), o3);
    d = json(page, o3.size());
    TEST_ASSERT_TRUE(d["has_more"].as<bool>());
    uint32_t seg = 0;
    uint16_t ord = 0;
    TEST_ASSERT_TRUE(Api::decodeCursor(inst, d["next_cursor"], seg, ord));
    TEST_ASSERT_FALSE(Api::decodeCursor(inst + 1, d["next_cursor"], seg, ord));
    // A filter matching nothing: 0 messages, has_more false, a cursor all the same
    SentQuery none;
    none.instance = inst;
    strcpy(none.ref, "zzz");
    JsonOut o4(page, sizeof(page));
    renderSent(*r.st, none, at(99999), r.st->scratch(), o4);
    d = json(page, o4.size());
    TEST_ASSERT_EQUAL(0, (int)d["messages"].size());
    TEST_ASSERT_TRUE(d["next_cursor"].as<const char *>() != nullptr);
}

// Walks the sent log page by page with next_cursor; returns the ids in order
static std::vector<uint32_t> walk(Rig &r, const char *ref, uint16_t limit, int &pages)
{
    std::vector<uint32_t> ids;
    SentQuery q;
    q.instance = r.st->stats().instanceId;
    q.limit = limit;
    if (ref)
    {
        strcpy(q.ref, ref);
    }
    pages = 0;
    for (;;)
    {
        JsonOut o(page, sizeof(page));
        TEST_ASSERT_TRUE(renderSent(*r.st, q, at(99999), r.st->scratch(), o));
        DynamicJsonDocument d = json(page, o.size());
        for (JsonVariant m : d["messages"].as<JsonArray>())
        {
            ids.push_back(m["id"].as<uint32_t>());
        }
        pages++;
        TEST_ASSERT_TRUE(pages < 200);
        if (!d["has_more"].as<bool>())
        {
            break;
        }
        TEST_ASSERT_TRUE(Api::decodeCursor(q.instance, d["next_cursor"], q.cursorSeg, q.cursorOrd));
    }
    return ids;
}

static void test_sent_cursor_multi_segment(void)
{
    // Tiny segments: one or two messages each, so a page crosses the
    // 4-segment budget long before its limit (a sparse, filtered log)
    Rig r;
    Quota qu = r.st->quota();
    qu.segmentBytes = 300;
    r.st->setQuota(qu);
    std::vector<uint32_t> all, refB;
    for (int i = 0; i < 30; i++)
    {
        const char *ref = i % 5 == 0 ? "b" : "a";
        TEST_ASSERT_EQUAL(202, post(r, std::string("{\"to\":\"+420700000001\",\"text\":\"m\",\"ref\":\"") + ref + "\"}",
                                    at(10 + (uint32_t)i)).status);
        const uint32_t id = json(out, strlen(out))["id"];
        all.push_back(id);
        if (i % 5 == 0)
        {
            refB.push_back(id);
        }
        sendAll(r, at(10 + (uint32_t)i));
    }
    TEST_ASSERT_TRUE(r.st->stats().outSegments >= 10);
    int pages = 0;
    for (uint16_t limit : {(uint16_t)50, (uint16_t)3, (uint16_t)1})
    {
        const std::vector<uint32_t> got = walk(r, nullptr, limit, pages);
        TEST_ASSERT_EQUAL_MESSAGE(all.size(), got.size(), "every message exactly once");
        for (size_t i = 0; i < all.size(); i++)
        {
            TEST_ASSERT_EQUAL_UINT32(all[i], got[i]); // archive order = send order here
        }
    }
    const std::vector<uint32_t> b = walk(r, "b", 50, pages);
    TEST_ASSERT_TRUE(pages > 1); // the filter makes pages that end by the segment budget
    TEST_ASSERT_EQUAL(refB.size(), b.size());
    for (size_t i = 0; i < refB.size(); i++)
    {
        TEST_ASSERT_EQUAL_UINT32(refB[i], b[i]);
    }
    const std::vector<uint32_t> none = walk(r, "zz", 50, pages);
    TEST_ASSERT_EQUAL(0, (int)none.size());
}

static void test_status_and_health(void)
{
    Rig r;
    post(r, SMS, at(1));
    Api::StatusInput in;
    in.fw = "0.4.0";
    in.modemState = "ready";
    in.canSend = false;
    in.sim = "ready";
    in.op = "Op \"x\"";
    in.regStat = 1;
    in.regText = "registered (home)";
    in.csq = 23;
    in.dbm = -67;
    in.meUsed = 180;
    in.meTotal = 180;
    in.counters.requests = 7;
    in.counters.busy = 2;
    JsonOut o(page, sizeof(page));
    Api::renderStatus(*r.st, in, at(2), o);
    TEST_ASSERT_FALSE(o.overflow());
    DynamicJsonDocument d = json(page, o.size());
    TEST_ASSERT_EQUAL_STRING("0.4.0", d["fw"]);
    TEST_ASSERT_EQUAL_STRING("1", d["api_version"]);
    TEST_ASSERT_EQUAL_STRING("0000000000001234", d["instance_id"]);
    TEST_ASSERT_TRUE(d["time_valid"].as<bool>());
    TEST_ASSERT_EQUAL_STRING("Op \"x\"", d["modem"]["operator"]);
    TEST_ASSERT_EQUAL(-67, d["modem"]["signal"]["dbm"].as<int>());
    TEST_ASSERT_EQUAL(1, d["queues"]["outbox"].as<int>());
    TEST_ASSERT_EQUAL(1, d["queues"]["queued_parts"].as<int>());
    TEST_ASSERT_EQUAL(7, d["counters"]["requests"].as<int>());
    TEST_ASSERT_EQUAL(2, d["counters"]["unavailable"]["busy"].as<int>());
    bool down = false, full = false;
    for (JsonVariant a : d["alarms"].as<JsonArray>())
    {
        down = down || strcmp(a.as<const char *>(), "modem.down") == 0;
        full = full || strcmp(a.as<const char *>(), "storage.modem_full") == 0;
    }
    TEST_ASSERT_TRUE(down);
    TEST_ASSERT_TRUE(full);
    // healthz: the store, not the modem
    TEST_ASSERT_TRUE(Api::healthy(true, false));
    TEST_ASSERT_FALSE(Api::healthy(false, false));
    TEST_ASSERT_FALSE(Api::healthy(true, true));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_post_accepted_after_durable_write);
    RUN_TEST(test_post_validation_errors);
    RUN_TEST(test_bench_allowlist);
    RUN_TEST(test_idempotent_replay);
    RUN_TEST(test_idempotency_retention);
    RUN_TEST(test_limits);
    RUN_TEST(test_unknown_parts_count_and_slot_reset);
    RUN_TEST(test_queue_full);
    RUN_TEST(test_storage_error_is_503_and_nothing_queued);
    RUN_TEST(test_cancel);
    RUN_TEST(test_ack);
    RUN_TEST(test_sent_filters_and_cursor);
    RUN_TEST(test_sent_cursor_multi_segment);
    RUN_TEST(test_status_and_health);
    return UNITY_END();
}
