/**
 * Native tests of the notification event queue (src/Store/EventQueue.h)
 * and its persistence in the message store, and of the payloads rendered
 * from it (src/Notify/Render.h):
 * - ids, per-channel cursors, drop-oldest with the dropped counters,
 *   trimming by the enabled channels, a channel switched on starts at the
 *   next event, sms.status coalescing (never onto a batch in flight);
 * - the store queues sms.received / sms.status / system events only for
 *   the channels that want them; the queue, the cursors and the drops
 *   are rebuilt identically after a restart (log replay) and after a
 *   checkpoint, also from a version 1 checkpoint (M4);
 * - an sms.received lost by a power cut between the snapshot and its
 *   event record is queued at the next boot;
 * - webhook batches: valid JSON, at most 20 events / the buffer, filtered
 *   events passed over, an oversize event alone with its text cut
 *   ("truncated"), JSON escaping and UTF-8 (diacritics, emoji, control
 *   characters), evicted messages as references;
 * - mails: one event per mail, the text, masked numbers, the hourly
 *   limit note.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <ArduinoJson.h>
#include <memory>
#include <string>

#include "../../src/Notify/Render.cpp"
#include "../../src/Store/MessageStore.cpp"
#include "../../src/Store/StoreRender.cpp"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;
using Notify::Ev;

static const char *TO = "+420700000001";
static uint8_t rec[MAX_RECORD];
static char buf[4096];
static char text[8192];

static Clock at(uint32_t dt)
{
    Clock c;
    c.epoch = Fx::T0 + dt;
    c.uptimeS = 100 + dt;
    return c;
}

static const uint8_t ALL[Notify::CHANNELS] = {Notify::F_ALL, Notify::F_ALL};

struct Rig
{
    MemFs fs;
    std::unique_ptr<MessageStore> st;
    uint8_t channels = 3;
    uint8_t classes[Notify::CHANNELS] = {Notify::F_ALL, Notify::F_ALL};
    Rig(uint8_t ch = 3, const uint8_t *cls = ALL)
    {
        channels = ch;
        memcpy(classes, cls, sizeof(classes));
        reopen();
    }
    void reopen(const Clock &c = at(0))
    {
        st.reset(new MessageStore(fs));
        st->setNotifyWanted(channels, classes);
        TEST_ASSERT_TRUE(st->open(c, 1));
    }
};

static DynamicJsonDocument parse(const char *b, size_t n)
{
    DynamicJsonDocument d(65536);
    const DeserializationError e = deserializeJson(d, b, n);
    TEST_ASSERT_EQUAL_STRING_MESSAGE("Ok", e.c_str(), b);
    return d;
}

static uint32_t inbound(Rig &r, const std::vector<uint8_t> &t, const Clock &c)
{
    uint32_t id = 0;
    TEST_ASSERT_EQUAL((int)MessageStore::InResult::Stored, (int)r.st->storeInbound(t.data(), t.size(), 0, c, &id));
    return id;
}

static std::vector<uint8_t> sms(const char *body, int salt)
{
    auto t = Fx::deliverGsm7("+420600000123", Fx::septetsOf(body), 0, 0, 0, salt % 60);
    t[t.size() - 1] ^= (uint8_t)(salt / 60);
    return t;
}

static uint32_t sendMsg(Rig &r, const char *txt, bool report, int mr, const Clock &c, bool doSend = true)
{
    static PduSubmit::Part parts[PduSubmit::MAX_PARTS];
    PduSubmit::Options o;
    o.to = TO;
    o.report = report;
    PduSubmit::Plan plan;
    PduSubmit::encode(txt, strlen(txt), o, parts, PduSubmit::MAX_PARTS, plan);
    MessageStore::NewMessage m;
    m.to = TO;
    m.parts = parts;
    m.count = (uint8_t)plan.parts;
    m.encoding = plan.encoding;
    m.report = report;
    m.ref = "ref-1";
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.st->enqueue(m, c, id));
    for (size_t i = 0; doSend && i < plan.parts; i++)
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

// --- the queue alone -------------------------------------------------------------------------------

static void test_queue_ids_cursors_trim(void)
{
    EventQueue q;
    q.setChannels(3);
    TEST_ASSERT_EQUAL(1, q.add(1, 10, 0, 0));
    TEST_ASSERT_EQUAL(2, q.add(1, 11, 0, 0));
    TEST_ASSERT_EQUAL(3, q.add(3, 0, 0, 0));
    TEST_ASSERT_EQUAL(3, q.count());
    TEST_ASSERT_EQUAL(3, q.backlog(0));
    q.done(0, 3); // webhook delivered 1, 2
    TEST_ASSERT_EQUAL(3, q.count()); // smtp still needs them
    TEST_ASSERT_EQUAL(1, q.backlog(0));
    q.done(1, 2);
    TEST_ASSERT_EQUAL(2, q.count()); // 1 left: both past it
    TEST_ASSERT_EQUAL(2, q.headId());
    q.done(1, 4);
    q.done(0, 4);
    TEST_ASSERT_EQUAL(0, q.count());
    TEST_ASSERT_EQUAL(4, q.headId());
    TEST_ASSERT_EQUAL(4, q.nextId());
    q.done(0, 99); // clamped to the next id
    TEST_ASSERT_EQUAL(4, q.cursor(0));
    // A disabled channel holds nothing
    q.setChannels(1);
    q.add(1, 12, 0, 0);
    q.add(1, 13, 0, 0);
    q.done(0, 6);
    TEST_ASSERT_EQUAL(0, q.count());
    // Switched on: starts at the next event
    TEST_ASSERT_EQUAL(2, q.setChannels(3));
    TEST_ASSERT_EQUAL(6, q.cursor(1));
    TEST_ASSERT_EQUAL(0, q.backlog(1));
    q.setChannels(0);
    q.add(1, 14, 0, 0);
    TEST_ASSERT_EQUAL(0, q.count()); // nobody wants it
}

static void test_queue_drop_oldest(void)
{
    EventQueue q;
    q.setChannels(3);
    for (uint32_t i = 0; i < EventQueue::CAPACITY; i++)
    {
        q.add(1, i, 0, 0);
    }
    q.done(1, 101); // smtp delivered 100
    TEST_ASSERT_EQUAL(EventQueue::CAPACITY, q.count());
    for (uint32_t i = 0; i < 150; i++)
    {
        q.add(1, 1000 + i, 0, 0);
    }
    TEST_ASSERT_EQUAL(EventQueue::CAPACITY, q.count());
    TEST_ASSERT_EQUAL(150, q.dropped(0)); // the webhook delivered none
    TEST_ASSERT_EQUAL(50, q.dropped(1));  // smtp had passed 100 of them
    TEST_ASSERT_EQUAL(151, q.headId());
    TEST_ASSERT_EQUAL(151, q.cursor(0));
    TEST_ASSERT_EQUAL(151, q.cursor(1));
    TEST_ASSERT_EQUAL(EventQueue::CAPACITY, q.backlog(0));
    TEST_ASSERT_EQUAL(250, q.get(251)->ref);
    TEST_ASSERT_EQUAL(1000, q.get(257)->ref);
    TEST_ASSERT_NULL(q.get(150));
}

static void test_queue_status_coalescing(void)
{
    EventQueue q;
    q.setChannels(3);
    q.add((uint8_t)Ev::SmsStatus, 7, 0, 0);
    TEST_ASSERT_TRUE(q.pendingStatus(7));
    TEST_ASSERT_FALSE(q.pendingStatus(8));
    // the webhook rendered it into a batch in flight: a new status needs its own event
    q.setInflight(0, 1);
    TEST_ASSERT_FALSE(q.pendingStatus(7));
    q.setInflight(0, 0);
    q.done(1, 2); // smtp done with it
    TEST_ASSERT_FALSE(q.pendingStatus(7));
}

static void test_queue_checkpoint_encoding(void)
{
    EventQueue q;
    q.setChannels(3);
    for (uint32_t i = 0; i < 300; i++)
    {
        q.add((uint8_t)(1 + i % 8), i, (uint8_t)i, 1000 + i);
    }
    q.done(0, 200);
    q.setLastInId(55);
    uint8_t b[EventQueue::STATE_BYTES + EventQueue::CAPACITY * sizeof(QEvent)];
    Put p(b, sizeof(b));
    q.encode(p);
    for (size_t i = 0; i < q.count(); i++)
    {
        p.bytes(&q.entry(i), sizeof(QEvent));
    }
    TEST_ASSERT_EQUAL(q.encodedSize(), p.size());
    EventQueue r;
    Get g(b, p.size());
    size_t n = 0;
    TEST_ASSERT_TRUE(r.decodeState(g, n));
    for (size_t i = 0; i < n; i++)
    {
        QEvent e;
        memcpy(&e, g.bytes(sizeof(QEvent)), sizeof(e));
        r.putEntry(e);
    }
    TEST_ASSERT_EQUAL(q.count(), r.count());
    TEST_ASSERT_EQUAL(q.headId(), r.headId());
    TEST_ASSERT_EQUAL(q.nextId(), r.nextId());
    TEST_ASSERT_EQUAL(q.cursor(0), r.cursor(0));
    TEST_ASSERT_EQUAL(q.dropped(1), r.dropped(1));
    TEST_ASSERT_EQUAL(55, r.lastInId());
    for (uint32_t id = q.headId(); id < q.nextId(); id++)
    {
        TEST_ASSERT_EQUAL(q.get(id)->ref, r.get(id)->ref);
        TEST_ASSERT_EQUAL(q.get(id)->time, r.get(id)->time);
    }
    // inconsistent state refused
    b[8] ^= 1;
    Get g2(b, p.size());
    TEST_ASSERT_FALSE(r.decodeState(g2, n));
}

// --- in the message store --------------------------------------------------------------------------

static void test_store_queues_events_and_survives_restarts(void)
{
    Rig r;
    const uint32_t a = inbound(r, sms("hello one", 1), at(1));
    inbound(r, sms("hello two", 2), at(2));
    const uint32_t out = sendMsg(r, "status test", true, 5, at(3));
    TEST_ASSERT_TRUE(r.st->notifyEvent(Ev::ModemDown, 0, 0, at(4)));
    const EventQueue &q = r.st->events();
    TEST_ASSERT_EQUAL(4, q.count()); // 2 received, 1 status (sent), modem.down
    TEST_ASSERT_EQUAL((uint8_t)Ev::SmsReceived, q.get(1)->type);
    TEST_ASSERT_EQUAL(a, q.get(1)->ref);
    TEST_ASSERT_EQUAL(Fx::T0 + 1, q.get(1)->time);
    TEST_ASSERT_EQUAL((uint8_t)Ev::SmsStatus, q.get(3)->type);
    TEST_ASSERT_EQUAL(out, q.get(3)->ref);
    // the report: an sms.status coalesced onto the one not started yet
    auto rep = Fx::statusReport(5, TO, 0x00);
    TEST_ASSERT_EQUAL((int)MessageStore::InResult::Report,
                      (int)r.st->storeInbound(rep.data(), rep.size(), 0, at(10)));
    TEST_ASSERT_EQUAL(4, q.count());
    TEST_ASSERT_TRUE(r.st->notifyDone(Notify::CH_WEBHOOK, 3)); // the two received
    TEST_ASSERT_TRUE(r.st->notifyDone(Notify::CH_SMTP, 2));
    TEST_ASSERT_EQUAL(3, r.st->events().count());
    const uint32_t c0 = q.cursor(0), c1 = q.cursor(1), next = q.nextId();
    // restart: replayed from the log
    r.reopen();
    const EventQueue &q2 = r.st->events();
    TEST_ASSERT_EQUAL(3, q2.count());
    TEST_ASSERT_EQUAL(c0, q2.cursor(0));
    TEST_ASSERT_EQUAL(c1, q2.cursor(1));
    TEST_ASSERT_EQUAL(next, q2.nextId());
    TEST_ASSERT_EQUAL((uint8_t)Ev::ModemDown, q2.get(4)->type);
    // checkpoint, restart: the same
    TEST_ASSERT_TRUE(r.st->checkpoint());
    r.reopen();
    TEST_ASSERT_EQUAL(3, r.st->events().count());
    TEST_ASSERT_EQUAL(c1, r.st->events().cursor(1));
    TEST_ASSERT_EQUAL(next, r.st->events().nextId());
    // ids never reused: the next event continues
    inbound(r, sms("hello three", 3), at(20));
    TEST_ASSERT_EQUAL(next, r.st->events().get(next)->type ? next : 0);
}

static void test_store_wanted_classes_and_channels(void)
{
    const uint8_t onlySys[Notify::CHANNELS] = {Notify::F_SYSTEM, 0};
    Rig r(1, onlySys);
    inbound(r, sms("not wanted", 1), at(1));
    sendMsg(r, "not wanted either", false, 1, at(2));
    TEST_ASSERT_EQUAL(0, r.st->events().count());
    TEST_ASSERT_TRUE(r.st->notifyEvent(Ev::QueueFull, 0, 0, at(3)));
    TEST_ASSERT_FALSE(r.st->notifyEvent(Ev::SmsReceived, 1, 0, at(3))); // not a system event
    TEST_ASSERT_EQUAL(1, r.st->events().count());
    // smtp switched on with received messages: it starts at the next event
    const uint8_t both[Notify::CHANNELS] = {Notify::F_SYSTEM, Notify::F_RECEIVED};
    r.st->setNotifyWanted(3, both);
    TEST_ASSERT_EQUAL(0, r.st->events().backlog(1));
    inbound(r, sms("wanted by smtp", 2), at(4));
    TEST_ASSERT_EQUAL(1, r.st->events().backlog(1));
    TEST_ASSERT_EQUAL(2, r.st->events().backlog(0)); // queue.full + the received (classes filter at render time)
    // the switch is logged: a restart keeps smtp's cursor
    const uint32_t c1 = r.st->events().cursor(1);
    r.channels = 3;
    memcpy(r.classes, both, sizeof(both));
    r.reopen();
    TEST_ASSERT_EQUAL(c1, r.st->events().cursor(1));
    // switched off while the gateway was off: logged at open, the queue trimmed
    r.channels = 0;
    r.reopen();
    TEST_ASSERT_EQUAL(0, r.st->events().channels());
    TEST_ASSERT_EQUAL(0, r.st->events().count());
    r.reopen();
    TEST_ASSERT_EQUAL(0, r.st->events().count());
}

static void test_store_drop_oldest_replays_identically(void)
{
    Rig r;
    for (int i = 0; i < (int)EventQueue::CAPACITY + 40; i++)
    {
        r.st->notifyEvent(i % 2 ? Ev::ModemDown : Ev::ModemUp, 0, 0, at((uint32_t)i));
        if (i == 100)
        {
            r.st->checkpoint(); // part of it in the checkpoint, the rest in the log
        }
    }
    const EventQueue &q = r.st->events();
    TEST_ASSERT_EQUAL(EventQueue::CAPACITY, q.count());
    TEST_ASSERT_EQUAL(40, q.dropped(0));
    TEST_ASSERT_EQUAL(40, q.dropped(1));
    const uint32_t head = q.headId();
    r.reopen();
    TEST_ASSERT_EQUAL(EventQueue::CAPACITY, r.st->events().count());
    TEST_ASSERT_EQUAL(40, r.st->events().dropped(0));
    TEST_ASSERT_EQUAL(head, r.st->events().headId());
}

static void test_lost_received_event_repaired_at_boot(void)
{
    Rig r;
    inbound(r, sms("first", 1), at(1));
    // the next message's event record fails (a power cut right after the
    // snapshot): the store has the message, the log has no event
    const auto t = sms("second", 2);
    r.fs.failOnPath = "state.log"; // the snapshot append succeeds, the event append fails
    r.fs.failOnNth = 1;
    uint32_t id = 0;
    r.st->storeInbound(t.data(), t.size(), 0, at(2), &id);
    TEST_ASSERT_EQUAL(2, id);
    TEST_ASSERT_EQUAL(1, r.st->events().count());
    TEST_ASSERT_EQUAL(1, r.st->stats().eventsLost);
    r.fs.failOnNth = 0;
    r.reopen();
    const EventQueue &q = r.st->events();
    TEST_ASSERT_EQUAL(2, q.count());
    TEST_ASSERT_EQUAL(2, q.get(q.nextId() - 1)->ref);
    // and only once
    r.reopen();
    TEST_ASSERT_EQUAL(2, r.st->events().count());
}

// --- rendering ---------------------------------------------------------------------------------------

static Notify::Header hdr()
{
    Notify::Header h;
    h.instance = 0x1122334455667788ULL;
    h.fw = "0.5.0";
    return h;
}

static void test_batch_rendering(void)
{
    Rig r;
    // diacritics, an emoji (a surrogate pair), quotes and a control character
    const std::vector<uint16_t> u = {'P', 0x0159, 0x00ED, 'l', 'i', 0x0161, ' ', '"', '\\', 0x0001, 0xD83D, 0xDE00};
    uint32_t id1 = 0;
    const auto t1 = Fx::deliverUcs2("+420600000111", u);
    TEST_ASSERT_EQUAL((int)MessageStore::InResult::Stored, (int)r.st->storeInbound(t1.data(), t1.size(), 0, at(1), &id1));
    const uint32_t out = sendMsg(r, "hello", true, 9, at(2));
    r.st->notifyEvent(Ev::StorageModemFull, 0, 0, at(3));
    Notify::SysState sys;
    sys.meUsed = 180;
    sys.meTotal = 180;
    Notify::BatchReq q;
    q.from = r.st->events().cursor(0);
    Notify::BatchRes res;
    Notify::renderBatch(*r.st, q, hdr(), sys, at(5), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(3, res.events);
    TEST_ASSERT_EQUAL(4, res.next);
    TEST_ASSERT_EQUAL(res.len, strlen(buf));
    auto d = parse(buf, res.len);
    TEST_ASSERT_EQUAL_STRING("1122334455667788", d["gateway"]["instance_id"]);
    TEST_ASSERT_TRUE(d["time_valid"].as<bool>());
    JsonArray ev = d["events"];
    TEST_ASSERT_EQUAL(1, ev[0]["event_id"].as<int>());
    TEST_ASSERT_EQUAL_STRING("sms.received", ev[0]["type"]);
    TEST_ASSERT_EQUAL_STRING("2026-11-24T12:00:01Z", ev[0]["occurred_at"]);
    TEST_ASSERT_EQUAL(id1, ev[0]["data"]["id"].as<uint32_t>());
    TEST_ASSERT_EQUAL_STRING("+420600000111", ev[0]["data"]["from"]);
    TEST_ASSERT_EQUAL_STRING("P\xc5\x99\xc3\xadli\xc5\xa1 \"\\\x01\xf0\x9f\x98\x80", ev[0]["data"]["text"]);
    TEST_ASSERT_TRUE(ev[0]["data"]["truncated"].isNull());
    TEST_ASSERT_EQUAL_STRING("sms.status", ev[1]["type"]);
    TEST_ASSERT_EQUAL(out, ev[1]["data"]["id"].as<uint32_t>());
    TEST_ASSERT_EQUAL_STRING("sent", ev[1]["data"]["status"]); // the state now
    TEST_ASSERT_TRUE(ev[1]["data"]["text"].isNull());            // no text in sms.status
    TEST_ASSERT_EQUAL_STRING("storage.modem_full", ev[2]["type"]);
    TEST_ASSERT_EQUAL(180, ev[2]["data"]["modem_storage"]["used"].as<int>());
    // the status changes after the event: rendered with the state at send time
    auto rep = Fx::statusReport(9, TO, 0x00);
    r.st->storeInbound(rep.data(), rep.size(), 0, at(6));
    Notify::renderBatch(*r.st, q, hdr(), sys, at(7), rec, buf, sizeof(buf), res);
    auto d2 = parse(buf, res.len);
    TEST_ASSERT_EQUAL_STRING("delivered", d2["events"][1]["data"]["status"]);
    // filtered: the webhook wants only system events -> passed over
    q.classes = Notify::F_SYSTEM;
    Notify::renderBatch(*r.st, q, hdr(), sys, at(7), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(1, res.events);
    TEST_ASSERT_EQUAL(3, res.lastId);
    TEST_ASSERT_EQUAL(4, res.next);
    // nothing but filtered events: no batch, the cursor still moves
    q.classes = Notify::F_STATUS;
    q.from = 1;
    Notify::BatchReq only = q;
    only.from = 3;
    Notify::renderBatch(*r.st, only, hdr(), sys, at(7), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(0, res.events);
    TEST_ASSERT_EQUAL(4, res.next);
}

static void test_batch_limits_and_truncation(void)
{
    Rig r;
    for (int i = 0; i < 30; i++)
    {
        inbound(r, sms("a short message for the batch limit", i), at((uint32_t)i));
    }
    Notify::SysState sys;
    Notify::BatchReq q;
    q.from = 1;
    Notify::BatchRes res;
    Notify::renderBatch(*r.st, q, hdr(), sys, at(40), rec, buf, sizeof(buf), res);
    TEST_ASSERT_TRUE(res.events <= 20);
    TEST_ASSERT_TRUE(res.len < sizeof(buf));
    parse(buf, res.len);
    // the buffer decides before the count: 4 kB hold fewer than 20 of these
    const uint16_t first = res.events;
    TEST_ASSERT_TRUE(first > 5);
    q.from = res.next;
    Notify::renderBatch(*r.st, q, hdr(), sys, at(40), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(first + 1, res.lastId - res.events + 1); // continues right after
    // an oversize message: 10 UCS-2 parts of control characters (6 B escapes each)
    Rig b;
    std::vector<std::vector<uint8_t>> parts;
    uint32_t big = 0;
    for (uint8_t s = 1; s <= 10; s++)
    {
        std::vector<uint16_t> u(67, 0x0001);
        const auto t = Fx::deliverUcs2("+420600000222", u, 7, s, 10);
        b.st->storeInbound(t.data(), t.size(), 0, at(s));
    }
    big = b.st->nextInId() - 1; // the joined message
    TEST_ASSERT_TRUE(big != 0);
    inbound(b, sms("small after", 99), at(20));
    Notify::BatchReq bq;
    bq.from = 1;
    Notify::renderBatch(*b.st, bq, hdr(), sys, at(30), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(1, res.events);
    TEST_ASSERT_TRUE(res.truncated);
    auto d = parse(buf, res.len);
    TEST_ASSERT_TRUE(d["events"][0]["data"]["truncated"].as<bool>());
    TEST_ASSERT_EQUAL(big, d["events"][0]["data"]["id"].as<uint32_t>());
    TEST_ASSERT_TRUE(strlen(d["events"][0]["data"]["text"]) > 100);
    // the next batch has the small one
    bq.from = res.next;
    Notify::renderBatch(*b.st, bq, hdr(), sys, at(30), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(1, res.events);
    TEST_ASSERT_FALSE(res.truncated);
}

static void test_local_events(void)
{
    Notify::SysState sys;
    sys.modemState = "ready";
    sys.canSend = true;
    const size_t n = Notify::renderLocal(Ev::Heartbeat, hdr(), sys, at(0), 1234, 5, buf, sizeof(buf));
    auto d = parse(buf, n);
    TEST_ASSERT_EQUAL(0, d["events"][0]["event_id"].as<int>());
    TEST_ASSERT_EQUAL_STRING("heartbeat", d["events"][0]["type"]);
    TEST_ASSERT_EQUAL(5, d["events"][0]["data"]["backlog"].as<int>());
    TEST_ASSERT_TRUE(d["events"][0]["data"]["modem"]["can_send"].as<bool>());
}

static Notify::Config mailCfg()
{
    Notify::Config c;
    c.smtpEnabled = true;
    strcpy(c.host, "10.0.0.25");
    strcpy(c.ehlo, "gw.example.com");
    strcpy(c.from, "sms-gw@example.com");
    strcpy(c.rcpt[0], "ops@example.com");
    return c;
}

static void test_mail_rendering(void)
{
    Rig r;
    const std::vector<uint16_t> u = {'A', 'h', 'o', 'j', ' ', 0x017E, 0x006C, 0x0075, 0x0165, 0x006F, 0x0075,
                                     0x010D, 0x006B, 0x00FD, ' ', 0xD83D, 0xDE00, '\n', '.', '\n', 'x'};
    const auto t = Fx::deliverUcs2("+420600000111", u);
    uint32_t id = 0;
    r.st->storeInbound(t.data(), t.size(), 0, at(1), &id);
    Notify::Config cfg = mailCfg();
    Notify::MailReq q;
    q.from = 1;
    q.cfg = &cfg;
    q.classes = Notify::F_RECEIVED;
    Notify::MailRes res;
    Notify::SysState sys;
    Notify::renderMail(*r.st, q, hdr(), sys, at(2), rec, text, sizeof(text), buf, sizeof(buf), res);
    TEST_ASSERT_TRUE(res.len > 0);
    TEST_ASSERT_EQUAL(1, res.eventId);
    TEST_ASSERT_EQUAL(2, res.next);
    std::string m(buf, res.len);
    TEST_ASSERT_NOT_EQUAL(std::string::npos, m.find("X-SMS-Gateway-Event: sms.received\r\n"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, m.find("Subject: [SMS gateway] sms.received +420600000111\r\n"));
    TEST_ASSERT_EQUAL(std::string::npos, m.find("\r\n.\r\n")); // the "." line of the SMS is stuffed / encoded
    // masked number, no text
    cfg.fullNumber = false;
    cfg.includeText = false;
    Notify::renderMail(*r.st, q, hdr(), sys, at(2), rec, text, sizeof(text), buf, sizeof(buf), res);
    m.assign(buf, res.len);
    TEST_ASSERT_EQUAL(std::string::npos, m.find("+420600000111"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, m.find("not included"));
    // the hourly limit note
    q.skipped = 3;
    Notify::renderMail(*r.st, q, hdr(), sys, at(2), rec, text, sizeof(text), buf, sizeof(buf), res);
    m.assign(buf, res.len);
    TEST_ASSERT_NOT_EQUAL(std::string::npos, m.find("hourly limit"));
    // nothing wanted: no mail, the cursor passes over
    q.classes = Notify::F_SYSTEM;
    Notify::renderMail(*r.st, q, hdr(), sys, at(2), rec, text, sizeof(text), buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(0, res.len);
    TEST_ASSERT_EQUAL(2, res.next);
    // a test mail
    const size_t n = Notify::renderTestMail(mailCfg(), hdr(), at(0), 1, buf, sizeof(buf));
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NOT_EQUAL(std::string::npos, std::string(buf, n).find("X-SMS-Gateway-Event: test"));
}

static void test_mail_long_text_is_shortened(void)
{
    Rig r;
    // 8 parts of Czech text: more than the mail buffer holds once encoded
    for (uint8_t s = 1; s <= 8; s++)
    {
        std::vector<uint16_t> u;
        for (int i = 0; i < 67; i++)
        {
            u.push_back(i % 3 ? 0x0159 : 0x0061);
        }
        const auto t = Fx::deliverUcs2("+420600000333", u, 9, s, 8);
        r.st->storeInbound(t.data(), t.size(), 0, at(s));
    }
    Notify::Config cfg = mailCfg();
    Notify::MailReq q;
    q.from = 1;
    q.cfg = &cfg;
    Notify::MailRes res;
    Notify::SysState sys;
    char small[1024];
    Notify::renderMail(*r.st, q, hdr(), sys, at(20), rec, text, sizeof(text), small, sizeof(small), res);
    TEST_ASSERT_TRUE(res.len > 0);
    TEST_ASSERT_TRUE(res.cut);
    TEST_ASSERT_TRUE(res.len < sizeof(small));
}

// --- M5 details -------------------------------------------------------------------------------

static Clock noClock()
{
    Clock c;
    c.uptimeS = 5;
    return c;
}

static uint32_t queueN(Rig &r, int n)
{
    uint32_t last = 0;
    for (int i = 0; i < n; i++)
    {
        TEST_ASSERT_TRUE(r.st->notifyEvent(i % 2 ? Ev::ModemDown : Ev::ModemUp, 0, 0, at((uint32_t)i)));
        last = r.st->events().nextId() - 1;
    }
    return last;
}

static void test_event_ids_never_reused_after_a_lost_checkpoint(void)
{
    Rig r;
    queueN(r, 5);
    TEST_ASSERT_TRUE(r.st->checkpoint());
    const uint32_t last = queueN(r, 15); // ids 6..20 in the log only
    TEST_ASSERT_EQUAL(20, last);
    TEST_ASSERT_EQUAL(1 + MessageStore::EVENT_RESERVE, r.st->eventCeil());
    // the checkpoint damaged, no valid clock (a power cut at boot)
    r.fs.files["/ms/state.ckp"][40] ^= 0x55;
    r.reopen(noClock());
    TEST_ASSERT_TRUE(r.st->stats().alarmStateLost);
    TEST_ASSERT_TRUE(r.st->events().nextId() > last);
    TEST_ASSERT_TRUE(r.st->events().nextId() >= 1 + MessageStore::EVENT_RESERVE);
    // (the queue itself went with the checkpoint: the enabled channels were
    // in it, so the replayed events were trimmed - nothing left to count)
    const uint32_t next = r.st->events().nextId();
    // later boots: the same, monotonic
    r.reopen(noClock());
    TEST_ASSERT_EQUAL(next, r.st->events().nextId());
    TEST_ASSERT_TRUE(r.st->notifyEvent(Ev::ModemUp, 0, 0, at(100)));
    TEST_ASSERT_EQUAL(next, r.st->events().nextId() - 1);
    r.reopen(noClock());
    TEST_ASSERT_EQUAL(next + 1, r.st->events().nextId());
}

static void test_event_ids_never_reused_after_a_damaged_log(void)
{
    Rig r;
    queueN(r, 3);
    TEST_ASSERT_TRUE(r.st->checkpoint());
    const uint32_t last = queueN(r, 20);
    std::vector<uint8_t> &log = r.fs.files["/ms/state.log"];
    TEST_ASSERT_TRUE(log.size() > 200);
    log[log.size() / 3] ^= 0xFF; // mid-file: the records after it are lost
    r.reopen(noClock());
    TEST_ASSERT_TRUE(r.st->stats().alarmStateLost);
    TEST_ASSERT_TRUE(r.st->events().nextId() > last);
    // the queued events before the damage were discarded by the raise: counted
    TEST_ASSERT_TRUE(r.st->events().dropped(0) > 0);
    TEST_ASSERT_EQUAL(r.st->events().dropped(0), r.st->events().dropped(1));
}

static void test_ceiling_written_once_per_reserve(void)
{
    Rig r;
    const long before = r.fs.ops;
    queueN(r, 300); // > the queue: one meta write for the first block of ids
    const uint32_t ceil = r.st->eventCeil();
    TEST_ASSERT_EQUAL(1 + MessageStore::EVENT_RESERVE, ceil);
    TEST_ASSERT_TRUE(r.fs.ops - before < 300 + 8); // the event records + one meta (tmp + rename)
    r.reopen();
    TEST_ASSERT_EQUAL(ceil, r.st->eventCeil()); // kept in meta
}

// meta's body rewritten by fn (the file wrapped again: magic, length, CRC)
template <class F> static void rewriteMeta(Rig &r, F fn)
{
    std::vector<uint8_t> &f = r.fs.files["/ms/meta"];
    size_t len = 0;
    const uint8_t *b = unwrapFile(f.data(), f.size(), MAGIC_META, len);
    TEST_ASSERT_NOT_NULL(b);
    std::vector<uint8_t> body(b, b + len);
    fn(body);
    std::vector<uint8_t> out(FILE_HEAD + body.size());
    memcpy(out.data() + FILE_HEAD, body.data(), body.size());
    out.resize(wrapFile(out.data(), MAGIC_META, body.size()));
    f = out;
}

// meta as an M5 first version wrote it (no ceiling block
// after the summaries), and with bytes after the summaries that are not a
// ceiling block (a later version's extension, or damage the CRC did not see)
static void test_meta_without_ceiling_and_with_trailing_bytes(void)
{
    // 1. Without the block: opens, no ceiling, ids continue from the log;
    //    the next event reserves a new block and writes it
    {
        Rig r;
        queueN(r, 5);
        const uint32_t nextIn = r.st->nextInId();
        rewriteMeta(r, [](std::vector<uint8_t> &b) {
            TEST_ASSERT_EQUAL_UINT32(MAGIC_EVENT_CEIL, le32(b.data() + b.size() - 8));
            b.resize(b.size() - 8);
        });
        r.reopen();
        TEST_ASSERT_TRUE(r.st->ready());
        TEST_ASSERT_FALSE(r.st->stats().alarmCorrupt);
        TEST_ASSERT_EQUAL_UINT32(0, r.st->eventCeil());
        TEST_ASSERT_EQUAL_UINT32(nextIn, r.st->nextInId());
        TEST_ASSERT_EQUAL_UINT32(6, r.st->events().nextId());
        queueN(r, 1);
        TEST_ASSERT_EQUAL_UINT32(6 + MessageStore::EVENT_RESERVE, r.st->eventCeil());
        r.reopen();
        TEST_ASSERT_EQUAL_UINT32(6 + MessageStore::EVENT_RESERVE, r.st->eventCeil());
        TEST_ASSERT_EQUAL_UINT32(7, r.st->events().nextId());
    }
    // 2. Trailing bytes that are not the block: ignored (no ceiling taken
    //    from them, nothing else changes); a short tail too; the block with
    //    more bytes after it: the block counts, the rest is ignored
    struct Case
    {
        std::vector<uint8_t> tail;
        bool keepCeil;
        uint32_t wantCeil;
    } cases[] = {
        {{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}, false, 0},
        {{0x45, 0x56, 0x43}, false, 0},             // a cut magic
        {{0x45, 0x56, 0x43, 0x31, 0x07}, false, 0}, // the magic, a cut value
        {{0x99, 0x98, 0x97, 0x96, 0x95}, true, 1 + MessageStore::EVENT_RESERVE},
    };
    for (const Case &c : cases)
    {
        Rig r;
        queueN(r, 5);
        rewriteMeta(r, [&](std::vector<uint8_t> &b) {
            if (!c.keepCeil)
            {
                b.resize(b.size() - 8);
            }
            b.insert(b.end(), c.tail.begin(), c.tail.end());
        });
        r.reopen();
        TEST_ASSERT_TRUE(r.st->ready());
        TEST_ASSERT_EQUAL_UINT32(c.wantCeil, r.st->eventCeil());
        TEST_ASSERT_EQUAL_UINT32(6, r.st->events().nextId());
        // a lost state still never reuses ids (the clock as the floor without a ceiling)
        r.fs.files["/ms/state.ckp"].clear();
        std::vector<uint8_t> &log = r.fs.files["/ms/state.log"];
        if (log.size() > 64)
        {
            log[log.size() / 3] ^= 0xFF;
        }
        r.reopen(at(10));
        TEST_ASSERT_TRUE(r.st->events().nextId() >= 6);
    }
}

static void test_checkpoint_v1_until_notifications_are_used(void)
{
    const uint8_t none[Notify::CHANNELS] = {0, 0};
    Rig r(0, none);
    inbound(r, sms("no channel wants it", 1), at(1));
    TEST_ASSERT_TRUE(r.st->checkpoint());
    const std::vector<uint8_t> &ck = r.fs.files["/ms/state.ckp"];
    TEST_ASSERT_EQUAL(1, ck[4] | ck[5] << 8); // 0.4.0 can read it
    r.st->setNotifyWanted(3, ALL);
    TEST_ASSERT_TRUE(r.st->checkpoint());
    TEST_ASSERT_EQUAL(2, r.fs.files["/ms/state.ckp"][4]);
    r.reopen();
}

static void test_no_spurious_received_after_enable_and_restart(void)
{
    const uint8_t none[Notify::CHANNELS] = {0, 0};
    Rig r(0, none);
    inbound(r, sms("arrived while nobody wanted it", 1), at(1));
    r.st->setNotifyWanted(3, ALL); // switched on (logged with the newest inbox id)
    r.channels = 3;
    r.reopen();
    TEST_ASSERT_EQUAL(0, r.st->events().count());
}

// the channels record moves lastInId live exactly as its replay
// does, so a checkpoint written after it holds the same value as the log
// would give (no spurious repair of a message the record decided)
static void test_channels_record_moves_last_in_id_live(void)
{
    for (int viaCheckpoint = 0; viaCheckpoint < 2; viaCheckpoint++)
    {
        Rig r;
        const auto t = sms("its event record fails", 1);
        r.fs.failOnPath = "state.log"; // the snapshot succeeds, the event append fails
        r.fs.failOnNth = 1;
        uint32_t id = 0;
        r.st->storeInbound(t.data(), t.size(), 0, at(1), &id);
        r.fs.failOnNth = 0;
        TEST_ASSERT_EQUAL(1, id);
        TEST_ASSERT_EQUAL(0, r.st->events().lastInId());
        const uint8_t whOnly[Notify::CHANNELS] = {Notify::F_ALL, 0};
        r.st->setNotifyWanted(1, whOnly); // logged with the newest inbox id decided (1)
        TEST_ASSERT_EQUAL(1, r.st->events().lastInId());
        if (viaCheckpoint)
        {
            TEST_ASSERT_TRUE(r.st->checkpoint());
        }
        r.channels = 1;
        memcpy(r.classes, whOnly, sizeof(whOnly));
        r.reopen();
        TEST_ASSERT_EQUAL(1, r.st->events().lastInId());
        TEST_ASSERT_EQUAL(0, r.st->events().count()); // the same with and without the checkpoint
    }
}

static void test_inflight_drops_counted_only_when_the_batch_fails(void)
{
    EventQueue q;
    q.setChannels(1);
    for (uint32_t i = 0; i < EventQueue::CAPACITY; i++)
    {
        q.add(1, i, 0, 0);
    }
    q.setInflight(0, 20); // a batch of ids 1..20 on the way
    for (int i = 0; i < 10; i++)
    {
        q.add(1, 1000, 0, 0); // drops ids 1..10 (in the batch)
    }
    TEST_ASSERT_EQUAL(0, q.dropped(0));
    q.done(0, 21); // delivered
    q.setInflight(0, 0);
    TEST_ASSERT_EQUAL(0, q.dropped(0));
    EventQueue f;
    f.setChannels(1);
    for (uint32_t i = 0; i < EventQueue::CAPACITY; i++)
    {
        f.add(1, i, 0, 0);
    }
    f.setInflight(0, 5);
    for (int i = 0; i < 3; i++)
    {
        f.add(1, 1000, 0, 0); // drops ids 1..3 of the batch
    }
    TEST_ASSERT_EQUAL(0, f.dropped(0));
    f.setInflight(0, 0); // the batch failed: those drops count
    TEST_ASSERT_EQUAL(3, f.dropped(0));
}

static void test_system_event_payloads(void)
{
    Rig r;
    r.st->notifyEvent(Ev::StorageFull, 0, (uint8_t)Notify::StorageReason::WriteError, at(1));
    r.st->notifyEvent(Ev::QueueFull, 0, 0, at(2));
    r.st->notifyEvent(Ev::SimError, 0, 0, at(3));
    r.st->notifyEvent(Ev::StorageFull, 0, (uint8_t)Notify::StorageReason::Partition, at(4));
    Notify::SysState sys;
    sys.sim = "PIN required";
    sys.modemState = "init";
    sys.fsUsedPct = 91;
    sys.storageError = true;
    Notify::BatchReq q;
    q.from = 1;
    Notify::BatchRes res;
    Notify::renderBatch(*r.st, q, hdr(), sys, at(5), rec, buf, sizeof(buf), res);
    TEST_ASSERT_EQUAL(4, res.events);
    auto d = parse(buf, res.len);
    JsonArray e = d["events"];
    TEST_ASSERT_EQUAL_STRING("storage.full", e[0]["type"]);
    TEST_ASSERT_EQUAL_STRING("write_error", e[0]["data"]["reason"]);
    TEST_ASSERT_TRUE(e[0]["data"]["storage_error"].as<bool>());
    TEST_ASSERT_EQUAL_STRING("queue.full", e[1]["type"]);
    TEST_ASSERT_EQUAL(150, e[1]["data"]["capacity"].as<int>());
    TEST_ASSERT_EQUAL(0, e[1]["data"]["outbox"].as<int>());
    TEST_ASSERT_EQUAL_STRING("sim.error", e[2]["type"]);
    TEST_ASSERT_EQUAL_STRING("PIN required", e[2]["data"]["modem"]["sim"]);
    TEST_ASSERT_FALSE(e[2]["data"]["modem"]["can_send"].as<bool>());
    TEST_ASSERT_EQUAL_STRING("partition", e[3]["data"]["reason"]);
    TEST_ASSERT_EQUAL(91, e[3]["data"]["partition_used_pct"].as<int>());
    // the same as mails
    Notify::Config cfg = mailCfg();
    Notify::MailReq mq;
    mq.from = 2;
    mq.cfg = &cfg;
    Notify::MailRes mr;
    Notify::renderMail(*r.st, mq, hdr(), sys, at(5), rec, text, sizeof(text), buf, sizeof(buf), mr);
    TEST_ASSERT_TRUE(std::string(buf, mr.len).find("X-SMS-Gateway-Event: queue.full") != std::string::npos);
    // the hourly-limit summary mail
    const size_t n = Notify::renderTestMail(cfg, hdr(), at(0), 7, buf, sizeof(buf), 12);
    TEST_ASSERT_TRUE(std::string(buf, n).find("X-SMS-Gateway-Event: summary") != std::string::npos);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_queue_ids_cursors_trim);
    RUN_TEST(test_queue_drop_oldest);
    RUN_TEST(test_queue_status_coalescing);
    RUN_TEST(test_queue_checkpoint_encoding);
    RUN_TEST(test_store_queues_events_and_survives_restarts);
    RUN_TEST(test_store_wanted_classes_and_channels);
    RUN_TEST(test_store_drop_oldest_replays_identically);
    RUN_TEST(test_lost_received_event_repaired_at_boot);
    RUN_TEST(test_batch_rendering);
    RUN_TEST(test_batch_limits_and_truncation);
    RUN_TEST(test_local_events);
    RUN_TEST(test_mail_rendering);
    RUN_TEST(test_mail_long_text_is_shortened);
    RUN_TEST(test_event_ids_never_reused_after_a_lost_checkpoint);
    RUN_TEST(test_event_ids_never_reused_after_a_damaged_log);
    RUN_TEST(test_ceiling_written_once_per_reserve);
    RUN_TEST(test_checkpoint_v1_until_notifications_are_used);
    RUN_TEST(test_meta_without_ceiling_and_with_trailing_bytes);
    RUN_TEST(test_no_spurious_received_after_enable_and_restart);
    RUN_TEST(test_channels_record_moves_last_in_id_live);
    RUN_TEST(test_inflight_drops_counted_only_when_the_batch_fails);
    RUN_TEST(test_system_event_payloads);
    return UNITY_END();
}
