/**
 * Native tests of the message pages of the admin interface
 * (src/Store/StoreHtml.h) and of the HTML escaping they rely on: hostile
 * received texts (markup, attribute breakers, bidi overrides, a lone
 * surrogate), a hostile alphanumeric sender and ref, all rendered inert;
 * the inbox newest first with its id cursor over several segments, the
 * sent log newest first with its opaque cursor (every message exactly
 * once across the pages), the page that ends early when the buffer is
 * full, the detail pages (parts, report, key, the acknowledge / cancel
 * forms with the form-token mark) and their not-found answers.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <memory>
#include <set>
#include <string>
#include <vector>

#include "../../src/Store/MessageStore.cpp"
#include "../../src/Store/StoreHtml.cpp"
#include "../../src/Store/StoreRender.cpp"
#include "../../src/Store/SyntheticPdu.h"
#include "../store_support/Fixtures.h"
#include "../store_support/MemFs.h"

using namespace Store;

static const char *TO = "+420700000001"; // synthetic (+420 700 is never a subscriber in the tests)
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
    explicit Rig(uint32_t segmentBytes = 0)
    {
        st.reset(new MessageStore(fs));
        TEST_ASSERT_TRUE(st->open(at(0), 1));
        if (segmentBytes)
        {
            Quota q;
            q.segmentBytes = segmentBytes;
            st->setQuota(q);
        }
    }
};

void setUp(void) {}
void tearDown(void) {}

// UTF-8 -> UTF-16 units (no validation: the tests give valid text, or
// a lone surrogate as a unit of its own)
static std::vector<uint16_t> units(const char *s)
{
    std::vector<uint16_t> u;
    const char *p = s;
    while (*p)
    {
        uint32_t cp = HtmlEscape::nextUtf8(p);
        if (cp >= 0x10000)
        {
            cp -= 0x10000;
            u.push_back((uint16_t)(0xD800 | (cp >> 10)));
            u.push_back((uint16_t)(0xDC00 | (cp & 0x3FF)));
        }
        else
        {
            u.push_back((uint16_t)cp);
        }
    }
    return u;
}

static uint32_t receive(Rig &r, const char *from, const std::vector<uint16_t> &u, uint32_t serial, bool alnum = false)
{
    uint8_t t[Pdu::MAX_TPDU];
    const size_t n = alnum ? Synthetic::deliverAlnum(t, sizeof(t), from, serial, u.data(), u.size())
                           : Synthetic::deliverUcs2(t, sizeof(t), from, serial, u.data(), u.size());
    TEST_ASSERT_TRUE(n > 0);
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, r.st->storeInbound(t, n, 0, at(serial), &id));
    return id;
}

static uint32_t send(Rig &r, const char *text, const char *ref, bool report, const Clock &c, bool sendIt = true,
                     uint8_t key = 0)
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
    m.ref = ref;
    m.keyId = key;
    uint32_t id = 0;
    TEST_ASSERT_EQUAL(MessageStore::EnqResult::Ok, r.st->enqueue(m, c, id));
    for (size_t i = 0; sendIt && i < plan.parts; i++)
    {
        PduSubmit::Part p;
        uint32_t sid;
        uint8_t idx;
        TEST_ASSERT_TRUE(r.st->beginSend(c, p, sid, idx));
        SendOutcome so;
        so.attempted = true;
        so.result = CmsClass::Result::Sent;
        so.mr = (int)(id + i) & 0xFF;
        r.st->sendResult(sid, idx, so, c);
    }
    if (sendIt)
    {
        r.st->housekeeping(c); // archived
    }
    return id;
}

// No markup from the content: every '<' in the page starts one of the
// page's own tags (a small allow-list), never a tag from a message
static void assertInert(const char *page)
{
    static const char *const TAGS[] = {"section", "h2", "h3", "p", "table", "tr", "th", "td", "a", "bdi", "span",
                                       "small", "div", "form", "input", "button", "i", "code"};
    for (const char *p = strchr(page, '<'); p; p = strchr(p + 1, '<'))
    {
        const char *q = p + 1 + (p[1] == '/');
        bool ok = false;
        for (const char *t : TAGS)
        {
            const size_t n = strlen(t);
            if (strncmp(q, t, n) == 0 && (q[n] == '>' || q[n] == ' '))
            {
                ok = true;
            }
        }
        if (!ok)
        {
            TEST_FAIL_MESSAGE(std::string(p, strnlen(p, 40)).c_str());
        }
    }
    TEST_ASSERT_NULL(strstr(page, "<script"));
    TEST_ASSERT_NULL(strstr(page, "\xE2\x80\xAE")); // U+202E never applied
    TEST_ASSERT_NULL(strstr(page, "\xED\xA0"));     // no encoded surrogate
}

static void test_escape_core(void)
{
    std::string s;
    HtmlEscape::appendHtml(s, "<b>\"x\"&'y'</b>");
    TEST_ASSERT_EQUAL_STRING("&lt;b&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/b&gt;", s.c_str());
    s.clear();
    // Bidi controls shown, not applied; valid UTF-8 kept
    HtmlEscape::appendHtml(s, "a\xE2\x80\xAE" "b\xE2\x81\xA6" "c \xD7\xA9\xD7\x9C\xD7\x95\xD7\x9D \xF0\x9F\x98\x80");
    TEST_ASSERT_EQUAL_STRING("a[U+202E]b[U+2066]c \xD7\xA9\xD7\x9C\xD7\x95\xD7\x9D \xF0\x9F\x98\x80", s.c_str());
    s.clear();
    // Malformed UTF-8: stray continuation, overlong '<', encoded
    // surrogate, above U+10FFFF, cut short - each byte U+FFFD, never a '<'
    HtmlEscape::appendHtml(s, "\x80" "A\xC0\xBC" "B\xED\xA0\x80" "C\xF4\x90\x80\x80" "D\xE2\x82");
    const std::string r = "\xEF\xBF\xBD";
    TEST_ASSERT_EQUAL_STRING((r + "A" + r + r + "B" + r + r + r + "C" + r + r + r + r + "D" + r + r).c_str(), s.c_str());
    s.clear();
    // C0 / C1 controls as spaces (tab and newline kept)
    HtmlEscape::appendHtml(s, "a\x01" "b\x7F" "c\xC2\x85" "d\te\nf");
    TEST_ASSERT_EQUAL_STRING("a b c d\te\nf", s.c_str());
    s.clear();
    // Code points from a decoder: lone surrogate, out of range
    HtmlEscape::appendCodePoint(s, 0xD800);
    HtmlEscape::appendCodePoint(s, 0x110000);
    HtmlEscape::appendCodePoint(s, 0x200F);
    HtmlEscape::appendCodePoint(s, '<');
    TEST_ASSERT_EQUAL_STRING((r + r + "[U+200F]&lt;").c_str(), s.c_str());
    // Random bytes: the output is always well-formed UTF-8 without markup
    uint32_t x = 12345;
    for (int round = 0; round < 3000; round++)
    {
        char in[24];
        for (size_t i = 0; i + 1 < sizeof(in); i++)
        {
            x = x * 1103515245u + 12345u;
            in[i] = (char)((x >> 16) | 1);
        }
        in[sizeof(in) - 1] = 0;
        std::string o;
        HtmlEscape::appendHtml(o, in);
        TEST_ASSERT_NULL(strpbrk(o.c_str(), "<>\"'"));
        const char *p = o.c_str();
        while (*p)
        {
            const char *q = p;
            const uint32_t cp = HtmlEscape::nextUtf8(p);
            TEST_ASSERT_FALSE_MESSAGE(cp == 0xFFFD && (unsigned char)*q != 0xEF, "malformed output");
            TEST_ASSERT_FALSE(HtmlEscape::bidiControl(cp));
        }
    }
}

static void test_writer(void)
{
    char b[32];
    HtmlOut o(b, sizeof(b));
    o.raw("<p>");
    o.text("a<b");
    o.time(Fx::T0 + 65);
    TEST_ASSERT_EQUAL_STRING("<p>a&lt;b2026-11-24 12:01:05", b);
    const size_t m = o.mark();
    o.text("this does not fit any more");
    TEST_ASSERT_TRUE(o.overflow());
    o.rollback(m);
    TEST_ASSERT_FALSE(o.overflow());
    TEST_ASSERT_EQUAL_STRING("<p>a&lt;b2026-11-24 12:01:05", b);
    HtmlOut z(b, sizeof(b));
    z.time(0);
    TEST_ASSERT_EQUAL_STRING("-", b);
}

static void test_hostile_inbound(void)
{
    Rig r;
    const char *texts[] = {
        "<script>alert(1)</script>",
        "\"'><img src=x onerror=alert(1)>",
        "pay to \xE2\x80\xAE" "1234\xE2\x80\xAC now \xE2\x81\xA7x",
        "&lt; already &amp; escaped",
    };
    std::vector<uint32_t> ids;
    uint32_t serial = 1;
    for (const char *t : texts)
    {
        ids.push_back(receive(r, "+420700000011", units(t), serial++));
    }
    // A lone high surrogate in UCS-2
    ids.push_back(receive(r, "+420700000011", {0x0041, 0xD800, 0x0042}, serial++));
    // An alphanumeric sender with markup characters (GSM-7 has < > " ' &)
    ids.push_back(receive(r, "<b>\"x'&", units("from an alphanumeric sender"), serial++, true));
    HtmlOut o(buf, sizeof(buf));
    UiInQuery q;
    TEST_ASSERT_TRUE(htmlInbox(*r.st, q, rec, o));
    assertInert(buf);
    TEST_ASSERT_NOT_NULL(strstr(buf, "&lt;script&gt;alert(1)&lt;/script&gt;"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "&quot;&#39;&gt;&lt;img src=x"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "[U+202E]1234[U+202C]"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "&amp;lt; already &amp;amp; escaped"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "A\xEF\xBF\xBD" "B"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "<bdi>&lt;b&gt;&quot;x&#39;&amp;</bdi>"));
    // Newest first
    const char *newest = strstr(buf, "i?id=6>");
    const char *oldest = strstr(buf, "i?id=1>");
    TEST_ASSERT_NOT_NULL(newest);
    TEST_ASSERT_NOT_NULL(oldest);
    TEST_ASSERT_TRUE(newest < oldest);
    TEST_ASSERT_NULL(strstr(buf, "Older"));
    // Every detail page
    for (uint32_t id : ids)
    {
        HtmlOut d(buf, sizeof(buf));
        TEST_ASSERT_TRUE(htmlInboxOne(*r.st, id, rec, d));
        assertInert(buf);
        TEST_ASSERT_NOT_NULL(strstr(buf, "Acknowledge"));
        TEST_ASSERT_NOT_NULL(strchr(buf, FORM_MARK)); // the form token's place
    }
    HtmlOut d(buf, sizeof(buf));
    TEST_ASSERT_TRUE(htmlInboxOne(*r.st, ids[5], rec, d));
    TEST_ASSERT_NOT_NULL(strstr(buf, "alphanumeric sender"));
    // Acknowledged: no form any more
    uint32_t changed = 0;
    TEST_ASSERT_TRUE(r.st->ack(&ids[0], 1, changed));
    HtmlOut a(buf, sizeof(buf));
    TEST_ASSERT_TRUE(htmlInboxOne(*r.st, ids[0], rec, a));
    TEST_ASSERT_NULL(strchr(buf, FORM_MARK));
    TEST_ASSERT_NOT_NULL(strstr(buf, "<span class=ok>yes</span>"));
    HtmlOut nf(buf, sizeof(buf));
    TEST_ASSERT_FALSE(htmlInboxOne(*r.st, 999, rec, nf));
}

static void test_inbox_paging(void)
{
    // Small segments: 130 messages over many segments; every id exactly
    // once, newest first, across the pages
    Rig r(2048);
    const uint32_t N = 130;
    for (uint32_t i = 1; i <= N; i++)
    {
        auto t = Fx::deliverGsm7("+420700000031", Fx::septetsOf("message number xx"), 0, 0, 0, i % 60);
        t[t.size() - 1] ^= (uint8_t)i;
        t[t.size() - 2] ^= (uint8_t)(i >> 8);
        TEST_ASSERT_EQUAL(MessageStore::InResult::Stored, r.st->storeInbound(t.data(), t.size(), 0, at(i)));
    }
    std::set<uint32_t> seen;
    uint32_t before = 0, last = UINT32_MAX;
    int pages = 0;
    for (;;)
    {
        HtmlOut o(buf, sizeof(buf));
        UiInQuery q;
        q.before = before;
        TEST_ASSERT_TRUE(htmlInbox(*r.st, q, rec, o));
        pages++;
        unsigned rows = 0;
        for (const char *p = strstr(buf, "i?id="); p; p = strstr(p + 1, "i?id="))
        {
            const uint32_t id = (uint32_t)strtoul(p + 5, nullptr, 10);
            TEST_ASSERT_TRUE(id < last); // strictly newest first
            last = id;
            TEST_ASSERT_TRUE(seen.insert(id).second);
            rows++;
            p = strchr(p, '<'); // the link text repeats the id
        }
        TEST_ASSERT_TRUE(rows <= UI_PAGE);
        const char *older = strstr(buf, "in?before=");
        if (!older)
        {
            break;
        }
        TEST_ASSERT_TRUE(rows > 0);
        before = (uint32_t)strtoul(older + 10, nullptr, 10);
        TEST_ASSERT_TRUE(pages < 20);
    }
    TEST_ASSERT_EQUAL_UINT32(N, seen.size());
    TEST_ASSERT_TRUE(pages >= 3);
    // A small buffer: a page still shows at least one row and advances
    static char small[1200];
    before = 0;
    seen.clear();
    for (int i = 0; i < 400; i++)
    {
        HtmlOut o(small, sizeof(small));
        UiInQuery q;
        q.before = before;
        htmlInbox(*r.st, q, rec, o);
        const char *p = strstr(small, "i?id=");
        if (!p)
        {
            break;
        }
        for (; p; p = strstr(p + 1, "i?id="))
        {
            TEST_ASSERT_TRUE(seen.insert((uint32_t)strtoul(p + 5, nullptr, 10)).second);
            p = strchr(p, '<');
        }
        const char *older = strstr(small, "in?before=");
        if (!older)
        {
            break;
        }
        before = (uint32_t)strtoul(older + 10, nullptr, 10);
    }
    TEST_ASSERT_EQUAL_UINT32(N, seen.size());
}

static void test_sent_pages(void)
{
    Rig r(2048);
    const char *hostileRef = "<script>x</script>\"'\xE2\x80\xAE";
    uint32_t first = send(r, "first <b>bold</b> & \xE2\x80\xAE" "evil", hostileRef, true, at(1));
    std::vector<uint32_t> ids{first};
    for (uint32_t i = 0; i < 74; i++)
    {
        char text[40];
        snprintf(text, sizeof(text), "message %u", (unsigned)i);
        ids.push_back(send(r, text, "r", false, at(2 + i), true, (uint8_t)(i % 4)));
    }
    // One queued (not sent), from the web interface
    const uint32_t queued = send(r, "still queued", "web-1", false, at(100), false, WEB_KEY_ID);
    std::set<uint32_t> seen;
    std::string cursor;
    uint32_t last = UINT32_MAX;
    int pages = 0;
    for (;;)
    {
        HtmlOut o(buf, sizeof(buf));
        UiOutQuery q;
        if (!cursor.empty())
        {
            TEST_ASSERT_TRUE(Api::decodeCursor(0, cursor.c_str(), q.cursorSeg, q.cursorOrd));
        }
        TEST_ASSERT_TRUE(htmlSent(*r.st, q, at(200), rec, o));
        assertInert(buf);
        pages++;
        if (cursor.empty())
        {
            // The queue on the first page only
            char link[32];
            snprintf(link, sizeof(link), "o?id=%u>", (unsigned)queued);
            TEST_ASSERT_NOT_NULL(strstr(buf, "<h2>Queue</h2>"));
            TEST_ASSERT_NOT_NULL(strstr(buf, link));
        }
        else
        {
            TEST_ASSERT_NULL(strstr(buf, "<h2>Queue</h2>"));
        }
        const char *log = strstr(buf, "<h2>Sent log</h2>");
        TEST_ASSERT_NOT_NULL(log);
        for (const char *p = strstr(log, "o?id="); p; p = strstr(p + 1, "o?id="))
        {
            const uint32_t id = (uint32_t)strtoul(p + 5, nullptr, 10);
            TEST_ASSERT_TRUE(id < last);
            last = id;
            TEST_ASSERT_TRUE(seen.insert(id).second);
            p = strchr(p, '<');
        }
        const char *older = strstr(buf, "out?c=");
        if (!older)
        {
            break;
        }
        cursor.assign(older + 6, Api::CURSOR_LEN);
        TEST_ASSERT_TRUE(pages < 10);
    }
    TEST_ASSERT_EQUAL_UINT32(ids.size(), seen.size());
    TEST_ASSERT_TRUE(pages >= 2);
    // The hostile ref, escaped, on the last page (the oldest message)
    // and in the detail
    HtmlOut d(buf, sizeof(buf));
    TEST_ASSERT_TRUE(htmlSms(*r.st, first, at(200), rec, d));
    assertInert(buf);
    TEST_ASSERT_NOT_NULL(strstr(buf, "<bdi>&lt;script&gt;x&lt;/script&gt;&quot;&#39;[U+202E]</bdi>"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "first &lt;b&gt;bold&lt;/b&gt; &amp; [U+202E]evil"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "<td>awaiting") ? strstr(buf, "<td>awaiting") : strstr(buf, "<td>dropped"));
    TEST_ASSERT_NULL(strchr(buf, FORM_MARK)); // archived: nothing to cancel
    // The queued one: cancel form, key "web"
    HtmlOut qd(buf, sizeof(buf));
    TEST_ASSERT_TRUE(htmlSms(*r.st, queued, at(200), rec, qd));
    TEST_ASSERT_NOT_NULL(strchr(buf, FORM_MARK));
    TEST_ASSERT_NOT_NULL(strstr(buf, "Cancel the parts not sent yet"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "<tr><td>Key<td>web"));
    TEST_ASSERT_NOT_NULL(strstr(buf, "(in the queue)"));
    HtmlOut nf(buf, sizeof(buf));
    TEST_ASSERT_FALSE(htmlSms(*r.st, 99999, at(200), rec, nf));
    // The cursor at the start of the oldest segment: nothing older
    HtmlOut e(buf, sizeof(buf));
    UiOutQuery q;
    q.cursorSeg = r.st->segments().oldest(Stream::Out)->seg;
    q.cursorOrd = 0;
    TEST_ASSERT_TRUE(htmlSent(*r.st, q, at(200), rec, e));
    TEST_ASSERT_NOT_NULL(strstr(buf, "No messages"));
}

static void test_long_text_cut(void)
{
    // A 10-part UCS-2 message of '<' (the worst escape ratio): the detail
    // page cuts the text with a note and still fits the 8 kB buffer
    Rig r;
    const uint8_t ref = 7;
    for (uint8_t p = 1; p <= 10; p++)
    {
        std::vector<uint16_t> u(67, (uint16_t)'<');
        const auto t = Fx::deliverUcs2("+420700000021", u, ref, p, 10);
        r.st->storeInbound(t.data(), t.size(), 0, at(p));
    }
    HtmlOut o(buf, sizeof(buf));
    TEST_ASSERT_TRUE(htmlInboxOne(*r.st, 1, rec, o));
    TEST_ASSERT_FALSE(o.overflow());
    TEST_ASSERT_NOT_NULL(strstr(buf, "Back to the received messages"));
    assertInert(buf);
    // 670 x "&lt;" = 2,680 B fits whole
    TEST_ASSERT_NULL(strstr(buf, "longer than this page"));
    // In a 2 kB buffer it is cut, with the note
    static char small[2048];
    HtmlOut s(small, sizeof(small));
    TEST_ASSERT_TRUE(htmlInboxOne(*r.st, 1, rec, s));
    TEST_ASSERT_NOT_NULL(strstr(small, "longer than this page"));
    TEST_ASSERT_NOT_NULL(strstr(small, "Back to the received messages"));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_escape_core);
    RUN_TEST(test_writer);
    RUN_TEST(test_hostile_inbound);
    RUN_TEST(test_inbox_paging);
    RUN_TEST(test_sent_pages);
    RUN_TEST(test_long_text_cut);
    return UNITY_END();
}
