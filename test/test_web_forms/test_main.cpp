/**
 * Native unit tests of the admin interface's form helpers
 * (src/Web/WebForms.h): the form token comparison, the Origin check, the
 * Send test SMS form (checks and the API body it becomes, parsed back by
 * the API's own strict parser and request validation), the API reply
 * fields of the result page, the log page's filter.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <string>

#include "../../src/Api/Requests.h"
#include "../../src/Web/RateGate.h"
#include "../../src/Web/WebForms.h"

void setUp(void) {}
void tearDown(void) {}

static const char *TOKEN = "0123456789abcdef0123456789abcdef";

static void test_token(void)
{
    TEST_ASSERT_TRUE(WebForms::tokenMatches(TOKEN, TOKEN));
    TEST_ASSERT_FALSE(WebForms::tokenMatches("0123456789abcdef0123456789abcdee", TOKEN));
    TEST_ASSERT_FALSE(WebForms::tokenMatches("0123456789abcdef0123456789abcde", TOKEN)); // shorter
    TEST_ASSERT_FALSE(WebForms::tokenMatches("0123456789abcdef0123456789abcdef0", TOKEN)); // longer
    TEST_ASSERT_FALSE(WebForms::tokenMatches("", TOKEN));
    TEST_ASSERT_FALSE(WebForms::tokenMatches(nullptr, TOKEN));
    TEST_ASSERT_FALSE(WebForms::tokenMatches("", ""));       // no session token: never
    TEST_ASSERT_FALSE(WebForms::tokenMatches(TOKEN, nullptr));
}

static void test_origin(void)
{
    TEST_ASSERT_TRUE(WebForms::originAllowed(nullptr, "192.0.2.10"));
    TEST_ASSERT_TRUE(WebForms::originAllowed("", "192.0.2.10"));
    TEST_ASSERT_TRUE(WebForms::originAllowed("null", "192.0.2.10"));
    TEST_ASSERT_TRUE(WebForms::originAllowed("http://192.0.2.10", "192.0.2.10"));
    TEST_ASSERT_TRUE(WebForms::originAllowed("https://GW.lan:8443", "gw.lan:8443")); // a TLS proxy
    TEST_ASSERT_FALSE(WebForms::originAllowed("http://evil.example", "192.0.2.10"));
    TEST_ASSERT_FALSE(WebForms::originAllowed("http://192.0.2.10.evil.example", "192.0.2.10"));
    TEST_ASSERT_FALSE(WebForms::originAllowed("http://192.0.2.1", "192.0.2.10"));
    TEST_ASSERT_FALSE(WebForms::originAllowed("http://192.0.2.10:81", "192.0.2.10"));
    TEST_ASSERT_FALSE(WebForms::originAllowed("192.0.2.10", "192.0.2.10")); // no scheme
    TEST_ASSERT_FALSE(WebForms::originAllowed("http://x", ""));
}

static WebForms::SendForm form(const char *to, const char *text)
{
    WebForms::SendForm f;
    f.to = to;
    f.text = text;
    f.nonce = "00112233445566ff";
    return f;
}

static void test_send_form(void)
{
    WebForms::SendForm f = form("+420 700 000 001", "Hello");
    TEST_ASSERT_NULL(WebForms::checkSend(f));
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(form("", "x")));
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(form("+4207000000011234567890", "x")));
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(form("+420700000001", "")));
    std::string big(3001, 'a');
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(form("+420700000001", big.c_str())));
    WebForms::SendForm e = form("+420700000001", "x");
    e.encoding = "latin1";
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(e));
    e.encoding = "ucs2";
    TEST_ASSERT_NULL(WebForms::checkSend(e));
    e.nonce = "short";
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(e));
    e.nonce = "00112233445566FG";
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(e));
}

// The body goes through the API's own parser and validation unchanged
static void test_send_body(void)
{
    WebForms::SendForm f = form("+420 700 000 001", "Quote \" back\\slash\nnew line <b> \xC5\xBE\xF0\x9F\x98\x80");
    f.report = true;
    f.encoding = "ucs2";
    std::string body;
    WebForms::appendSendBody(body, f);
    TEST_ASSERT_EQUAL_STRING("{\"to\":\"+420700000001\",\"text\":\"Quote \\\" back\\\\slash\\u000anew line <b> "
                             "\xC5\xBE\xF0\x9F\x98\x80\",\"encoding\":\"ucs2\",\"report\":true,\"ref\":\"web\"}",
                             body.c_str());
    static Api::JNode nodes[96];
    std::string copy = body;
    Api::JsonDoc doc(nodes, 96);
    TEST_ASSERT_EQUAL(Api::JErr::None, doc.parse(&copy[0], copy.size()));
    Api::SmsRequest r;
    Api::Problem p;
    TEST_ASSERT_TRUE_MESSAGE(Api::parseSms(doc, r, p), p.message);
    TEST_ASSERT_EQUAL_STRING("+420700000001", r.to);
    TEST_ASSERT_TRUE(r.report);
    TEST_ASSERT_EQUAL(PduSubmit::Encoding::Ucs2, r.encoding);
    TEST_ASSERT_EQUAL_STRING("Quote \" back\\slash\nnew line <b> \xC5\xBE\xF0\x9F\x98\x80", r.text);
    // Invalid UTF-8 from a form reaches the API's parser, which refuses it
    WebForms::SendForm bad = form("+420700000001", "bad \xC0\xAF");
    std::string b2;
    WebForms::appendSendBody(b2, bad);
    Api::JsonDoc d2(nodes, 96);
    TEST_ASSERT_NOT_EQUAL(Api::JErr::None, d2.parse(&b2[0], b2.size()));
}

static void test_reply(void)
{
    const char *ok = "{\"id\":5123,\"status\":\"queued\",\"parts\":2,\"encoding\":\"gsm7\"}";
    TEST_ASSERT_EQUAL_UINT32(5123, WebForms::replyNumber(ok, "id"));
    TEST_ASSERT_EQUAL_UINT32(2, WebForms::replyNumber(ok, "parts"));
    TEST_ASSERT_EQUAL_UINT32(0, WebForms::replyNumber(ok, "missing"));
    char s[64];
    WebForms::replyString(ok, "encoding", s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("gsm7", s);
    const char *err = "{\"error\":{\"code\":\"number_not_allowed\",\"message\":\"the \\\"prefix\\\" \\u00e1 is not "
                      "allowed\"}}";
    WebForms::replyString(err, "code", s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("number_not_allowed", s);
    WebForms::replyString(err, "message", s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("the \"prefix\"  is not allowed", s);
    char tiny[5];
    WebForms::replyString(err, "message", tiny, sizeof(tiny));
    TEST_ASSERT_EQUAL_STRING("the ", tiny);
    WebForms::replyString(nullptr, "x", s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("", s);
}

static void test_logs(void)
{
    TEST_ASSERT_EQUAL(0, WebForms::logLevel("error"));
    TEST_ASSERT_EQUAL(1, WebForms::logLevel("warning"));
    TEST_ASSERT_EQUAL(4, WebForms::logLevel("verbose"));
    TEST_ASSERT_EQUAL(4, WebForms::logLevel("<script>"));
    TEST_ASSERT_EQUAL(4, WebForms::logLevel(nullptr));
    TEST_ASSERT_EQUAL(0, WebForms::refreshSeconds(""));
    TEST_ASSERT_EQUAL(0, WebForms::refreshSeconds("abc"));
    TEST_ASSERT_EQUAL(5, WebForms::refreshSeconds("1"));
    TEST_ASSERT_EQUAL(10, WebForms::refreshSeconds("10"));
    TEST_ASSERT_EQUAL(300, WebForms::refreshSeconds("100000"));
    TEST_ASSERT_EQUAL(0, WebForms::refreshSeconds("10x"));
}

static void test_marks(void)
{
    const std::string page = std::string("<form>") + WebForms::FIELD_MARK + "<button></form><a href='/f?ft=" +
                             WebForms::TOKEN_MARK + "'>";
    const std::string want = std::string("<form><input type=hidden name=ft value=") + TOKEN +
                             "><button></form><a href='/f?ft=" + TOKEN + "'>";
    // Every piece size: the same output
    for (size_t cap = 1; cap < 80; cap++)
    {
        WebForms::MarkFiller f(TOKEN);
        std::string out;
        size_t pos = 0;
        uint8_t b[80];
        for (int guard = 0; guard < 1000; guard++)
        {
            const size_t n = f.fill(b, cap, page.data(), page.size(), pos);
            if (!n)
            {
                break;
            }
            TEST_ASSERT_TRUE(n <= cap);
            out.append((const char *)b, n);
        }
        TEST_ASSERT_EQUAL_STRING(want.c_str(), out.c_str());
    }
}

// only a nonce of the page's own form (16 lower-case hex) is
// ever echoed; the body goes into a fixed block; CR LF is one line break
static void test_nonce_and_body_block(void)
{
    TEST_ASSERT_TRUE(WebForms::validNonce("00112233445566ff"));
    for (const char *bad : {"00112233445566FF", "x><b>injected</b", "'onmouseover=x'", "0011223344556677a",
                            "001122334455667", "", "0011223344556 6f"})
    {
        TEST_ASSERT_FALSE_MESSAGE(WebForms::validNonce(bad), bad);
    }
    TEST_ASSERT_FALSE(WebForms::validNonce(nullptr));
    WebForms::SendForm f = form("+420700000001", "x><b>injected</b");
    f.nonce = "x><b>injected</b"; // 16 characters, not hex
    TEST_ASSERT_NOT_NULL(WebForms::checkSend(f));
    // CR LF -> LF, a lone CR kept, across the 63-byte pieces
    std::string text(100, 'a');
    text += "\r\nb\rc\r\n";
    WebForms::SendForm g = form("+420700000001", text.c_str());
    char block[4097];
    WebForms::BufSink b(block, sizeof(block));
    WebForms::appendSendBody(b, g);
    TEST_ASSERT_FALSE(b.overflow());
    TEST_ASSERT_EQUAL(b.n, strlen(block));
    TEST_ASSERT_NOT_NULL(strstr(block, (std::string(100, 'a') + "\\u000ab\\u000dc\\u000a\"").c_str()));
    // A body that does not fit the block: overflow, never past it
    std::string big(3000, '"'); // 2 bytes each in JSON
    WebForms::SendForm h = form("+420700000001", big.c_str());
    char small[4097];
    small[4096] = 'Z';
    WebForms::BufSink s2(small, 4096);
    WebForms::appendSendBody(s2, h);
    TEST_ASSERT_TRUE(s2.overflow());
    TEST_ASSERT_EQUAL(4095, s2.n);
    TEST_ASSERT_EQUAL('Z', small[4096]);
    // The echo's length for the admission: exactly what appendHtml writes
    for (const char *t : {"", "plain", "&&&<<<\"'", "\xC5\xBE\xE2\x80\xAE\xFF"})
    {
        std::string o;
        HtmlEscape::appendHtml(o, t);
        TEST_ASSERT_EQUAL(o.size(), HtmlEscape::escapedLength(t));
    }
    TEST_ASSERT_EQUAL(15000, HtmlEscape::escapedLength(std::string(3000, '&').c_str()));
}

// the accept rate gate
static void test_rate_gate(void)
{
    RateGate g;
    const uint32_t A = 0x0A000001, B = 0x0A000002;
    uint32_t t = 1000;
    // One address: its burst, then its rate
    unsigned okA = 0;
    for (int i = 0; i < 100; i++)
    {
        okA += g.allow(A, t);
    }
    TEST_ASSERT_EQUAL(RateGate::PER_IP_BURST, okA);
    TEST_ASSERT_EQUAL(100 - RateGate::PER_IP_BURST, g.refusedIp.load());
    // Another address still gets in (the global budget is not used up by A)
    TEST_ASSERT_TRUE(g.allow(B, t));
    // A over 10 s at full speed: about PER_IP_RATE per second
    okA = 0;
    for (uint32_t ms = 1; ms <= 10000; ms++)
    {
        okA += g.allow(A, t + ms);
    }
    TEST_ASSERT_TRUE(okA >= 10 * RateGate::PER_IP_RATE - 2 && okA <= 10 * RateGate::PER_IP_RATE + 2);
    // Many addresses: the global rate holds (the per-address slots rotate)
    RateGate h;
    unsigned all = 0;
    for (uint32_t ms = 0; ms < 10000; ms++)
    {
        all += h.allow(0x0A000100 + ms % 50, 5000 + ms);
    }
    TEST_ASSERT_TRUE(all <= RateGate::BURST + 10 * RateGate::RATE + 2);
    TEST_ASSERT_TRUE(all >= 10 * RateGate::RATE - 2);
    // A quiet second refills; millis() wrapping does not break it
    RateGate w;
    for (int i = 0; i < 200; i++)
    {
        w.allow(A, 0xFFFFF000u);
    }
    TEST_ASSERT_FALSE(w.allow(A, 0xFFFFF000u));
    TEST_ASSERT_TRUE(w.allow(A, 0xFFFFF000u + 2000)); // across the wrap
}

// M7: a fresh device's gate - the password first, an unmounted storage's
// format before it; with a password the gate is open (login decides)
static void test_fresh_gate(void)
{
    using WebForms::freshDeviceAllows;
    // A password is set: everything passes this gate
    TEST_ASSERT_TRUE(freshDeviceAllows("/system", false, true, true));
    TEST_ASSERT_TRUE(freshDeviceAllows("/system/format", true, true, false));
    // No password, storage mounted: only the password page and logout
    TEST_ASSERT_TRUE(freshDeviceAllows("/password", false, false, true));
    TEST_ASSERT_TRUE(freshDeviceAllows("/password", true, false, true));
    TEST_ASSERT_TRUE(freshDeviceAllows("/logout", true, false, true));
    TEST_ASSERT_FALSE(freshDeviceAllows("/", false, false, true));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system", false, false, true));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system/format", true, false, true));
    // No password, storage not mounted: the format POST too, nothing else
    TEST_ASSERT_TRUE(freshDeviceAllows("/system/format", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system/format", false, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system", false, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system/timezone", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/keys", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system/format/", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows("/system/formatx", true, false, false));
    TEST_ASSERT_FALSE(freshDeviceAllows(nullptr, true, false, false));
    TEST_ASSERT_TRUE(freshDeviceAllows("/password", false, false, false));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_fresh_gate);
    RUN_TEST(test_token);
    RUN_TEST(test_origin);
    RUN_TEST(test_send_form);
    RUN_TEST(test_send_body);
    RUN_TEST(test_reply);
    RUN_TEST(test_logs);
    RUN_TEST(test_marks);
    RUN_TEST(test_nonce_and_body_block);
    RUN_TEST(test_rate_gate);
    return UNITY_END();
}
