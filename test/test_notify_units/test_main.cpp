/**
 * Native tests of the small notification units: HMAC-SHA256 against the
 * RFC 4231 vectors (also streamed in pieces, as the webhook signs
 * ts "." body), the retry backoff and the 24 h give-up, the hourly mail
 * limit, the settings validation (URL parsing, https refused, header /
 * command injection refused in every field that reaches a protocol line)
 * and the settings file round trip.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <string>

#include "../../src/Notify/Backoff.h"
#include "../../src/Notify/Config.h"
#include "../../src/Notify/Events.h"
#include "../../src/Notify/Hmac.h"

using namespace Notify;

void setUp(void) {}
void tearDown(void) {}

static std::string hmacHex(const std::string &key, const std::string &data)
{
    HmacSha256 h((const uint8_t *)key.data(), key.size());
    h.update(data.data(), data.size());
    char out[65];
    TEST_ASSERT_TRUE(h.finishHex(out));
    return out;
}

static void test_hmac_rfc4231(void)
{
    struct V
    {
        std::string key, data, mac;
    } v[] = {
        {std::string(20, '\x0b'), "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
        {"Jefe", "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
        {std::string(20, '\xaa'), std::string(50, '\xdd'),
         "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
        {std::string("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"
                     "\x18\x19"),
         std::string(50, '\xcd'), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
        {std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First",
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
        {std::string(131, '\xaa'),
         "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be "
         "hashed before being used by the HMAC algorithm.",
         "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
    };
    for (const V &x : v)
    {
        TEST_ASSERT_EQUAL_STRING(x.mac.c_str(), hmacHex(x.key, x.data).c_str());
    }
    // Test case 5: truncated to 128 bits
    TEST_ASSERT_EQUAL_STRING("a3b6167473100ee06e0c796c2955552b",
                             hmacHex(std::string(20, '\x0c'), "Test With Truncation").substr(0, 32).c_str());
}

static void test_hmac_streamed_like_the_webhook(void)
{
    // ts "." body in three updates = one update of the joined text
    const std::string key = "whsec_0123456789abcdef";
    const std::string ts = "1764064800", body = "{\"events\":[]}";
    HmacSha256 h((const uint8_t *)key.data(), key.size());
    h.update(ts.c_str());
    h.update(".");
    h.update(body.data(), body.size());
    char a[65];
    TEST_ASSERT_TRUE(h.finishHex(a));
    TEST_ASSERT_EQUAL_STRING(hmacHex(key, ts + "." + body).c_str(), a);
    // python3 -c 'import hmac,hashlib;print(hmac.new(b"whsec_0123456789abcdef",
    //   b"1764064800.{\"events\":[]}",hashlib.sha256).hexdigest())'
    TEST_ASSERT_EQUAL_STRING("990baeda459a425b424cb2efe80663c09734225e55ed5b220720c0fec9b5dbd2", a);
}

static void test_backoff(void)
{
    Backoff b;
    TEST_ASSERT_TRUE(b.due(0));
    TEST_ASSERT_EQUAL(10, b.fail(100));
    TEST_ASSERT_FALSE(b.due(105));
    TEST_ASSERT_TRUE(b.due(110));
    TEST_ASSERT_EQUAL(5, b.waitS(105));
    TEST_ASSERT_EQUAL(20, b.fail(110));
    TEST_ASSERT_EQUAL(40, b.fail(130));
    uint32_t t = 170, d = 0;
    for (int i = 0; i < 20; i++)
    {
        d = b.fail(t);
        t += d;
    }
    TEST_ASSERT_EQUAL(Backoff::CAP_S, d); // capped at 15 min
    TEST_ASSERT_FALSE(b.expired(100 + Backoff::GIVE_UP_S - 1));
    TEST_ASSERT_TRUE(b.expired(100 + Backoff::GIVE_UP_S)); // 24 h after the first failure
    b.reset();
    TEST_ASSERT_TRUE(b.due(0));
    TEST_ASSERT_FALSE(b.expired(1000000));
    TEST_ASSERT_EQUAL(10, b.fail(1000000)); // starts again
    // uptime wrap: due() compares with a signed difference
    Backoff w;
    w.fail(0xFFFFFFF0u);
    TEST_ASSERT_FALSE(w.due(0xFFFFFFF5u));
    TEST_ASSERT_TRUE(w.due(0x0000000Au));
}

static void test_hourly_limit(void)
{
    HourlyLimit l(3);
    for (int i = 0; i < 3; i++)
    {
        TEST_ASSERT_TRUE(l.allows(100 + i));
        l.count(100 + i);
    }
    TEST_ASSERT_FALSE(l.allows(200));
    TEST_ASSERT_EQUAL(3, l.used(200));
    TEST_ASSERT_EQUAL(3500, l.resetInS(200));
    TEST_ASSERT_FALSE(l.allows(3699));
    TEST_ASSERT_TRUE(l.allows(3700)); // the window is over
    TEST_ASSERT_EQUAL(0, l.used(3700));
    HourlyLimit none(0);
    for (int i = 0; i < 1000; i++)
    {
        TEST_ASSERT_TRUE(none.allows(i));
        none.count(i);
    }
}

static void test_url_parsing(void)
{
    HttpUrl u;
    TEST_ASSERT_NULL(parseUrl("http://hooks.example.com/sms?x=1&y=2", u));
    TEST_ASSERT_EQUAL_STRING("hooks.example.com", u.host);
    TEST_ASSERT_EQUAL(80, u.port);
    TEST_ASSERT_EQUAL_STRING("/sms?x=1&y=2", u.path);
    TEST_ASSERT_NULL(parseUrl("http://192.168.1.10:8080", u));
    TEST_ASSERT_EQUAL_STRING("192.168.1.10", u.host);
    TEST_ASSERT_EQUAL(8080, u.port);
    TEST_ASSERT_EQUAL_STRING("/", u.path);
    TEST_ASSERT_NULL(parseUrl("http://h?q", u));
    TEST_ASSERT_EQUAL_STRING("/?q", u.path);
    TEST_ASSERT_FALSE(u.tls);
    // https (TLS evaluation): port 443 unless given
    TEST_ASSERT_NULL(parseUrl("https://hooks.example.com/x", u));
    TEST_ASSERT_TRUE(u.tls);
    TEST_ASSERT_EQUAL(443, u.port);
    TEST_ASSERT_EQUAL_STRING("hooks.example.com", u.host);
    TEST_ASSERT_EQUAL_STRING("/x", u.path);
    TEST_ASSERT_NULL(parseUrl("https://10.0.0.5:8443", u));
    TEST_ASSERT_TRUE(u.tls);
    TEST_ASSERT_EQUAL(8443, u.port);
    TEST_ASSERT_EQUAL_STRING("/", u.path);
    TEST_ASSERT_NULL(parseUrl("http://h:443/", u));
    TEST_ASSERT_FALSE(u.tls); // the scheme decides, not the port
    TEST_ASSERT_EQUAL(443, u.port);
    TEST_ASSERT_NOT_NULL(parseUrl("HTTPS://hooks.example.com/x", u)); // schemes in lower case only
    TEST_ASSERT_NOT_NULL(parseUrl("https:/hooks.example.com/x", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://user@h/", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://h:0/", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://h:99999/", u));
    const char *bad[] = {"",
                         "ftp://x/",
                         "http://",
                         "http:///path",
                         "http://user:pw@host/",
                         "http://[::1]/",
                         "http://host:0/",
                         "http://host:65536/",
                         "http://host:/",
                         "http://host:8a/",
                         "http://ho st/",
                         "http://host/a b",
                         "http://host/a\r\nX-Injected: 1",
                         "http://host/\x7f",
                         "http://host/#frag",
                         "http://-host/",
                         "http://host-.example/",
                         "http://a..b/",
                         "http://host_name/"};
    for (const char *b : bad)
    {
        TEST_ASSERT_NOT_NULL_MESSAGE(parseUrl(b, u), b);
    }
    std::string longUrl = "http://h/" + std::string(160, 'a');
    TEST_ASSERT_NOT_NULL(parseUrl(longUrl.c_str(), u));
}

static void test_address_and_host_validation(void)
{
    TEST_ASSERT_TRUE(validAddress("alerts@example.com"));
    TEST_ASSERT_TRUE(validAddress("first.last+sms@mail.example.co.uk"));
    TEST_ASSERT_TRUE(validAddress("ops@10.0.0.5"));
    const char *bad[] = {"", "plain", "@example.com", "a@", "a@@b", "a b@example.com", "a@exa mple.com",
                         "<a@example.com>", "a@example.com\r\nBcc: x@y", "Name <a@b.c>", "a,b@c", ".a@b.c",
                         "a.@b.c", "a..b@c.d", "a\"@b.c"};
    for (const char *b : bad)
    {
        TEST_ASSERT_FALSE_MESSAGE(validAddress(b), b);
    }
    TEST_ASSERT_TRUE(validHost("relay.internal"));
    TEST_ASSERT_TRUE(validHost("10.0.0.25"));
    TEST_ASSERT_FALSE(validHost("relay internal"));
    TEST_ASSERT_FALSE(validHost("relay\r\n"));
    uint8_t ip[4];
    TEST_ASSERT_TRUE(parseIpv4("10.0.0.25", ip));
    TEST_ASSERT_EQUAL(25, ip[3]);
    TEST_ASSERT_FALSE(parseIpv4("10.0.0", ip));
    TEST_ASSERT_FALSE(parseIpv4("10.0.0.256", ip));
    TEST_ASSERT_FALSE(parseIpv4("10.0.0.1.", ip));
    TEST_ASSERT_FALSE(parseIpv4("relay", ip));
}

static Config validConfig()
{
    Config c;
    c.whEnabled = true;
    strcpy(c.url, "http://10.0.0.5:8080/hook");
    strcpy(c.secret, "0123456789abcdef0123");
    c.smtpEnabled = true;
    strcpy(c.host, "10.0.0.25");
    c.port = 587;
    strcpy(c.ehlo, "sms-gw.example.com");
    strcpy(c.from, "sms-gw@example.com");
    strcpy(c.rcpt[0], "ops@example.com");
    strcpy(c.rcpt[3], "it@example.com");
    strcpy(c.user, "smsgw");
    strcpy(c.pass, "pass word!");
    strcpy(c.subject, "SMS {from}: \xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88 \xf0\x9f\x98\x80");
    return c;
}

static void test_config_validation_and_injection(void)
{
    Config c = validConfig();
    TEST_ASSERT_NULL(checkConfig(c));
    TEST_ASSERT_NULL(checkConfig(Config())); // the defaults (both off)
    struct Case
    {
        const char *what;
        void (*change)(Config &);
    } cases[] = {
        {"ftp", [](Config &x) { strcpy(x.url, "ftp://10.0.0.5/hook"); }},
        {"short secret", [](Config &x) { strcpy(x.secret, "short"); }},
        {"secret space", [](Config &x) { strcpy(x.secret, "0123456789 abcdef"); }},
        {"host CRLF", [](Config &x) { strcpy(x.host, "relay\r\nRSET"); }},
        {"ehlo CRLF", [](Config &x) { strcpy(x.ehlo, "gw\r\nMAIL FROM:<x@y>"); }},
        {"from CRLF", [](Config &x) { strcpy(x.from, "a@b.c\r\nBcc: z@y.x"); }},
        {"rcpt CRLF", [](Config &x) { strcpy(x.rcpt[1], "a@b.c>\r\nRCPT TO:<evil@x.y"); }},
        {"user CRLF", [](Config &x) { strcpy(x.user, "u\r\nQUIT"); }},
        {"pass LF", [](Config &x) { strcpy(x.pass, "p\nQUIT"); }},
        {"pass NUL-less control", [](Config &x) { strcpy(x.pass, "p\x01"); }},
        {"subject CRLF", [](Config &x) { strcpy(x.subject, "Hi\r\nBcc: evil@x.y"); }},
        {"subject bad UTF-8", [](Config &x) { strcpy(x.subject, "\xc3\x28"); }},
        {"subject overlong", [](Config &x) { strcpy(x.subject, "\xc0\xaf"); }},
        {"subject C1", [](Config &x) { strcpy(x.subject, "\xc2\x85"); }},
        {"heartbeat", [](Config &x) { x.heartbeatMin = 1441; }},
        {"rate", [](Config &x) { x.ratePerHour = 1001; }},
        {"events", [](Config &x) { x.whEvents = 0x80; }},
        {"no recipient", [](Config &x) { memset(x.rcpt, 0, sizeof(x.rcpt)); }},
        {"no port", [](Config &x) { x.port = 0; }},
    };
    for (const Case &k : cases)
    {
        Config x = validConfig();
        k.change(x);
        TEST_ASSERT_NOT_NULL_MESSAGE(checkConfig(x), k.what);
    }
    // A disabled channel may stay incomplete
    Config off;
    strcpy(off.host, "relay");
    TEST_ASSERT_NULL(checkConfig(off));
}

static void test_recipient_list(void)
{
    char r[RCPT_MAX][ADDR_MAX + 1];
    TEST_ASSERT_TRUE(parseRecipients(" a@b.c, d@e.f;g@h.i ", r));
    TEST_ASSERT_EQUAL_STRING("a@b.c", r[0]);
    TEST_ASSERT_EQUAL_STRING("d@e.f", r[1]);
    TEST_ASSERT_EQUAL_STRING("g@h.i", r[2]);
    TEST_ASSERT_EQUAL_STRING("", r[3]);
    TEST_ASSERT_FALSE(parseRecipients("a@b.c,b@b.c,c@b.c,d@b.c,e@b.c", r));
    TEST_ASSERT_TRUE(parseRecipients("", r));
    TEST_ASSERT_EQUAL_STRING("", r[0]);
}

static void test_config_file_round_trip(void)
{
    const Config c = validConfig();
    uint8_t b[CONFIG_BYTES];
    const size_t n = encodeConfig(c, b, sizeof(b));
    TEST_ASSERT_TRUE(n > 0);
    Config d;
    TEST_ASSERT_TRUE(decodeConfig(b, n, d));
    TEST_ASSERT_EQUAL_STRING(c.url, d.url);
    TEST_ASSERT_EQUAL_STRING(c.secret, d.secret);
    TEST_ASSERT_EQUAL_STRING(c.pass, d.pass);
    TEST_ASSERT_EQUAL_STRING(c.rcpt[3], d.rcpt[3]);
    TEST_ASSERT_EQUAL_STRING(c.subject, d.subject);
    TEST_ASSERT_EQUAL(587, d.port);
    TEST_ASSERT_TRUE(d.whEnabled && d.smtpEnabled && d.includeText && d.fullNumber);
    // Every single bit flip is refused (CRC), and a truncated file
    for (size_t i = 0; i < n * 8; i += 7)
    {
        uint8_t x[CONFIG_BYTES];
        memcpy(x, b, n);
        x[i / 8] ^= (uint8_t)(1 << (i % 8));
        Config e;
        TEST_ASSERT_FALSE(decodeConfig(x, n, e));
    }
    Config e;
    TEST_ASSERT_FALSE(decodeConfig(b, n - 1, e));
    // A file whose content does not validate is refused too
    Config bad = validConfig();
    strcpy(bad.url, "ftp://x/");
    TEST_ASSERT_FALSE(decodeConfig(b, encodeConfig(bad, b, sizeof(b)), e));
}

static void test_event_names_and_classes(void)
{
    TEST_ASSERT_EQUAL_STRING("sms.received", evName(Ev::SmsReceived));
    TEST_ASSERT_EQUAL_STRING("storage.modem_full", evName(Ev::StorageModemFull));
    TEST_ASSERT_EQUAL(F_RECEIVED, evClass(Ev::SmsReceived));
    TEST_ASSERT_EQUAL(F_STATUS, evClass(Ev::SmsStatus));
    for (uint8_t t = 3; t <= EV_QUEUED_MAX; t++)
    {
        TEST_ASSERT_EQUAL(F_SYSTEM, evClass((Ev)t));
    }
    TEST_ASSERT_EQUAL(0, evClass(Ev::Heartbeat));
}


// --- 0.7.0: TLS settings, headers, the version 2 file ------------------------------------------

// A version 1 file (0.5.0 / 0.6.0) as encodeConfig wrote it then
static size_t encodeV1(const Config &c, uint8_t *out, size_t cap)
{
    Store::Put p(out, cap);
    p.u32(CONFIG_MAGIC);
    p.u16(1);
    p.u16(0);
    const size_t bodyAt = p.size();
    p.u8((uint8_t)((c.whEnabled ? 1 : 0) | (c.smtpEnabled ? 2 : 0) | (c.includeText ? 4 : 0) |
                   (c.fullNumber ? 8 : 0)));
    detail::putStr(p, c.url, URL_MAX);
    detail::putStr(p, c.secret, SECRET_MAX);
    p.u8(c.whEvents);
    p.u16(c.heartbeatMin);
    detail::putStr(p, c.host, HOST_MAX);
    p.u16(c.port);
    detail::putStr(p, c.ehlo, HOST_MAX);
    detail::putStr(p, c.from, ADDR_MAX);
    for (const auto &r : c.rcpt)
    {
        detail::putStr(p, r, ADDR_MAX);
    }
    detail::putStr(p, c.user, USER_MAX);
    detail::putStr(p, c.pass, PASS_MAX);
    p.u8(c.smtpEvents);
    detail::putStr(p, c.subject, SUBJECT_MAX);
    p.u16(c.ratePerHour);
    const size_t bodyLen = p.size() - bodyAt;
    Store::putLe16(out + 6, (uint16_t)bodyLen);
    p.u32(Store::crc32(out, p.size()));
    return p.ok() ? p.size() : 0;
}

static void test_v1_migration(void)
{
    Config v1 = validConfig();
    v1.port = 25;
    uint8_t b[CONFIG_BYTES];
    const size_t n = encodeV1(v1, b, sizeof(b));
    TEST_ASSERT_TRUE(n > 0);
    Config d;
    TEST_ASSERT_TRUE(decodeConfig(b, n, d));
    // plain SMTP as before, AUTH over plain kept explicitly (a user name was set)
    TEST_ASSERT_EQUAL((int)SmtpSecurity::Plain, d.smtpSec);
    TEST_ASSERT_TRUE(d.authPlain);
    TEST_ASSERT_EQUAL(25, d.port);
    TEST_ASSERT_EQUAL((int)TlsVerify::Bundle, d.whTls.verify);
    TEST_ASSERT_EQUAL(0, d.whTls.caLen);
    TEST_ASSERT_FALSE(d.whTls.pinSet);
    TEST_ASSERT_EQUAL_STRING("", d.headers[0].name);
    TEST_ASSERT_EQUAL_STRING(v1.pass, d.pass);
    TEST_ASSERT_EQUAL_STRING(v1.url, d.url);
    // without a user name: AUTH over plain stays off
    Config noUser = v1;
    noUser.user[0] = noUser.pass[0] = '\0';
    Config e;
    TEST_ASSERT_TRUE(decodeConfig(b, encodeV1(noUser, b, sizeof(b)), e));
    TEST_ASSERT_FALSE(e.authPlain);
    TEST_ASSERT_EQUAL((int)SmtpSecurity::Plain, e.smtpSec);
    // the migrated settings are written as version 2 and read back the same
    const size_t n2 = encodeConfig(d, b, sizeof(b));
    TEST_ASSERT_EQUAL(2, Store::le16(b + 4));
    Config r;
    TEST_ASSERT_TRUE(decodeConfig(b, n2, r));
    TEST_ASSERT_TRUE(r.authPlain);
    TEST_ASSERT_EQUAL((int)SmtpSecurity::Plain, r.smtpSec);
    // another version is not read
    b[4] = 3;
    TEST_ASSERT_FALSE(decodeConfig(b, n2, r));
}

static void test_v2_round_trip(void)
{
    Config c = validConfig();
    strcpy(c.url, "https://hooks.example.com/sms");
    c.whTls.verify = (uint8_t)TlsVerify::Pin;
    c.whTls.pinSet = true;
    for (size_t i = 0; i < FINGERPRINT_BYTES; i++)
    {
        c.whTls.pin[i] = (uint8_t)(i * 7 + 1);
    }
    c.whTls.caLen = 1234; // kept even when another mode is chosen
    strcpy(c.headers[0].name, "Authorization");
    strcpy(c.headers[0].value, "Bearer abc.def");
    strcpy(c.headers[2].name, "X-Tenant");
    strcpy(c.headers[2].value, "7");
    c.smtpSec = (uint8_t)SmtpSecurity::Smtps;
    c.port = 465;
    c.smtpTls.verify = (uint8_t)TlsVerify::Ca;
    c.smtpTls.caLen = 1900;
    uint8_t b[CONFIG_BYTES];
    const size_t n = encodeConfig(c, b, sizeof(b));
    TEST_ASSERT_TRUE(n > 0 && n <= CONFIG_BYTES);
    Config d;
    TEST_ASSERT_TRUE(decodeConfig(b, n, d));
    TEST_ASSERT_EQUAL(c.whTls.verify, d.whTls.verify);
    TEST_ASSERT_TRUE(d.whTls.pinSet);
    TEST_ASSERT_EQUAL_MEMORY(c.whTls.pin, d.whTls.pin, FINGERPRINT_BYTES);
    TEST_ASSERT_EQUAL(1234, d.whTls.caLen);
    TEST_ASSERT_EQUAL_STRING("Authorization", d.headers[0].name);
    TEST_ASSERT_EQUAL_STRING("Bearer abc.def", d.headers[0].value);
    TEST_ASSERT_EQUAL_STRING("", d.headers[1].name);
    TEST_ASSERT_EQUAL_STRING("X-Tenant", d.headers[2].name);
    TEST_ASSERT_EQUAL((int)SmtpSecurity::Smtps, d.smtpSec);
    TEST_ASSERT_EQUAL((int)TlsVerify::Ca, d.smtpTls.verify);
    TEST_ASSERT_EQUAL(1900, d.smtpTls.caLen);
    TEST_ASSERT_FALSE(d.authPlain);
    for (size_t i = 0; i < n * 8; i += 5)
    {
        uint8_t x[CONFIG_BYTES];
        memcpy(x, b, n);
        x[i / 8] ^= (uint8_t)(1 << (i % 8));
        Config e;
        TEST_ASSERT_FALSE(decodeConfig(x, n, e));
    }
    // a stored file whose TLS settings do not validate is refused
    Config bad = c;
    bad.whTls.verify = 7;
    TEST_ASSERT_FALSE(decodeConfig(b, encodeConfig(bad, b, sizeof(b)), d));
}

static void test_tls_settings_rules(void)
{
    struct Case
    {
        const char *what;
        void (*change)(Config &);
    } bad[] = {
        {"insecure with http", [](Config &x) { x.whTls.verify = (uint8_t)TlsVerify::Insecure; }},
        {"pin with http", [](Config &x) { x.whTls.verify = (uint8_t)TlsVerify::Pin; x.whTls.pinSet = true; }},
        {"pin without pin", [](Config &x) { strcpy(x.url, "https://h/"); x.whTls.verify = (uint8_t)TlsVerify::Pin; }},
        {"ca without CA", [](Config &x) { strcpy(x.url, "https://h/"); x.whTls.verify = (uint8_t)TlsVerify::Ca; }},
        {"ca too large", [](Config &x) { strcpy(x.url, "https://h/"); x.whTls.verify = (uint8_t)TlsVerify::Ca; x.whTls.caLen = 5000; }},
        {"unknown verify", [](Config &x) { strcpy(x.url, "https://h/"); x.whTls.verify = 4; }},
        {"smtp plain + verify", [](Config &x) { x.smtpSec = 0; x.authPlain = true; x.smtpTls.verify = (uint8_t)TlsVerify::Insecure; }},
        {"smtp unknown security", [](Config &x) { x.smtpSec = 3; }},
        {"smtp AUTH over plain not allowed", [](Config &x) { x.smtpSec = 0; x.authPlain = false; }},
        {"smtp pin without pin", [](Config &x) { x.smtpTls.verify = (uint8_t)TlsVerify::Pin; }},
    };
    for (const Case &k : bad)
    {
        Config x = validConfig();
        k.change(x);
        TEST_ASSERT_NOT_NULL_MESSAGE(checkConfig(x), k.what);
    }
    Config ok = validConfig();
    strcpy(ok.url, "https://h/");
    ok.whTls.verify = (uint8_t)TlsVerify::Insecure; // explicit: allowed (and shown)
    TEST_ASSERT_NULL(checkConfig(ok));
    ok.whTls.verify = (uint8_t)TlsVerify::Ca;
    ok.whTls.caLen = 1500;
    TEST_ASSERT_NULL(checkConfig(ok));
    ok.smtpSec = (uint8_t)SmtpSecurity::Plain;
    ok.authPlain = true;
    TEST_ASSERT_NULL(checkConfig(ok)); // AUTH over plain, allowed explicitly
    ok.user[0] = '\0';
    ok.authPlain = false;
    TEST_ASSERT_NULL(checkConfig(ok)); // plain without AUTH
    // the defaults of a new configuration: STARTTLS on 587, no AUTH over plain
    Config d;
    TEST_ASSERT_EQUAL((int)SmtpSecurity::StartTls, d.smtpSec);
    TEST_ASSERT_EQUAL(587, d.port);
    TEST_ASSERT_FALSE(d.authPlain);
    TEST_ASSERT_EQUAL((int)TlsVerify::Bundle, d.whTls.verify);
}

static void test_header_validation(void)
{
    Config c = validConfig();
    strcpy(c.headers[0].name, "Authorization");
    strcpy(c.headers[0].value, "Bearer x y");
    strcpy(c.headers[3].name, "X-Api-Key!#$%&'*+-.^_`|~");
    TEST_ASSERT_NULL(checkHeaders(c.headers));
    TEST_ASSERT_NULL(checkConfig(c));
    struct Case
    {
        const char *name, *value;
    } bad[] = {
        {"Host", "x"},          {"content-length", "1"}, {"Content-Type", "a"}, {"CONNECTION", "close"},
        {"Transfer-Encoding", "chunked"}, {"X-Signature", "f"}, {"x-timestamp", "1"}, {"X-Time-Valid", "1"},
        {"User-Agent", "u"},    {"Expect", "100"},       {"TE", "x"},           {"Upgrade", "h2"},
        {"Bad Name", "x"},      {"Bad:Name", "x"},       {"(x)", "y"},          {"A", "line\r\nX-Injected: 1"},
        {"A", "tab\there"},     {"A", "\x7f"},           {"A", " leading"},     {"A", "trailing "},
        {"A", "\xc3\xa9"},      {"", "value without name"},
    };
    for (const Case &k : bad)
    {
        HttpHeader h[HEADERS_MAX];
        strcpy(h[1].name, k.name);
        strcpy(h[1].value, k.value);
        TEST_ASSERT_NOT_NULL_MESSAGE(checkHeaders(h), k.name[0] ? k.name : k.value);
    }
    // the same name twice (any case)
    HttpHeader dup[HEADERS_MAX];
    strcpy(dup[0].name, "X-A");
    strcpy(dup[2].name, "x-a");
    TEST_ASSERT_NOT_NULL(checkHeaders(dup));
    // the total: 4 x (32 + 128) > 256
    HttpHeader big[HEADERS_MAX];
    for (size_t i = 0; i < HEADERS_MAX; i++)
    {
        snprintf(big[i].name, sizeof(big[i].name), "X-%u", (unsigned)i);
        memset(big[i].value, 'v', 70);
        big[i].value[70] = '\0';
    }
    TEST_ASSERT_NOT_NULL(checkHeaders(big)); // 4 x 73 = 292
    big[3].name[0] = big[3].value[0] = '\0';
    TEST_ASSERT_NULL(checkHeaders(big)); // 3 x 73 = 219
    // an empty value is allowed (a header that is only present)
    HttpHeader e[HEADERS_MAX];
    strcpy(e[0].name, "X-Flag");
    TEST_ASSERT_NULL(checkHeaders(e));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_hmac_rfc4231);
    RUN_TEST(test_hmac_streamed_like_the_webhook);
    RUN_TEST(test_backoff);
    RUN_TEST(test_hourly_limit);
    RUN_TEST(test_url_parsing);
    RUN_TEST(test_address_and_host_validation);
    RUN_TEST(test_config_validation_and_injection);
    RUN_TEST(test_recipient_list);
    RUN_TEST(test_config_file_round_trip);
    RUN_TEST(test_event_names_and_classes);
    RUN_TEST(test_v1_migration);
    RUN_TEST(test_v2_round_trip);
    RUN_TEST(test_tls_settings_rules);
    RUN_TEST(test_header_validation);
    return UNITY_END();
}
