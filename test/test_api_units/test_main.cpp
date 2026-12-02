/**
 * Native tests of the pure parts of the REST API: the error table and
 * envelope (src/Api/Errors.h), tokens and keys (src/Api/Keys.h: hash,
 * constant-time verification, bearer header, scopes), the failed-token
 * throttle (src/Api/Throttle.h), cost protection (src/Api/Cost.h: number
 * normalisation, prefixes, the Czech premium / short ranges, explicit
 * exceptions, the hourly / daily limits), the opaque cursor
 * (src/Api/Cursor.h, tampering), the API config file
 * (src/Api/ApiConfig.h), idempotency hashes and query parameters
 * (src/Api/Requests.h) and the health rule (src/Api/StoreOps.h).
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <ArduinoJson.h>
#include <string>

#include "../../src/Api/ApiConfig.h"
#include "../../src/Api/Cost.h"
#include "../../src/Api/Cursor.h"
#include "../../src/Api/Errors.h"
#include "../../src/Api/Keys.h"
#include "../../src/Api/Requests.h"
#include "../../src/Api/Throttle.h"

using namespace Api;

static void test_error_table(void)
{
    // Every code: a stable name, 4xx / 5xx, Retry-After exactly on 429 / 503
    for (int i = 0; i < (int)Err::Count; i++)
    {
        const ErrInfo &e = errInfo((Err)i);
        TEST_ASSERT_TRUE(e.status >= 400 && e.status < 600);
        TEST_ASSERT_TRUE(strlen(e.code) > 3);
        TEST_ASSERT_EQUAL(e.status == 429 || e.status == 503, e.retryAfterS > 0);
        for (int j = 0; j < i; j++)
        {
            TEST_ASSERT_TRUE(strcmp(e.code, errInfo((Err)j).code) != 0);
        }
    }
    TEST_ASSERT_EQUAL(401, errInfo(Err::Unauthorized).status);
    TEST_ASSERT_EQUAL(413, errInfo(Err::PayloadTooLarge).status);
    TEST_ASSERT_EQUAL(422, errInfo(Err::IdempotencyConflict).status);
    TEST_ASSERT_EQUAL(503, errInfo(Err::QueueFull).status);
    TEST_ASSERT_EQUAL_STRING("queue_full", errInfo(Err::QueueFull).code);
}

static void test_envelope(void)
{
    char b[160];
    const size_t n = envelope(b, sizeof(b), Err::NotFound, "no \"such\" \\ id\n");
    TEST_ASSERT_EQUAL(strlen(b), n);
    DynamicJsonDocument d(512);
    TEST_ASSERT_EQUAL_STRING("Ok", deserializeJson(d, b).c_str());
    TEST_ASSERT_EQUAL_STRING("not_found", d["error"]["code"]);
    TEST_ASSERT_EQUAL_STRING("no \"such\" \\ id\n", d["error"]["message"]);
    TEST_ASSERT_EQUAL(1, (int)d.size());
    // Too small a buffer: nothing half-written is used
    char tiny[24];
    TEST_ASSERT_EQUAL(0, (int)envelope(tiny, sizeof(tiny), Err::NotFound, "x"));
    // A long message is cut, the envelope stays valid JSON
    std::string longMsg(300, 'm');
    const size_t k = envelope(b, sizeof(b), Err::Busy, longMsg.c_str());
    TEST_ASSERT_TRUE(k > 0 && k < sizeof(b));
    TEST_ASSERT_EQUAL_STRING("Ok", deserializeJson(d, b).c_str());
}

static void makeKey(Key &k, uint32_t uid, const char *token, uint8_t scopes)
{
    k = Key();
    k.uid = uid;
    k.scopes = scopes;
    strcpy(k.name, "erp");
    tokenHash(token, strlen(token), k.hash);
}

static void test_tokens_and_keys(void)
{
    uint8_t raw[16];
    for (int i = 0; i < 16; i++)
    {
        raw[i] = (uint8_t)(i * 17 + 3);
    }
    char t[TOKEN_LEN + 1];
    tokenText(raw, t);
    TEST_ASSERT_EQUAL(36, (int)strlen(t));
    TEST_ASSERT_EQUAL_STRING_LEN("sgw_03142536", t, 12);
    Key keys[MAX_KEYS];
    makeKey(keys[2], 0xABCD, t, SCOPE_SEND);
    TEST_ASSERT_EQUAL(2, verifyToken(keys, t, strlen(t)));
    // One character off, cut, longer, empty, other case: no match
    std::string bad = t;
    bad[20] = bad[20] == 'a' ? 'b' : 'a';
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, bad.c_str(), bad.size()));
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, t, 35));
    std::string longer = std::string(t) + "0";
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, longer.c_str(), longer.size()));
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, "", 0));
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, nullptr, 0));
    std::string upper = t;
    for (auto &c : upper)
    {
        c = (char)toupper(c);
    }
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, upper.c_str(), upper.size()));
    // A free slot never matches, even with the hash of the token in it
    keys[2].uid = 0;
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, t, strlen(t)));
    // A token without the prefix never matches (format check after hashing)
    makeKey(keys[1], 7, "x234567890123456789012345678901234567", SCOPE_READ);
    TEST_ASSERT_EQUAL(-1, verifyToken(keys, "x234567890123456789012345678901234567", 37));
    TEST_ASSERT_TRUE(ctEqual((const uint8_t *)"abc", (const uint8_t *)"abc", 3));
    TEST_ASSERT_FALSE(ctEqual((const uint8_t *)"abc", (const uint8_t *)"abd", 3));
}

static void test_bearer_and_scopes(void)
{
    const char *tok;
    size_t n;
    TEST_ASSERT_TRUE(bearerToken("Bearer sgw_abc", tok, n));
    TEST_ASSERT_EQUAL(7, (int)n);
    TEST_ASSERT_EQUAL_STRING_LEN("sgw_abc", tok, n);
    TEST_ASSERT_TRUE(bearerToken("bearer   sgw_abc  ", tok, n));
    TEST_ASSERT_EQUAL(7, (int)n);
    TEST_ASSERT_TRUE(bearerToken("BEARER x", tok, n));
    TEST_ASSERT_FALSE(bearerToken("Basic dXNlcjpwYXNz", tok, n));
    TEST_ASSERT_FALSE(bearerToken("Bearer", tok, n));
    TEST_ASSERT_FALSE(bearerToken("Bearer ", tok, n));
    TEST_ASSERT_FALSE(bearerToken("Bearersgw_abc", tok, n));
    TEST_ASSERT_FALSE(bearerToken("", tok, n));
    TEST_ASSERT_FALSE(bearerToken(nullptr, tok, n));
    TEST_ASSERT_TRUE(allows(SCOPE_SEND, SCOPE_SEND));
    TEST_ASSERT_FALSE(allows(SCOPE_SEND, SCOPE_READ));
    TEST_ASSERT_FALSE(allows(SCOPE_READ, SCOPE_SEND));
    TEST_ASSERT_TRUE(allows(SCOPE_ADMIN, SCOPE_SEND));
    TEST_ASSERT_TRUE(allows(SCOPE_ADMIN, SCOPE_READ));
    TEST_ASSERT_TRUE(allows(SCOPE_SEND | SCOPE_READ, SCOPE_READ));
    TEST_ASSERT_TRUE(allows(0, 0)); // /healthz needs no scope
    char s[24];
    scopeText(SCOPE_SEND | SCOPE_ADMIN, s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("send,admin", s);
}

static void test_throttle(void)
{
    Throttle t;
    uint32_t ra = 0;
    uint64_t now = 1000000;
    for (uint32_t i = 0; i < Throttle::CAPACITY; i++)
    {
        TEST_ASSERT_TRUE(t.fail(now, ra));
    }
    TEST_ASSERT_FALSE(t.fail(now, ra));
    TEST_ASSERT_EQUAL_UINT32(2, ra);
    TEST_ASSERT_FALSE(t.fail(now + 1500, ra));
    TEST_ASSERT_EQUAL_UINT32(1, ra);
    // One more every 2 s
    TEST_ASSERT_TRUE(t.fail(now + 2000, ra));
    TEST_ASSERT_FALSE(t.fail(now + 2100, ra));
    TEST_ASSERT_EQUAL_UINT32(3, t.throttled());
    // Refilled after a quiet period, never above the capacity
    TEST_ASSERT_EQUAL_UINT32(Throttle::CAPACITY, t.available(now + 3600000));
    // After a quiet period the refill clock starts at the first failure: the
    // token it takes comes back 2 s later, not earlier
    Throttle q;
    uint64_t t0 = 5000000;
    q.available(t0);
    for (uint32_t i = 0; i < Throttle::CAPACITY; i++)
    {
        TEST_ASSERT_TRUE(q.fail(t0 + 1900, ra)); // 1.9 s of a full bucket earned nothing
    }
    TEST_ASSERT_FALSE(q.fail(t0 + 2000, ra));
    TEST_ASSERT_FALSE(q.fail(t0 + 3800, ra));
    TEST_ASSERT_TRUE(q.fail(t0 + 3900, ra));
}

static void test_number_normalisation(void)
{
    char n[NUMBER_MAX + 1];
    TEST_ASSERT_TRUE(normalizeNumber("+420700000001", n));
    TEST_ASSERT_EQUAL_STRING("+420700000001", n);
    TEST_ASSERT_TRUE(normalizeNumber("00420 700 000 001", n));
    TEST_ASSERT_EQUAL_STRING("+420700000001", n);
    TEST_ASSERT_TRUE(normalizeNumber("+420 (700) 000-001", n));
    TEST_ASSERT_EQUAL_STRING("+420700000001", n);
    TEST_ASSERT_TRUE(normalizeNumber("+12025550100", n));
    const char *bad[] = {"700000001", "0700000001", "+", "+1234567", "+1234567890123456", "+42070000000x",
                         "+0420700000001", "++420700000001", "", "90210", "+420 70/0000001"};
    for (const char *b : bad)
    {
        TEST_ASSERT_FALSE_MESSAGE(normalizeNumber(b, n), b);
    }
}

static void test_cost_numbers(void)
{
    CostSettings s; // default: +420 only, no exceptions
    // The 6xx (mobile) case, synthetic: the rule looks only at the first
    // digit after +420 and the length, so the number is built from those
    // (a 6 and eight zeros) - not a subscriber number of any test
    char mobile[16];
    snprintf(mobile, sizeof(mobile), "+420%c%08u", '6', 0u);
    struct Case
    {
        const char *n;
        NumberCheck r;
    } cases[] = {
        {"+420700000001", NumberCheck::Premium}, {mobile, NumberCheck::Ok},
        {"+420701000001", NumberCheck::Ok},      {"+420702000001", NumberCheck::Ok},
        {"+420600000001", NumberCheck::Ok},      {"+420224000001", NumberCheck::Ok},
        {"+420530000001", NumberCheck::Ok},      {"+420910000001", NumberCheck::Premium},
        {"+420950000001", NumberCheck::Premium}, {"+420976000001", NumberCheck::Premium},
        {"+420972000001", NumberCheck::Premium}, {"+420999000001", NumberCheck::Premium},
        {"+420900000001", NumberCheck::Premium}, {"+420906000001", NumberCheck::Premium},
        {"+420909000001", NumberCheck::Premium}, {"+420800000001", NumberCheck::Premium},
        {"+420820000001", NumberCheck::Premium}, {"+420850000001", NumberCheck::Premium},
        {"+420890000001", NumberCheck::Premium}, {"+42070000000", NumberCheck::Short},
        {"+4207000000012", NumberCheck::Short},  {"+420112000000", NumberCheck::Short},
        {"+420012345678", NumberCheck::Short},   {"+421900000001", NumberCheck::PrefixNotAllowed},
        {"+12025550100", NumberCheck::PrefixNotAllowed},
    };
    for (const Case &c : cases)
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)c.r, (int)checkNumber(s, c.n), c.n);
    }
    // Explicit exceptions (admin): a range or one number
    strcpy(s.exceptions[0], "+420900");
    strcpy(s.exceptions[1], "+42080000000");
    TEST_ASSERT_EQUAL((int)NumberCheck::Ok, (int)checkNumber(s, "+420900000001"));
    TEST_ASSERT_EQUAL((int)NumberCheck::Premium, (int)checkNumber(s, "+420906000001"));
    TEST_ASSERT_EQUAL((int)NumberCheck::Ok, (int)checkNumber(s, "+420800000001"));
    TEST_ASSERT_EQUAL((int)NumberCheck::Premium, (int)checkNumber(s, "+420800000099"));
    // Personal numbers (+420 700): blocked, an exception opens one
    TEST_ASSERT_EQUAL((int)NumberCheck::Premium, (int)checkNumber(s, "+420700000123"));
    strcpy(s.exceptions[3], "+420700000123");
    TEST_ASSERT_EQUAL((int)NumberCheck::Ok, (int)checkNumber(s, "+420700000123"));
    s.exceptions[3][0] = '\0';
    // An exception never opens a prefix that is not allowed
    strcpy(s.exceptions[2], "+421");
    TEST_ASSERT_EQUAL((int)NumberCheck::PrefixNotAllowed, (int)checkNumber(s, "+421900000001"));
    // Another allowed prefix: only the length rule (its ranges are the admin's to know)
    strcpy(s.prefixes[1], "+421");
    TEST_ASSERT_EQUAL((int)NumberCheck::Ok, (int)checkNumber(s, "+421900000001"));
    // No prefix at all: nothing can be sent
    CostSettings none;
    none.prefixes[0][0] = '\0';
    TEST_ASSERT_EQUAL((int)NumberCheck::PrefixNotAllowed, (int)checkNumber(none, "+420700000001"));
}

static void test_cost_limits(void)
{
    LimitInput in;
    in.epoch = 1764000000; // 2025-11-24 16:00:00 UTC
    in.globalHourLimit = 10;
    in.globalDayLimit = 20;
    in.newParts = 3;
    in.allSentHour = 5;
    in.allPending = 2;
    TEST_ASSERT_TRUE(checkLimits(in).ok); // 5 + 2 + 3 = 10
    in.newParts = 4;
    LimitResult r = checkLimits(in);
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL_STRING("global hourly", r.which);
    TEST_ASSERT_EQUAL_UINT32(3600 - in.epoch % 3600, r.retryAfterS);
    // The daily limit waits for the next day (the longer wait wins)
    in.allSentDay = 18;
    r = checkLimits(in);
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL_UINT32(86400 - in.epoch % 86400, r.retryAfterS);
    // Per key
    LimitInput k;
    k.epoch = in.epoch;
    k.newParts = 1;
    k.keyHourLimit = 2;
    k.keySentHour = 1;
    k.keyPending = 1;
    r = checkLimits(k);
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL_STRING("key hourly", r.which);
    k.keyHourLimit = 0; // none: only the global ones (0 = none too)
    TEST_ASSERT_TRUE(checkLimits(k).ok);
    // Without a clock: an hour
    k.epoch = 0;
    k.keyDayLimit = 1;
    r = checkLimits(k);
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL_UINT32(3600, r.retryAfterS);
}

static void test_cursor(void)
{
    char c[CURSOR_LEN + 1];
    encodeCursor(0x1122334455667788ULL, 37, 412, c);
    TEST_ASSERT_EQUAL(20, (int)strlen(c));
    uint32_t seg = 0;
    uint16_t ord = 0;
    TEST_ASSERT_TRUE(decodeCursor(0x1122334455667788ULL, c, seg, ord));
    TEST_ASSERT_EQUAL_UINT32(37, seg);
    TEST_ASSERT_EQUAL(412, ord);
    // Every single changed character is refused
    for (size_t i = 0; i < CURSOR_LEN; i++)
    {
        std::string t = c;
        t[i] = t[i] == '0' ? '1' : '0';
        TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, t.c_str(), seg, ord));
    }
    std::string up = c;
    for (auto &x : up)
    {
        x = (char)toupper(x);
    }
    TEST_ASSERT_TRUE(up == c || !decodeCursor(0x1122334455667788ULL, up.c_str(), seg, ord));
    // Another store (or a wiped one) refuses it; cut / long / M3 "seg:ord" forms too
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667789ULL, c, seg, ord));
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, std::string(c, 19).c_str(), seg, ord));
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, (std::string(c) + "0").c_str(), seg, ord));
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, "37:412", seg, ord));
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, "", seg, ord));
    TEST_ASSERT_FALSE(decodeCursor(0x1122334455667788ULL, nullptr, seg, ord));
}

static void test_config_codec(void)
{
    Config c;
    makeKey(c.keys[0], 11, "sgw_00000000000000000000000000000000", SCOPE_SEND | SCOPE_READ);
    c.keys[0].createdAt = 1764000000;
    c.keys[0].lastUsed = 1764003600;
    c.keys[0].hourLimit = 50;
    makeKey(c.keys[3], 12, "sgw_11111111111111111111111111111111", SCOPE_ADMIN);
    strcpy(c.keys[3].name, "Ops \xC4\x8D"); // UTF-8 names
    strcpy(c.cost.prefixes[1], "+421");
    strcpy(c.cost.exceptions[0], "+420900000001");
    c.cost.globalHour = 0;
    c.cost.globalDay = 5000;
    uint8_t b[CONFIG_BYTES + 16];
    const size_t n = encodeConfig(c, b, sizeof(b));
    TEST_ASSERT_EQUAL(CONFIG_BYTES, n);
    Config d;
    TEST_ASSERT_TRUE(decodeConfig(b, n, d));
    TEST_ASSERT_EQUAL_UINT32(11, d.keys[0].uid);
    TEST_ASSERT_EQUAL_UINT32(50, d.keys[0].hourLimit);
    TEST_ASSERT_EQUAL_UINT32(1764003600, d.keys[0].lastUsed);
    TEST_ASSERT_EQUAL_STRING("Ops \xC4\x8D", d.keys[3].name);
    TEST_ASSERT_FALSE(d.keys[1].used());
    TEST_ASSERT_EQUAL_STRING("+421", d.cost.prefixes[1]);
    TEST_ASSERT_EQUAL_STRING("+420900000001", d.cost.exceptions[0]);
    TEST_ASSERT_EQUAL_UINT32(0, d.cost.globalHour);
    TEST_ASSERT_EQUAL_MEMORY(c.keys[3].hash, d.keys[3].hash, 32);
    // Any flipped bit, a short or a long file: refused, the target untouched
    for (size_t i = 0; i < n; i++)
    {
        b[i] ^= 0x10;
        Config x;
        x.keys[0].uid = 99;
        TEST_ASSERT_FALSE(decodeConfig(b, n, x));
        TEST_ASSERT_EQUAL_UINT32(99, x.keys[0].uid);
        b[i] ^= 0x10;
    }
    TEST_ASSERT_FALSE(decodeConfig(b, n - 1, d));
    TEST_ASSERT_FALSE(decodeConfig(b, 0, d));
    // A valid CRC over invalid content (a name with a control character) is refused too
    Config bad = c;
    bad.keys[0].name[1] = '\n';
    const size_t m = encodeConfig(bad, b, sizeof(b));
    TEST_ASSERT_FALSE(decodeConfig(b, m, d));
    bad = c;
    bad.keys[3].uid = 11; // two keys with one uid
    TEST_ASSERT_FALSE(decodeConfig(b, encodeConfig(bad, b, sizeof(b)), d));
    bad = c;
    strcpy(bad.cost.prefixes[2], "420");
    TEST_ASSERT_FALSE(decodeConfig(b, encodeConfig(bad, b, sizeof(b)), d));
    // Names
    TEST_ASSERT_TRUE(validName("erp-1"));
    TEST_ASSERT_FALSE(validName(""));
    TEST_ASSERT_FALSE(validName("0123456789012345678901234"));
    TEST_ASSERT_FALSE(validName("a\tb"));
}

static void test_prefix_lists(void)
{
    char l[MAX_PREFIXES][PREFIX_MAX + 1];
    const char *bad = nullptr;
    TEST_ASSERT_TRUE(parseList("+420, +421;+420 ", l, PREFIX_MAX, bad));
    TEST_ASSERT_EQUAL_STRING("+420", l[0]);
    TEST_ASSERT_EQUAL_STRING("+421", l[1]);
    TEST_ASSERT_EQUAL_STRING("", l[2]); // the duplicate dropped
    char t[80];
    listText(l, t, sizeof(t));
    TEST_ASSERT_EQUAL_STRING("+420, +421", t);
    TEST_ASSERT_TRUE(parseList("", l, PREFIX_MAX, bad));
    TEST_ASSERT_EQUAL_STRING("", l[0]);
    TEST_ASSERT_FALSE(parseList("+420, 421", l, PREFIX_MAX, bad));
    TEST_ASSERT_EQUAL_STRING("421", bad);
    TEST_ASSERT_FALSE(parseList("+420123456", l, PREFIX_MAX, bad)); // longer than 8
    TEST_ASSERT_FALSE(parseList("+1 +2 +3 +4 +5 +6 +7 +8 +9", l, PREFIX_MAX, bad));
    TEST_ASSERT_FALSE(parseList("+", l, PREFIX_MAX, bad));
    TEST_ASSERT_FALSE(parseList("+42a", l, PREFIX_MAX, bad));
}

static void test_idempotency_hashes(void)
{
    TEST_ASSERT_TRUE(validIdemKey("a", 1));
    TEST_ASSERT_TRUE(validIdemKey(std::string(64, 'k').c_str(), 64));
    TEST_ASSERT_FALSE(validIdemKey(std::string(65, 'k').c_str(), 65));
    TEST_ASSERT_FALSE(validIdemKey("", 0));
    TEST_ASSERT_FALSE(validIdemKey("a b", 3));
    TEST_ASSERT_FALSE(validIdemKey("a\xC3\xA9", 3));
    // Per API key: the same header of two keys never collides by design
    TEST_ASSERT_NOT_EQUAL(idemKeyHash(1, "order-1", 7), idemKeyHash(2, "order-1", 7));
    TEST_ASSERT_EQUAL(idemKeyHash(1, "order-1", 7), idemKeyHash(1, "order-1", 7));
    TEST_ASSERT_NOT_EQUAL(idemKeyHash(1, "order-1", 7), idemKeyHash(1, "order-2", 7));
    TEST_ASSERT_NOT_EQUAL(0u, idemKeyHash(1, "x", 1));
    // The body hash covers every normalised field
    SmsRequest a;
    strcpy(a.to, "+420700000001");
    a.text = "Hello";
    a.textLen = 5;
    const uint32_t h = bodyHash(a);
    SmsRequest b = a;
    TEST_ASSERT_EQUAL(h, bodyHash(b));
    b.report = true;
    TEST_ASSERT_NOT_EQUAL(h, bodyHash(b));
    b = a;
    b.ttlS = 7200;
    TEST_ASSERT_NOT_EQUAL(h, bodyHash(b));
    b = a;
    b.ref = "r";
    TEST_ASSERT_NOT_EQUAL(h, bodyHash(b));
    b = a;
    b.text = "Hellp";
    TEST_ASSERT_NOT_EQUAL(h, bodyHash(b));
    b = a;
    b.encoding = PduSubmit::Encoding::Ucs2;
    TEST_ASSERT_NOT_EQUAL(h, bodyHash(b));
    // Field boundaries are part of it ("ab"+"c" vs "a"+"bc")
    SmsRequest c1 = a, c2 = a;
    c1.text = "ab";
    c1.textLen = 2;
    c1.ref = "c";
    c2.text = "a";
    c2.textLen = 1;
    c2.ref = "bc";
    TEST_ASSERT_NOT_EQUAL(bodyHash(c1), bodyHash(c2));
}

static void test_query_parameters(void)
{
    uint32_t v = 0;
    TEST_ASSERT_TRUE(parseId("1", v));
    TEST_ASSERT_TRUE(parseId("4294967295", v));
    TEST_ASSERT_EQUAL_UINT32(4294967295u, v);
    const char *badIds[] = {"0", "01", "-1", "+1", "4294967296", "1a", "", " 1", "99999999999"};
    for (const char *b : badIds)
    {
        TEST_ASSERT_FALSE_MESSAGE(parseId(b, v), b);
    }
    TEST_ASSERT_TRUE(parseU32("0", v));
    TEST_ASSERT_EQUAL_UINT32(0, v);
    uint16_t l = 0;
    TEST_ASSERT_TRUE(parseLimit(nullptr, l));
    TEST_ASSERT_EQUAL(20, l);
    TEST_ASSERT_TRUE(parseLimit("50", l));
    TEST_ASSERT_FALSE(parseLimit("51", l));
    TEST_ASSERT_FALSE(parseLimit("0", l));
    TEST_ASSERT_FALSE(parseLimit("", l));
    bool f = true;
    TEST_ASSERT_TRUE(parseFlag(nullptr, f));
    TEST_ASSERT_FALSE(f);
    TEST_ASSERT_TRUE(parseFlag("1", f));
    TEST_ASSERT_TRUE(f);
    TEST_ASSERT_FALSE(parseFlag("yes", f));
    uint32_t t = 0;
    TEST_ASSERT_TRUE(parseIsoTime("2025-11-24T16:00:00Z", t));
    TEST_ASSERT_EQUAL_UINT32(1764000000, t);
    TEST_ASSERT_TRUE(parseIsoTime("2025-11-24T17:00:00+01:00", t));
    TEST_ASSERT_EQUAL_UINT32(1764000000, t);
    TEST_ASSERT_TRUE(parseIsoTime("2025-11-24", t));
    TEST_ASSERT_EQUAL_UINT32(1763942400, t);
    TEST_ASSERT_TRUE(parseIsoTime("2024-02-29", t));
    const char *badTimes[] = {"2025-02-29", "2026-13-01", "2026-11-31", "2026-11-24T24:00:00Z", "2026-11-24T16:00Z",
                              "2026-11-24 16:00:00Z", "1999-12-31", "26-11-24", "2026-11-24T16:00:00+1:00",
                              "2026-11-24T16:00:00Zx", "now"};
    for (const char *b : badTimes)
    {
        TEST_ASSERT_FALSE_MESSAGE(parseIsoTime(b, t), b);
    }
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_error_table);
    RUN_TEST(test_envelope);
    RUN_TEST(test_tokens_and_keys);
    RUN_TEST(test_bearer_and_scopes);
    RUN_TEST(test_throttle);
    RUN_TEST(test_number_normalisation);
    RUN_TEST(test_cost_numbers);
    RUN_TEST(test_cost_limits);
    RUN_TEST(test_cursor);
    RUN_TEST(test_config_codec);
    RUN_TEST(test_prefix_lists);
    RUN_TEST(test_idempotency_hashes);
    RUN_TEST(test_query_parameters);
    return UNITY_END();
}
