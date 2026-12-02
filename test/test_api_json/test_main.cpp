/**
 * Native tests of the strict JSON reader of the API bodies
 * (src/Api/JsonIn.h) and the body validation built on it
 * (src/Api/Requests.h): UTF-8 (raw and \u escapes incl. surrogate pairs,
 * lone surrogates, overlong forms), control characters, duplicate keys,
 * depth and size limits, numbers, trailing data, wrong types and unknown
 * fields of POST /sms and POST /inbox/ack.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <string>

#include "../../src/Api/JsonIn.h"
#include "../../src/Api/Requests.h"

using namespace Api;

static JNode nodes[96];

// Parses a copy (the reader changes its buffer); the copy stays alive in buf
static std::string buf;
static JErr parse(JsonDoc &d, const std::string &text, size_t *at = nullptr)
{
    buf = text;
    return d.parse(&buf[0], buf.size(), at);
}

static void test_basic_values(void)
{
    JsonDoc d(nodes, 96);
    TEST_ASSERT_EQUAL((int)JErr::None,
                      (int)parse(d, " { \"a\" : 1 , \"b\":\"x\",\"c\":true,\"d\":false,\"e\":null,\"f\":[1,2],\"g\":{} } "));
    const JNode *r = d.root();
    TEST_ASSERT_EQUAL((int)JType::Object, (int)r->type);
    TEST_ASSERT_EQUAL(7, r->count);
    TEST_ASSERT_EQUAL(1, d.member(r, "a")->num);
    TEST_ASSERT_TRUE(d.member(r, "a")->isInt);
    TEST_ASSERT_EQUAL_STRING("x", d.member(r, "b")->str);
    TEST_ASSERT_TRUE(d.member(r, "c")->boolean);
    TEST_ASSERT_FALSE(d.member(r, "d")->boolean);
    TEST_ASSERT_EQUAL((int)JType::Null, (int)d.member(r, "e")->type);
    TEST_ASSERT_EQUAL(2, d.member(r, "f")->count);
    TEST_ASSERT_EQUAL((int)JType::Object, (int)d.member(r, "g")->type);
    TEST_ASSERT_NULL(d.member(r, "zz"));
}

static void test_empty_and_trailing(void)
{
    JsonDoc d(nodes, 96);
    TEST_ASSERT_EQUAL((int)JErr::Empty, (int)parse(d, ""));
    TEST_ASSERT_EQUAL((int)JErr::Empty, (int)parse(d, "  \r\n\t"));
    TEST_ASSERT_EQUAL((int)JErr::Trailing, (int)parse(d, "{} x"));
    TEST_ASSERT_EQUAL((int)JErr::Trailing, (int)parse(d, "{}{}"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{\"a\":}"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{\"a\":1,}"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "[1,]"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{a:1}"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{'a':1}"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "tru"));
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "nul"));
    // A byte order mark is not JSON whitespace
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "\xEF\xBB\xBF{}"));
    size_t at = 0;
    TEST_ASSERT_EQUAL((int)JErr::Syntax, (int)parse(d, "{\"a\":1 \"b\":2}", &at));
    TEST_ASSERT_EQUAL(7, (int)at);
    TEST_ASSERT_NULL(d.root()); // nothing usable after an error
}

static void test_numbers(void)
{
    JsonDoc d(nodes, 96);
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "[0,-0,12,-7,1.5,1e3,2E-2,99999999999999999999,9223372036854775807,"
                                                   "-9223372036854775808,9223372036854775808]"));
    const JNode *e = d.firstChild(d.root());
    const int64_t ints[] = {0, 0, 12, -7};
    for (int64_t v : ints)
    {
        TEST_ASSERT_TRUE(e->isInt);
        TEST_ASSERT_EQUAL_INT64(v, e->num);
        e = d.nextSibling(e);
    }
    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL((int)JType::Number, (int)e->type);
        TEST_ASSERT_FALSE(e->isInt); // fraction, exponents, out of range
        e = d.nextSibling(e);
    }
    TEST_ASSERT_TRUE(e->isInt);
    TEST_ASSERT_EQUAL_INT64(INT64_MAX, e->num);
    e = d.nextSibling(e);
    TEST_ASSERT_TRUE(e->isInt);
    TEST_ASSERT_EQUAL_INT64(INT64_MIN, e->num);
    e = d.nextSibling(e);
    TEST_ASSERT_FALSE(e->isInt);
    const char *bad[] = {"01", "-", "1.", ".5", "1e", "1e+", "+1", "0x10", "--1", "1.e5"};
    for (const char *b : bad)
    {
        TEST_ASSERT_NOT_EQUAL_MESSAGE((int)JErr::None, (int)parse(d, b), b);
    }
}

static void test_utf8_raw(void)
{
    JsonDoc d(nodes, 96);
    // Czech, a 3-byte and a 4-byte character pass unchanged
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "\"P\xC5\x99\xC3\xAD\xC5\xA1" "ern\xC4\x9B \xE2\x82\xAC \xF0\x9F\x98\x80\""));
    TEST_ASSERT_EQUAL_STRING("P\xC5\x99\xC3\xAD\xC5\xA1" "ern\xC4\x9B \xE2\x82\xAC \xF0\x9F\x98\x80", d.root()->str);
    const char *bad[] = {
        "\"\xC0\x80\"",         // overlong NUL
        "\"\xC1\xBF\"",         // overlong
        "\"\xE0\x80\x80\"",     // overlong 3-byte
        "\"\xF0\x80\x80\x80\"", // overlong 4-byte
        "\"\xED\xA0\x80\"",     // an encoded surrogate (CESU-8)
        "\"\xF4\x90\x80\x80\"", // above U+10FFFF
        "\"\xF5\x80\x80\x80\"", // invalid lead
        "\"\x80\"",             // lone continuation byte
        "\"\xC3\"",             // truncated before the quote
        "\"\xE2\x82\"",         // truncated
        "\"\xFF\"",
    };
    for (const char *b : bad)
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)JErr::Utf8, (int)parse(d, b), b);
    }
    // Control characters inside a string (RFC 8259), a raw tab too
    TEST_ASSERT_EQUAL((int)JErr::Utf8, (int)parse(d, std::string("\"a\nb\"")));
    TEST_ASSERT_EQUAL((int)JErr::Utf8, (int)parse(d, std::string("\"a\tb\"")));
    TEST_ASSERT_EQUAL((int)JErr::Utf8, (int)parse(d, std::string("\"a\0b\"", 5)));
}

static void test_escapes(void)
{
    JsonDoc d(nodes, 96);
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\""));
    TEST_ASSERT_EQUAL_STRING("\"\\/\b\f\n\r\t", d.root()->str);
    TEST_ASSERT_EQUAL(8, d.root()->strLen);
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "\"\\u00e9\\u20AC\\u0041\""));
    TEST_ASSERT_EQUAL_STRING("\xC3\xA9\xE2\x82\xAC" "A", d.root()->str);
    // A surrogate pair joins into one 4-byte character
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "\"x\\ud83d\\ude00y\""));
    TEST_ASSERT_EQUAL_STRING("x\xF0\x9F\x98\x80y", d.root()->str);
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "\"\\uDBFF\\uDFFF\"")); // U+10FFFF
    TEST_ASSERT_EQUAL_STRING("\xF4\x8F\xBF\xBF", d.root()->str);
    const char *lone[] = {
        "\"\\ud83d\"",         // high surrogate at the end
        "\"\\ud83dx\"",        // followed by a character
        "\"\\ud83d\\u0041\"",  // followed by a non-surrogate escape
        "\"\\ud83d\\ud83d\"",  // two highs
        "\"\\ude00\"",         // a low surrogate first
        "\"\\u0000\"",         // NUL would cut the string
    };
    for (const char *b : lone)
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)JErr::Utf8, (int)parse(d, b), b);
    }
    const char *syntax[] = {"\"\\x\"", "\"\\u12g4\"", "\"\\u12\"", "\"\\", "\"abc"};
    for (const char *b : syntax)
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)JErr::Syntax, (int)parse(d, b), b);
    }
    // Escaped keys are unescaped too
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "{\"t\\u0065xt\":\"v\"}"));
    TEST_ASSERT_NOT_NULL(d.member(d.root(), "text"));
}

static void test_duplicates_depth_size(void)
{
    JsonDoc d(nodes, 96);
    TEST_ASSERT_EQUAL((int)JErr::Duplicate, (int)parse(d, "{\"to\":\"a\",\"to\":\"b\"}"));
    // The same name written with an escape is the same key
    TEST_ASSERT_EQUAL((int)JErr::Duplicate, (int)parse(d, "{\"to\":1,\"t\\u006f\":2}"));
    TEST_ASSERT_EQUAL((int)JErr::Duplicate, (int)parse(d, "{\"a\":{\"x\":1,\"x\":2}}"));
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "{\"a\":{\"x\":1},\"b\":{\"x\":2}}")); // other objects
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, "[[[[1]]]]"));                      // depth 4
    TEST_ASSERT_EQUAL((int)JErr::Depth, (int)parse(d, "[[[[[1]]]]]"));
    TEST_ASSERT_EQUAL((int)JErr::Depth, (int)parse(d, "{\"a\":{\"b\":{\"c\":{\"d\":{}}}}}"));
    JNode few[4];
    JsonDoc small(few, 4);
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(small, "[1,2,3]"));
    TEST_ASSERT_EQUAL((int)JErr::TooMany, (int)parse(small, "[1,2,3,4]"));
    // A 4 kB body with one long string (the largest body the API takes)
    std::string big = "{\"text\":\"" + std::string(4080, 'a') + "\"}";
    TEST_ASSERT_EQUAL((int)JErr::None, (int)parse(d, big));
    TEST_ASSERT_EQUAL(4080, d.member(d.root(), "text")->strLen);
}

static const char *const MIN_SMS = "{\"to\":\"+420700000001\",\"text\":\"Hi\"}";

static bool sms(const std::string &body, SmsRequest &r, Problem &p)
{
    static JsonDoc d(nodes, 96);
    if (parse(d, body) != JErr::None)
    {
        p.err = Err::InvalidJson;
        return false;
    }
    r = SmsRequest();
    return parseSms(d, r, p);
}

static void test_sms_defaults_and_fields(void)
{
    SmsRequest r;
    Problem p;
    TEST_ASSERT_TRUE(sms(MIN_SMS, r, p));
    TEST_ASSERT_EQUAL_STRING("+420700000001", r.to);
    TEST_ASSERT_EQUAL_STRING("Hi", r.text);
    TEST_ASSERT_EQUAL((int)PduSubmit::Encoding::Auto, (int)r.encoding);
    TEST_ASSERT_FALSE(r.report);
    TEST_ASSERT_EQUAL_UINT32(86400, r.validityS);
    TEST_ASSERT_EQUAL_UINT32(3600, r.ttlS);
    TEST_ASSERT_FALSE(r.high);
    TEST_ASSERT_EQUAL_STRING("", r.ref);
    TEST_ASSERT_TRUE(sms("{\"to\":\"00420 700-000.001\",\"text\":\"x\",\"encoding\":\"ucs2\",\"report\":true,"
                         "\"validity\":60,\"ttl\":259200,\"priority\":\"high\",\"ref\":\"order-17\"}",
                         r, p));
    TEST_ASSERT_EQUAL_STRING("+420700000001", r.to);
    TEST_ASSERT_EQUAL((int)PduSubmit::Encoding::Ucs2, (int)r.encoding);
    TEST_ASSERT_TRUE(r.report);
    TEST_ASSERT_EQUAL_UINT32(60, r.validityS);
    TEST_ASSERT_EQUAL_UINT32(259200, r.ttlS);
    TEST_ASSERT_TRUE(r.high);
    TEST_ASSERT_EQUAL_STRING("order-17", r.ref);
    TEST_ASSERT_EQUAL(1, toMinutes(60));
    TEST_ASSERT_EQUAL(2, toMinutes(61));
    TEST_ASSERT_EQUAL(4320, toMinutes(259200));
}

static void test_sms_wrong_types(void)
{
    struct Case
    {
        const char *body;
        Err err;
    } cases[] = {
        {"[]", Err::InvalidRequest},
        {"\"text\"", Err::InvalidRequest},
        {"{\"text\":\"x\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\"}", Err::InvalidRequest},
        {"{\"to\":420700000001,\"text\":\"x\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":[\"x\"]}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"report\":1}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"report\":\"true\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"encoding\":\"utf8\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"encoding\":null}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"validity\":60.5}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"validity\":\"60\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"validity\":59}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"ttl\":259201}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"ttl\":-1}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"priority\":\"low\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"ref\":5}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"ref\":\"a\\nb\"}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"valdity\":60}", Err::InvalidRequest},
        {"{\"to\":\"+420700000001\",\"text\":\"x\",\"text2\":\"y\"}", Err::InvalidRequest},
        // values: 422
        {"{\"to\":\"700000001\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"+42070000000a\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"+1234567\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"+1234567890123456\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"+0420700000001\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"\",\"text\":\"x\"}", Err::InvalidNumber},
        {"{\"to\":\"+420700000001\",\"text\":\"\"}", Err::InvalidText},
    };
    for (const Case &c : cases)
    {
        SmsRequest r;
        Problem p;
        TEST_ASSERT_FALSE_MESSAGE(sms(c.body, r, p), c.body);
        TEST_ASSERT_EQUAL_MESSAGE((int)c.err, (int)p.err, c.body);
        TEST_ASSERT_TRUE(strlen(p.message) > 0);
    }
    // ref: 64 bytes pass, 65 not
    SmsRequest r;
    Problem p;
    TEST_ASSERT_TRUE(sms("{\"to\":\"+420700000001\",\"text\":\"x\",\"ref\":\"" + std::string(64, 'r') + "\"}", r, p));
    TEST_ASSERT_FALSE(sms("{\"to\":\"+420700000001\",\"text\":\"x\",\"ref\":\"" + std::string(65, 'r') + "\"}", r, p));
    // A duplicate field is refused before any value is used
    TEST_ASSERT_FALSE(sms("{\"to\":\"+420700000001\",\"to\":\"+420900000001\",\"text\":\"x\"}", r, p));
    TEST_ASSERT_EQUAL((int)Err::InvalidJson, (int)p.err);
}

static bool ack(const std::string &body, uint32_t *ids, size_t &n, Problem &p)
{
    static JsonDoc d(nodes, 96);
    if (parse(d, body) != JErr::None)
    {
        p.err = Err::InvalidJson;
        return false;
    }
    return parseAck(d, ids, n, p);
}

static void test_ack_body(void)
{
    uint32_t ids[50];
    size_t n = 0;
    Problem p;
    TEST_ASSERT_TRUE(ack("{\"ids\":[1,2,4294967295]}", ids, n, p));
    TEST_ASSERT_EQUAL(3, (int)n);
    TEST_ASSERT_EQUAL_UINT32(4294967295u, ids[2]);
    std::string fifty = "{\"ids\":[";
    for (int i = 1; i <= 50; i++)
    {
        fifty += std::to_string(i) + (i < 50 ? "," : "]}");
    }
    TEST_ASSERT_TRUE(ack(fifty, ids, n, p));
    TEST_ASSERT_EQUAL(50, (int)n);
    // 51 ids do not fit the node table of the device either way: refused
    std::string many = "{\"ids\":[";
    for (int i = 1; i <= 51; i++)
    {
        many += std::to_string(i) + (i < 51 ? "," : "]}");
    }
    TEST_ASSERT_FALSE(ack(many, ids, n, p));
    const char *bad[] = {"{\"ids\":[]}",   "{\"ids\":[0]}",  "{\"ids\":[-1]}",      "{\"ids\":[\"1\"]}",
                         "{\"ids\":[1.0]}", "{\"ids\":1}",    "{}",                  "{\"ids\":[1],\"x\":1}",
                         "{\"ids\":[4294967296]}", "[1,2]", "{\"ids\":[null]}"};
    for (const char *b : bad)
    {
        TEST_ASSERT_FALSE_MESSAGE(ack(b, ids, n, p), b);
        TEST_ASSERT_EQUAL_MESSAGE((int)Err::InvalidRequest, (int)p.err, b);
    }
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_basic_values);
    RUN_TEST(test_empty_and_trailing);
    RUN_TEST(test_numbers);
    RUN_TEST(test_utf8_raw);
    RUN_TEST(test_escapes);
    RUN_TEST(test_duplicates_depth_size);
    RUN_TEST(test_sms_defaults_and_fields);
    RUN_TEST(test_sms_wrong_types);
    RUN_TEST(test_ack_body);
    return UNITY_END();
}
