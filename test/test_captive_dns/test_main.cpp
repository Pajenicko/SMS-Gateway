/**
 * Native unit tests for CaptiveDnsReply (src/Network/CaptiveDnsReply.h):
 * A queries answered with the access point address, other types empty,
 * malformed queries dropped, the subnet check.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <cstring>
#include <vector>

#include "../../src/Network/CaptiveDnsReply.h"

using namespace CaptiveDnsReply;

void setUp(void) {}
void tearDown(void) {}

static const uint32_t AP = 0x0AD95801; // 10.217.88.1

static std::vector<uint8_t> query(uint16_t type, uint16_t id = 0x1234, uint8_t flags = 0x01)
{
    std::vector<uint8_t> q = {(uint8_t)(id >> 8), (uint8_t)id, flags, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    const char *labels[] = {"connectivitycheck", "gstatic", "com"};
    for (const char *l : labels)
    {
        q.push_back((uint8_t)strlen(l));
        q.insert(q.end(), l, l + strlen(l));
    }
    q.push_back(0);
    q.push_back((uint8_t)(type >> 8));
    q.push_back((uint8_t)type);
    q.push_back(0);
    q.push_back(1);
    return q;
}

static void test_a_query(void)
{
    std::vector<uint8_t> q = query(1);
    uint8_t out[600];
    const size_t n = build(q.data(), q.size(), AP, out, sizeof(out));
    TEST_ASSERT_EQUAL_size_t(q.size() + ANSWER, n);
    TEST_ASSERT_EQUAL_HEX8(0x12, out[0]); // id kept
    TEST_ASSERT_EQUAL_HEX8(0x34, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x81, out[2]); // response, RD copied
    TEST_ASSERT_EQUAL_HEX8(0x80, out[3]); // RA, NOERROR
    TEST_ASSERT_EQUAL(1, out[7]);         // one answer
    TEST_ASSERT_EQUAL_MEMORY(q.data() + 12, out + 12, q.size() - 12); // question echoed
    const uint8_t *a = out + q.size();
    const uint8_t want[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 217, 88, 1};
    TEST_ASSERT_EQUAL_MEMORY(want, a, sizeof(want));
}

static void test_other_types_empty(void)
{
    uint8_t out[600];
    for (uint16_t type : {28, 16, 65}) // AAAA, TXT, HTTPS
    {
        std::vector<uint8_t> q = query(type);
        TEST_ASSERT_EQUAL_size_t(q.size(), build(q.data(), q.size(), AP, out, sizeof(out)));
        TEST_ASSERT_EQUAL(0, out[7]);
        TEST_ASSERT_EQUAL_HEX8(0x80, out[3]);
    }
}

static void test_dropped(void)
{
    uint8_t out[600];
    std::vector<uint8_t> q = query(1, 1, 0x81); // a response, not a query
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, sizeof(out)));
    q = query(1, 1, 0x29); // opcode 5 (update)
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, sizeof(out)));
    q = query(1);
    q[5] = 2; // two questions
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, sizeof(out)));
    q = query(1);
    q[12] = 0xC0; // compression in the question
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, sizeof(out)));
    q = query(1);
    for (size_t cut = 0; cut < q.size(); cut++) // every truncation
    {
        TEST_ASSERT_EQUAL_size_t(0, build(q.data(), cut, AP, out, sizeof(out)));
    }
    q = query(1);
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, q.size() + ANSWER - 1)); // no room
    q[12] = 60; // a label running past the end
    TEST_ASSERT_EQUAL_size_t(0, build(q.data(), q.size(), AP, out, sizeof(out)));
}

static void test_subnet(void)
{
    TEST_ASSERT_TRUE(inSubnet(0x0AD95802, AP));  // 10.217.88.2
    TEST_ASSERT_TRUE(inSubnet(0x0AD958FE, AP));
    TEST_ASSERT_FALSE(inSubnet(0x0AD95902, AP)); // 10.217.89.2
    TEST_ASSERT_FALSE(inSubnet(0xC000027E, AP)); // 192.0.2.126 (the LAN)
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_a_query);
    RUN_TEST(test_other_types_empty);
    RUN_TEST(test_dropped);
    RUN_TEST(test_subnet);
    return UNITY_END();
}
