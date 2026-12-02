/**
 * Native unit tests for OtaRecord (src/Update/OtaRecord.h): the install
 * record blob round trip and its integrity checks.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <cstring>

#include "../../src/Update/OtaRecord.h"

using namespace OtaRecord;

void setUp(void) {}
void tearDown(void) {}

static Record sample()
{
    Record r;
    r.running.set = 1;
    r.running.cls = 2;
    copyText(r.running.part, sizeof(r.running.part), "app0");
    copyText(r.running.ver, sizeof(r.running.ver), "0.1.0");
    r.running.key = 0x4EBA3CF7;
    r.pending.set = 1;
    r.pending.cls = 1;
    copyText(r.pending.part, sizeof(r.pending.part), "app1");
    copyText(r.written, sizeof(r.written), "app1");
    copyText(r.last, sizeof(r.last), "activated v0.2.0, verified (key 4eba3cf7), upload");
    return r;
}

static void test_round_trip(void)
{
    uint8_t blob[SIZE];
    encode(sample(), blob);
    Record r;
    TEST_ASSERT_TRUE(decode(blob, sizeof(blob), r));
    const Record s = sample();
    TEST_ASSERT_EQUAL_UINT8(1, r.running.set);
    TEST_ASSERT_EQUAL_UINT8(2, r.running.cls);
    TEST_ASSERT_EQUAL_STRING("app0", r.running.part);
    TEST_ASSERT_EQUAL_STRING("0.1.0", r.running.ver);
    TEST_ASSERT_EQUAL_HEX32(0x4EBA3CF7, r.running.key);
    TEST_ASSERT_EQUAL_UINT8(1, r.pending.set);
    TEST_ASSERT_EQUAL_STRING("app1", r.pending.part);
    TEST_ASSERT_EQUAL_STRING("", r.pending.ver);
    TEST_ASSERT_EQUAL_STRING(s.written, r.written);
    TEST_ASSERT_EQUAL_STRING(s.last, r.last);
    // Empty record
    encode(Record(), blob);
    TEST_ASSERT_TRUE(decode(blob, sizeof(blob), r));
    TEST_ASSERT_EQUAL_UINT8(0, r.running.set);
    TEST_ASSERT_EQUAL_STRING("", r.last);
}

static void test_rejects_damage(void)
{
    uint8_t blob[SIZE];
    encode(sample(), blob);
    Record r;
    for (size_t i = 0; i < SIZE; i++)
    {
        uint8_t copy[SIZE];
        memcpy(copy, blob, SIZE);
        copy[i] ^= 0x01;
        TEST_ASSERT_FALSE(decode(copy, SIZE, r));
        TEST_ASSERT_EQUAL_UINT8(0, r.running.set); // an empty record, never a partial one
        TEST_ASSERT_EQUAL_STRING("", r.last);
    }
    TEST_ASSERT_FALSE(decode(blob, SIZE - 1, r));
    TEST_ASSERT_FALSE(decode(nullptr, SIZE, r));
}

static void test_texts_cut_and_terminated(void)
{
    Record s;
    char longText[300];
    memset(longText, 'x', sizeof(longText) - 1);
    longText[sizeof(longText) - 1] = '\0';
    copyText(s.last, sizeof(s.last), longText);
    copyText(s.running.ver, sizeof(s.running.ver), longText);
    TEST_ASSERT_EQUAL_size_t(sizeof(s.last) - 1, strlen(s.last));
    uint8_t blob[SIZE];
    encode(s, blob);
    Record r;
    TEST_ASSERT_TRUE(decode(blob, SIZE, r));
    TEST_ASSERT_EQUAL_size_t(sizeof(r.last) - 1, strlen(r.last));
    TEST_ASSERT_EQUAL_size_t(sizeof(r.running.ver) - 1, strlen(r.running.ver));
    copyText(s.last, sizeof(s.last), nullptr);
    TEST_ASSERT_EQUAL_STRING("", s.last);
}

static void test_crc(void)
{
    // CRC-32 (IEEE) check value
    const char *t = "123456789";
    TEST_ASSERT_EQUAL_HEX32(0xCBF43926, crc32(reinterpret_cast<const uint8_t *>(t), 9));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_round_trip);
    RUN_TEST(test_rejects_damage);
    RUN_TEST(test_texts_cut_and_terminated);
    RUN_TEST(test_crc);
    return UNITY_END();
}
