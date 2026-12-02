/**
 * Native unit tests for Drbg (src/Security/Drbg.h) against the host mbedtls:
 * no output before a seed, too little entropy refused, the same seed gives
 * the same stream and another seed / personalization another, large
 * requests, mixing changes the stream.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <cstring>

#include "../../src/Security/Drbg.h"

void setUp(void) {}
void tearDown(void) {}

static uint8_t entropy[128];

static void fillEntropy(uint8_t seed)
{
    for (size_t i = 0; i < sizeof(entropy); i++)
    {
        entropy[i] = (uint8_t)(i * 37 + seed);
    }
}

static void test_unseeded_fails(void)
{
    Drbg d;
    uint8_t out[16] = {};
    TEST_ASSERT_FALSE(d.seeded());
    TEST_ASSERT_FALSE(d.fill(out, sizeof(out)));
    TEST_ASSERT_FALSE(d.mix(out, sizeof(out)));
    fillEntropy(1);
    TEST_ASSERT_FALSE(d.seed(entropy, Drbg::MIN_ENTROPY - 1, nullptr, 0)); // too little
    TEST_ASSERT_FALSE(d.seed(nullptr, 100, nullptr, 0));
    TEST_ASSERT_FALSE(d.seeded());
}

static void test_deterministic_and_distinct(void)
{
    const uint8_t pers[] = "mac-1";
    uint8_t a[64], b[64], c[64], e[64];
    Drbg d1, d2, d3, d4;
    fillEntropy(1);
    TEST_ASSERT_TRUE(d1.seed(entropy, sizeof(entropy), pers, sizeof(pers)));
    TEST_ASSERT_TRUE(d2.seed(entropy, sizeof(entropy), pers, sizeof(pers)));
    TEST_ASSERT_TRUE(d1.fill(a, sizeof(a)));
    TEST_ASSERT_TRUE(d2.fill(b, sizeof(b)));
    TEST_ASSERT_EQUAL_MEMORY(a, b, sizeof(a));
    // Successive outputs differ
    TEST_ASSERT_TRUE(d1.fill(b, sizeof(b)));
    TEST_ASSERT_TRUE(memcmp(a, b, sizeof(a)) != 0);
    // Other entropy, other personalization: other streams
    fillEntropy(2);
    TEST_ASSERT_TRUE(d3.seed(entropy, sizeof(entropy), pers, sizeof(pers)));
    TEST_ASSERT_TRUE(d3.fill(c, sizeof(c)));
    TEST_ASSERT_TRUE(memcmp(a, c, sizeof(a)) != 0);
    fillEntropy(1);
    const uint8_t pers2[] = "mac-2";
    TEST_ASSERT_TRUE(d4.seed(entropy, sizeof(entropy), pers2, sizeof(pers2)));
    TEST_ASSERT_TRUE(d4.fill(e, sizeof(e)));
    TEST_ASSERT_TRUE(memcmp(a, e, sizeof(a)) != 0);
    // A second seed is refused (the state is never replaced)
    TEST_ASSERT_FALSE(d1.seed(entropy, sizeof(entropy), pers, sizeof(pers)));
}

static void test_large_request_and_mix(void)
{
    Drbg d1, d2;
    fillEntropy(3);
    TEST_ASSERT_TRUE(d1.seed(entropy, sizeof(entropy), nullptr, 0));
    TEST_ASSERT_TRUE(d2.seed(entropy, sizeof(entropy), nullptr, 0));
    static uint8_t big[5000];
    TEST_ASSERT_TRUE(d1.fill(big, sizeof(big))); // above MBEDTLS_CTR_DRBG_MAX_REQUEST
    TEST_ASSERT_TRUE(d2.fill(big, sizeof(big)));
    const uint8_t fresh[32] = {9, 9, 9};
    TEST_ASSERT_TRUE(d1.mix(fresh, sizeof(fresh)));
    uint8_t a[32], b[32];
    TEST_ASSERT_TRUE(d1.fill(a, sizeof(a)));
    TEST_ASSERT_TRUE(d2.fill(b, sizeof(b)));
    TEST_ASSERT_TRUE(memcmp(a, b, sizeof(a)) != 0);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_unseeded_fails);
    RUN_TEST(test_deterministic_and_distinct);
    RUN_TEST(test_large_request_and_mix);
    return UNITY_END();
}
