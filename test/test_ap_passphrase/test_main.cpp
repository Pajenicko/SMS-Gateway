/**
 * Native unit tests for ApPassphrase (src/Network/ApPassphrase.h): length,
 * alphabet, the rejection of biased RNG values, validation of a stored value.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <cstring>
#include <random>
#include <vector>

#include "../../src/Network/ApPassphrase.h"

using namespace ApPassphrase;

void setUp(void) {}
void tearDown(void) {}

static void test_form(void)
{
    std::mt19937 gen(42);
    std::vector<int> seen(ALPHABET_SIZE, 0);
    for (int n = 0; n < 2000; n++)
    {
        char p[LENGTH + 1];
        TEST_ASSERT_TRUE(generate([&gen](uint32_t &v) { v = (uint32_t)gen(); return true; }, p));
        TEST_ASSERT_EQUAL_size_t(LENGTH, strlen(p));
        TEST_ASSERT_TRUE(valid(p));
        for (size_t i = 0; i < LENGTH; i++)
        {
            const char *at = strchr(ALPHABET, p[i]);
            TEST_ASSERT_NOT_NULL(at);
            seen[at - ALPHABET]++;
        }
    }
    // Every character occurs, none far from the mean (32000 / 31 = 1032)
    for (int c : seen)
    {
        TEST_ASSERT_TRUE(c > 850 && c < 1220);
    }
    // No look-alikes
    for (char bad : {'0', 'o', '1', 'l', 'i', 'O', 'I'})
    {
        TEST_ASSERT_NULL(memchr(ALPHABET, bad, ALPHABET_SIZE));
    }
}

static void test_biased_values_redrawn(void)
{
    // The top values (>= the last multiple of 31) are drawn again
    uint32_t values[] = {UINT32_MAX, UINT32_MAX - 1, 0};
    size_t k = 0;
    char p[LENGTH + 1];
    TEST_ASSERT_TRUE(generate([&](uint32_t &v) { v = values[k < 2 ? k++ : 2]; return true; }, p));
    TEST_ASSERT_EQUAL_size_t(2, k);
    for (size_t i = 0; i < LENGTH; i++)
    {
        TEST_ASSERT_EQUAL('a', p[i]); // 0 % 31 = 'a'
    }
}

static void test_no_randomness_fails(void)
{
    char p[LENGTH + 1];
    int calls = 0;
    TEST_ASSERT_FALSE(generate([&](uint32_t &v) { v = 0; return ++calls < 5; }, p));
    TEST_ASSERT_EQUAL_STRING("", p); // nothing half-made is left
}

static void test_valid(void)
{
    TEST_ASSERT_TRUE(valid("abcdefghjkmnpqrs"));
    TEST_ASSERT_FALSE(valid("abcdefghjkmnpqr"));   // 15
    TEST_ASSERT_FALSE(valid("abcdefghjkmnpqrst")); // 17
    TEST_ASSERT_FALSE(valid("abcdefghjkmnpqr0"));  // not in the alphabet
    TEST_ASSERT_FALSE(valid(""));
    TEST_ASSERT_FALSE(valid(nullptr));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_form);
    RUN_TEST(test_biased_values_redrawn);
    RUN_TEST(test_no_randomness_fails);
    RUN_TEST(test_valid);
    return UNITY_END();
}
