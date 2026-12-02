/**
 * Native unit tests for HeapWatch (src/Hardware/HeapWatch.h): restart after
 * 15 minutes of a fragmented heap, at most three in a row, give up, and the
 * counter cleared after an hour of a healthy heap - with an injected clock.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include "../../src/Hardware/HeapWatch.h"

void setUp(void) {}
void tearDown(void) {}

using A = HeapWatch::Action;
static const size_t LOW = 4000, OK = 40000;
static const uint32_t MIN = 60000;

static void test_restart_after_15_min(void)
{
    HeapWatch w;
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(OK, 1000, 0));
    TEST_ASSERT_EQUAL((int)A::WentLow, (int)w.step(LOW, 2000, 0));
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(LOW, 2000 + 15 * MIN, 0));
    TEST_ASSERT_EQUAL((int)A::Restart, (int)w.step(LOW, 2002 + 15 * MIN, 0)); // lowSince is 2001 (odd: 0 = none)
    // A short recovery restarts the 15 minutes
    HeapWatch v;
    v.step(LOW, 0, 0);
    v.step(OK, 10 * MIN, 0);
    TEST_ASSERT_EQUAL((int)A::WentLow, (int)v.step(LOW, 11 * MIN, 0));
    TEST_ASSERT_EQUAL((int)A::None, (int)v.step(LOW, 25 * MIN, 0));
}

static void test_give_up_after_three(void)
{
    HeapWatch w; // after the third restart in a row (counter from RTC memory)
    w.step(LOW, 0, 3);
    TEST_ASSERT_EQUAL((int)A::GiveUp, (int)w.step(LOW, 16 * MIN, 3));
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(LOW, 30 * MIN, 3)); // logged once
    // Healthy for an hour: cleared (the caller zeroes the counter)
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(OK, 31 * MIN, 3));
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(OK, 91 * MIN, 3));
    TEST_ASSERT_EQUAL((int)A::Cleared, (int)w.step(OK, 91 * MIN + 2, 3));
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(OK, 100 * MIN, 0));
    // After a clear it may restart again
    w.step(LOW, 200 * MIN, 0);
    TEST_ASSERT_EQUAL((int)A::Restart, (int)w.step(LOW, 216 * MIN, 0));
}

static void test_no_clear_without_restarts(void)
{
    HeapWatch w;
    w.step(OK, 0, 0);
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(OK, 200 * MIN, 0));
}

static void test_wrap(void)
{
    HeapWatch w;
    w.step(LOW, 0xFFFF0000u, 0);
    TEST_ASSERT_EQUAL((int)A::None, (int)w.step(LOW, 0x00010000u, 0)); // 131 s later
    TEST_ASSERT_EQUAL((int)A::Restart, (int)w.step(LOW, 0xFFFF0000u + 15 * MIN + 2, 0));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_restart_after_15_min);
    RUN_TEST(test_give_up_after_three);
    RUN_TEST(test_no_clear_without_restarts);
    RUN_TEST(test_wrap);
    return UNITY_END();
}
