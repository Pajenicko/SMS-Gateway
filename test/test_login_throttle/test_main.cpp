/**
 * Native unit tests for LoginThrottle (src/Web/LoginThrottle.h): per-address
 * lock after repeated wrong passwords, expiry, the table that never evicts
 * addresses with recent failures, the global spacing - with an injected
 * clock.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include "../../src/Web/LoginThrottle.h"
#include "../../src/Web/PasswordCheck.h"

#include <cstring>

void setUp(void) {}
void tearDown(void) {}

using F = LoginThrottle::Failure;
static const uint32_t A = 0x0A000001, B = 0x0A000002;

static void test_lock_after_five(void)
{
    LoginThrottle t;
    uint64_t now = 1000000;
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(A, now));
    TEST_ASSERT_EQUAL((int)F::First, (int)t.recordFailure(A, now));
    for (int i = 0; i < 3; i++)
    {
        now += 2000;
        TEST_ASSERT_EQUAL((int)F::Again, (int)t.recordFailure(A, now));
        TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(A, now + 1000));
    }
    now += 2000;
    TEST_ASSERT_EQUAL((int)F::Locked, (int)t.recordFailure(A, now));
    TEST_ASSERT_EQUAL_UINT32(60, t.lockedFor(A, now + 1));
    TEST_ASSERT_EQUAL_UINT32(60, t.ownLockFor(A, now + 1));
    TEST_ASSERT_EQUAL_UINT32(1, t.lockedFor(A, now + 59500));
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(A, now + 60000));
    // Another address is not locked (past the 1 s spacing)
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(B, now + 1000));
}

static void test_failures_expire_and_success_clears(void)
{
    LoginThrottle t;
    uint64_t now = 5000000;
    for (int i = 0; i < 4; i++)
    {
        t.recordFailure(A, now += 2000);
    }
    // More than LOCK_MS later the old failures are forgotten
    now += LoginThrottle::LOCK_MS + 1;
    TEST_ASSERT_EQUAL((int)F::First, (int)t.recordFailure(A, now));
    for (int i = 0; i < 3; i++)
    {
        t.recordFailure(A, now += 2000);
    }
    t.success(A, now += 2000);
    TEST_ASSERT_EQUAL((int)F::First, (int)t.recordFailure(A, now += 2000));
}

static void test_table_never_evicts_recent_failures(void)
{
    LoginThrottle t;
    uint64_t now = 9000000;
    for (uint32_t i = 0; i < LoginThrottle::MAX_CLIENTS; i++)
    {
        t.recordFailure(0x0B000000 + i, now += 2000);
    }
    // Table full of recent failures: a new address gets the 1 s spacing only
    now += 1500;
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(0x0C000001, now));
    t.recordFailure(0x0C000001, now);
    TEST_ASSERT_EQUAL_UINT32(1, t.lockedFor(0x0C000002, now + 500));
    TEST_ASSERT_EQUAL_UINT32(0, t.ownLockFor(0x0C000001, now + 500)); // never locked: not tracked
    // The tracked addresses kept their counts
    for (int i = 0; i < 3; i++)
    {
        t.recordFailure(0x0B000000, now += 2000);
    }
    TEST_ASSERT_EQUAL((int)F::Locked, (int)t.recordFailure(0x0B000000, now += 2000));
    // Once their failures expire the entries are reused
    now += LoginThrottle::LOCK_MS + 10000;
    TEST_ASSERT_EQUAL((int)F::First, (int)t.recordFailure(0x0D000001, now));
}

static void test_global_spacing(void)
{
    LoginThrottle t;
    uint64_t now = 20000000;
    for (uint32_t i = 0; i < LoginThrottle::GLOBAL_LIMIT; i++)
    {
        t.recordFailure(0x0E000000 + (i % 4), now += 1100);
    }
    TEST_ASSERT_EQUAL_UINT32(1, t.lockedFor(B, now + 500));
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(B, now + 1000));
    // A new minute window resets the global count
    now += LoginThrottle::GLOBAL_WINDOW_MS + 1;
    t.recordFailure(0x0E000009, now);
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(B, now + 500));
}

// A hash that could not run (low memory) is not a wrong password: the
// throttle never counts it, however often it happens
static void test_password_check_outcomes(void)
{
    const char *stored = "pbkdf2$10000$aa$0123";
    const size_t n = strlen(stored);
    TEST_ASSERT_EQUAL(PasswordCheck::Match, comparePasswordHash(stored, n, stored, n, true));
    TEST_ASSERT_EQUAL(PasswordCheck::Mismatch, comparePasswordHash(stored, n, "pbkdf2$10000$aa$0124", n, true));
    TEST_ASSERT_EQUAL(PasswordCheck::Mismatch, comparePasswordHash(stored, n, "", 0, true));
    TEST_ASSERT_EQUAL(PasswordCheck::Unavailable, comparePasswordHash(stored, n, "", 0, false));
    TEST_ASSERT_EQUAL(PasswordCheck::Unavailable, comparePasswordHash(stored, n, stored, n, false));
    TEST_ASSERT_TRUE(countsAsFailure(PasswordCheck::Mismatch));
    TEST_ASSERT_FALSE(countsAsFailure(PasswordCheck::Match));
    TEST_ASSERT_FALSE(countsAsFailure(PasswordCheck::Unavailable));

    LoginThrottle t;
    for (int k = 0; k < 20; k++)
    {
        const PasswordCheck c = comparePasswordHash(stored, n, "", 0, false);
        if (countsAsFailure(c))
        {
            t.recordFailure(A, 1000 + k);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(0, t.lockedFor(A, 2000));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_lock_after_five);
    RUN_TEST(test_failures_expire_and_success_clears);
    RUN_TEST(test_table_never_evicts_recent_failures);
    RUN_TEST(test_global_spacing);
    RUN_TEST(test_password_check_outcomes);
    return UNITY_END();
}
