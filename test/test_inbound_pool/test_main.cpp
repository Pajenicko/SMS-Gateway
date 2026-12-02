/**
 * Native tests of the pool between the modem task and the StoreTask
 * (src/Store/InboundPool.h) against a fake store and a fake modem ack
 * queue: offer refused when full or not ready, stored -> acked -> free,
 * a full ack queue retried, a failing store kept and retried without end
 * (never given up, never acknowledged before it is stored).
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <vector>

#include "../../src/Store/InboundPool.h"

using Pool = Store::InboundPool<4, 176>;

struct Fake
{
    bool storeOk = true;
    bool ackRoom = true;
    int stored = 0;
    std::vector<uint16_t> acked; // modem indexes acknowledged
};

static Fake fk;
static bool storeFn(Pool::Slot &)
{
    if (!fk.storeOk)
    {
        return false;
    }
    fk.stored++;
    return true;
}
static bool ackFn(Pool::Slot &s)
{
    if (!fk.ackRoom)
    {
        return false;
    }
    fk.acked.push_back(s.index);
    return true;
}

void setUp(void)
{
    fk = Fake();
}
void tearDown(void) {}

static const uint8_t T[3] = {1, 2, 3};

static void test_offer_limits(void)
{
    static Pool p;
    TEST_ASSERT_EQUAL(-1, p.offer(0, 1, 9, T, 3, false)); // store not ready: the modem keeps it
    TEST_ASSERT_EQUAL(-1, p.offer(0, 1, 9, T, 0, true));
    TEST_ASSERT_EQUAL(-1, p.offer(0, 1, 9, T, 177, true));
    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_TRUE(p.offer(0, (uint16_t)i, 9, T, 3, true) >= 0);
    }
    TEST_ASSERT_EQUAL(-1, p.offer(0, 9, 9, T, 3, true)); // full
    TEST_ASSERT_EQUAL_UINT32(4, p.used());
    p.unclaim(2);
    TEST_ASSERT_EQUAL_UINT32(3, p.used());
}

static void test_store_then_ack(void)
{
    static Pool p;
    const int i = p.offer(0, 7, 9, T, 3, true);
    TEST_ASSERT_TRUE(p.process((size_t)i, 0, storeFn, ackFn));
    TEST_ASSERT_EQUAL(1, fk.stored);
    TEST_ASSERT_EQUAL_UINT32(1, fk.acked.size());
    TEST_ASSERT_EQUAL_UINT16(7, fk.acked[0]);
    TEST_ASSERT_EQUAL_UINT32(0, p.used());
    TEST_ASSERT_FALSE(p.process((size_t)i, 0, storeFn, ackFn)); // not queued any more
}

static void test_ack_queue_full(void)
{
    static Pool p;
    fk.ackRoom = false;
    const int i = p.offer(0, 3, 9, T, 3, true);
    p.process((size_t)i, 1000, storeFn, ackFn);
    TEST_ASSERT_EQUAL(1, fk.stored);
    TEST_ASSERT_EQUAL_UINT8(Pool::ACK_PENDING, p.slot((size_t)i).state.load());
    TEST_ASSERT_FALSE(p.retry(1100, storeFn, ackFn)); // not due yet
    fk.ackRoom = true;
    TEST_ASSERT_TRUE(p.retry(1000 + Pool::ACK_RETRY_MS, storeFn, ackFn));
    TEST_ASSERT_EQUAL(1, fk.stored); // stored once, acked once
    TEST_ASSERT_EQUAL_UINT32(1, fk.acked.size());
    TEST_ASSERT_EQUAL_UINT32(0, p.used());
}

static void test_failing_store_never_given_up(void)
{
    static Pool p;
    fk.storeOk = false;
    const int i = p.offer(0, 5, 9, T, 3, true);
    uint32_t t = 0;
    p.process((size_t)i, t, storeFn, ackFn);
    // 100 retries (50 min): kept, never acknowledged
    for (int k = 0; k < 100; k++)
    {
        t += Pool::RETRY_MS;
        TEST_ASSERT_TRUE(p.retry(t, storeFn, ackFn));
        TEST_ASSERT_EQUAL_UINT8(Pool::RETRY, p.slot((size_t)i).state.load());
        TEST_ASSERT_EQUAL_UINT32(0, fk.acked.size());
    }
    TEST_ASSERT_EQUAL_UINT32(101, p.slot((size_t)i).tries);
    // The pool fills up: the modem keeps the rest
    for (int k = 0; k < 3; k++)
    {
        p.process((size_t)p.offer(0, (uint16_t)(10 + k), 9, T, 3, true), t, storeFn, ackFn);
    }
    TEST_ASSERT_EQUAL(-1, p.offer(0, 20, 9, T, 3, true));
    // The store recovers: all four stored and acknowledged
    fk.storeOk = true;
    t += Pool::RETRY_MS;
    TEST_ASSERT_TRUE(p.retry(t, storeFn, ackFn));
    TEST_ASSERT_EQUAL(4, fk.stored);
    TEST_ASSERT_EQUAL_UINT32(4, fk.acked.size());
    TEST_ASSERT_EQUAL_UINT32(0, p.used());
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_offer_limits);
    RUN_TEST(test_store_then_ack);
    RUN_TEST(test_ack_queue_full);
    RUN_TEST(test_failing_store_never_given_up);
    return UNITY_END();
}
