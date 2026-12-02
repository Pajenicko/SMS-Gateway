/**
 * Native tests of the write-job slots of the REST API
 * (src/Store/WriteSlots.h) with a counting allocator: the three sides
 * (the AsyncTCP task submitting, the StoreTask running, the loop task
 * answering / cancelling at the deadline / dropping a gone client /
 * abandoning) are driven step by step in random orders. After every
 * schedule every body block was freed exactly once, none twice, no slot
 * is lost (all FREE once the sides are done) and a cancelled job was
 * never run.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <random>
#include <set>

#include "../../src/Store/WriteSlots.h"

struct Params
{
    int tag = 0;
};
struct Reply
{
    int status = 0;
};

// Counting allocator: every block handed out, every free checked
static std::set<void *> live;
static long frees = 0, doubleFrees = 0;
static void *alloc()
{
    void *p = malloc(16);
    live.insert(p);
    return p;
}
static void countingFree(void *p)
{
    frees++;
    if (!live.erase(p))
    {
        doubleFrees++;
        return;
    }
    free(p);
}

using Slots = Store::WriteSlots<2, Params, Reply, 32>;

void setUp(void)
{
    live.clear();
    frees = doubleFrees = 0;
}
void tearDown(void) {}

static void test_basic_paths(void)
{
    Slots s(countingFree);
    // submit -> run -> done -> release
    void *b = alloc();
    const int i = s.submit(Params(), b, (char *)b, 4);
    TEST_ASSERT_EQUAL(0, i);
    TEST_ASSERT_TRUE(s.begin(i));
    s.finish(i);
    TEST_ASSERT_TRUE(s.done(i));
    TEST_ASSERT_TRUE(live.empty()); // the body freed by the task
    s.release(i);
    TEST_ASSERT_EQUAL(Slots::FREE, s.state(i));
    // cancelled while pending: the task frees it, never runs it
    b = alloc();
    const int j = s.submit(Params(), b, (char *)b, 4);
    TEST_ASSERT_TRUE(s.cancel(j));
    TEST_ASSERT_FALSE(s.begin(j));
    TEST_ASSERT_TRUE(live.empty());
    TEST_ASSERT_EQUAL(Slots::FREE, s.state(j));
    // cancel loses once it runs; abandon during WRITING frees it at the end (the M4 nit)
    b = alloc();
    const int k = s.submit(Params(), b, (char *)b, 4);
    TEST_ASSERT_TRUE(s.begin(k));
    TEST_ASSERT_FALSE(s.cancel(k));
    s.abandon(k);
    TEST_ASSERT_EQUAL(Slots::ABANDONED, s.state(k));
    s.finish(k);
    TEST_ASSERT_EQUAL(Slots::FREE, s.state(k));
    TEST_ASSERT_TRUE(live.empty());
    // full: the caller keeps its block
    void *x = alloc(), *y = alloc(), *z = alloc();
    TEST_ASSERT_TRUE(s.submit(Params(), x, (char *)x, 4) >= 0);
    TEST_ASSERT_TRUE(s.submit(Params(), y, (char *)y, 4) >= 0);
    TEST_ASSERT_EQUAL(-1, s.submit(Params(), z, (char *)z, 4));
    countingFree(z);
    // unsubmit: back to the caller, nothing freed by the slots
    s.abandon(0);
    s.abandon(1);
    TEST_ASSERT_FALSE(s.begin(0));
    TEST_ASSERT_FALSE(s.begin(1));
    void *u = alloc();
    const int m = s.submit(Params(), u, (char *)u, 4);
    s.unsubmit(m);
    TEST_ASSERT_EQUAL(Slots::FREE, s.state(m));
    TEST_ASSERT_EQUAL(1u, live.size()); // still the caller's
    countingFree(u);
    // no body
    const int n = s.submit(Params(), nullptr, nullptr, 0);
    TEST_ASSERT_TRUE(s.begin(n));
    s.finish(n);
    s.abandon(n); // DONE -> FREE
    TEST_ASSERT_EQUAL(Slots::FREE, s.state(n));
    TEST_ASSERT_EQUAL(0, doubleFrees);
    TEST_ASSERT_TRUE(live.empty());
}

// A request as the loop task sees it
struct Req
{
    int slot = -1;
    bool ran = false;
    bool answered = false; // the caller is finished with it
    int age = 0;
    bool gone = false;      // the client disconnected
    bool parkFails = false; // park() failed after the submit (abandon at once)
};

static void test_random_schedules(void)
{
    std::mt19937 rng(20261125);
    long jobs = 0, cancelled = 0, abandonedWriting = 0, ranCancelled = 0;
    for (int run = 0; run < 3000; run++)
    {
        Slots s(countingFree);
        std::deque<int> queue;           // the task's queue of slot indexes
        std::map<int, Req> reqs;         // by request number
        std::map<int, int> slotOwner;    // slot -> request (for "never run when cancelled")
        std::set<int> cancelledSlots;
        int running = -1;                // the slot the task is in (begin done, finish not yet)
        int nextReq = 0;
        const int steps = 40 + (int)(rng() % 80);
        for (int step = 0; step < steps || !queue.empty() || running >= 0 || !reqs.empty(); step++)
        {
            if (step > 2000)
            {
                TEST_FAIL_MESSAGE("schedule did not settle");
            }
            const int who = (int)(rng() % 3);
            if (who == 0 && step < steps)
            {
                // AsyncTCP: a new request
                void *b = (rng() % 4) ? alloc() : nullptr;
                const int i = s.submit(Params(), b, (char *)b, b ? 4 : 0);
                if (i < 0)
                {
                    if (b)
                    {
                        countingFree(b); // busy: the caller (the library) frees its own block
                    }
                    continue;
                }
                queue.push_back(i);
                jobs++;
                Req r;
                r.slot = i;
                r.parkFails = rng() % 20 == 0;
                cancelledSlots.erase(i);
                if (r.parkFails)
                {
                    // ApiServer::write(): cancel, else abandon
                    if (s.cancel(i))
                    {
                        cancelled++;
                        cancelledSlots.insert(i);
                    }
                    else
                    {
                        s.abandon(i);
                    }
                    continue; // nobody waits for it
                }
                slotOwner[i] = nextReq;
                reqs[nextReq++] = r;
            }
            else if (who == 1)
            {
                // StoreTask: finish the running job, or take the next one
                if (running >= 0 && rng() % 2)
                {
                    if (rng() % 2)
                    {
                        s.bodyDone(running);
                    }
                    s.slot((size_t)running).reply.status = 202;
                    s.finish(running);
                    running = -1;
                }
                else if (running < 0 && !queue.empty())
                {
                    const int i = queue.front();
                    queue.pop_front();
                    if (s.begin(i))
                    {
                        if (cancelledSlots.count(i))
                        {
                            ranCancelled++;
                        }
                        running = i;
                    }
                }
            }
            else if (!reqs.empty())
            {
                // loop task: one waiting request
                auto it = reqs.begin();
                std::advance(it, (long)(rng() % reqs.size()));
                Req &r = it->second;
                r.age++;
                if (!r.gone && rng() % 15 == 0)
                {
                    r.gone = true;
                }
                const bool done = s.done(r.slot);
                if (r.gone)
                {
                    // pump(): cancel a pending job, drop a done one, wait for one being written -
                    // or (randomly) abandon it at once
                    if (s.cancel(r.slot))
                    {
                        cancelled++;
                        cancelledSlots.insert(r.slot);
                        r.answered = true;
                    }
                    else if (done)
                    {
                        s.release(r.slot);
                        r.answered = true;
                    }
                    else if (rng() % 2)
                    {
                        if (s.state(r.slot) == Slots::WRITING)
                        {
                            abandonedWriting++;
                        }
                        s.abandon(r.slot);
                        r.answered = true;
                    }
                }
                else if (done)
                {
                    s.release(r.slot); // the reply sent
                    r.answered = true;
                }
                else if (r.age > 6 && s.cancel(r.slot))
                {
                    cancelled++; // the 5 s deadline: 503 timeout, nothing written
                    cancelledSlots.insert(r.slot);
                    r.answered = true;
                }
                if (r.answered)
                {
                    reqs.erase(it);
                }
            }
        }
        // Every side is done: no slot lost, no block leaked or freed twice
        for (size_t i = 0; i < Slots::size(); i++)
        {
            TEST_ASSERT_EQUAL_MESSAGE(Slots::FREE, s.state((int)i), "a slot was lost");
        }
        TEST_ASSERT_TRUE_MESSAGE(live.empty(), "a body block leaked");
        TEST_ASSERT_EQUAL(0, doubleFrees);
        TEST_ASSERT_EQUAL(0, ranCancelled);
    }
    // the schedules reached every path
    TEST_ASSERT_TRUE(jobs > 10000);
    TEST_ASSERT_TRUE(cancelled > 100);
    TEST_ASSERT_TRUE(abandonedWriting > 10);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_basic_paths);
    RUN_TEST(test_random_schedules);
    return UNITY_END();
}
