/**
 * Native unit tests for LinkLog (src/Network/LinkLog.h): every single link
 * transition gets its own line, also after a long quiet period, in a
 * recovery streak at the 10 min cadence and in its fast phase (two
 * transitions per reset, resets at least 30 s apart, any spacing inside);
 * at most five own lines in any minute (a sliding window, also across the
 * old window boundary); a flapping link - also a steady one every 10 s - is
 * summed up once a minute; the flapping ends when the rate is back under
 * the limit after its summary (a burst, then a slower streak; the replay
 * of the recorded hardware failure) or after a minute without transitions
 * (also when the clock aliases after 49.7 days); nothing is lost from the
 * counts; the clock wraps.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <deque>
#include <stdlib.h>

#include "../../src/Network/LinkLog.h"

void setUp(void) {}
void tearDown(void) {}

// Drives LinkLog as Uplink does (poll() every pass, before a transition)
// and checks the bound: own lines in any sliding WINDOW_MS <= BURST
struct Run
{
    LinkLog l;
    uint32_t t = 0;
    uint32_t own = 0, summaries = 0, summed = 0, transitions = 0;
    uint32_t maxOwnInWindow = 0;
    std::deque<uint32_t> ownAt;

    void tick()
    {
        const LinkLog::Summary s = l.poll(t);
        if (s.count)
        {
            summaries++;
            summed += s.count;
            TEST_ASSERT_TRUE(s.spanMs >= LinkLog::WINDOW_MS);
        }
    }
    void flip()
    {
        tick();
        transitions++;
        if (l.transition(t))
        {
            own++;
            ownAt.push_back(t);
            while (t - ownAt.front() >= LinkLog::WINDOW_MS)
            {
                ownAt.pop_front();
            }
            if (ownAt.size() > maxOwnInWindow)
            {
                maxOwnInWindow = ownAt.size();
            }
        }
    }
    // Advance by ms in steps of stepMs (poll at every step)
    void wait(uint32_t ms, uint32_t stepMs = 1000)
    {
        for (uint32_t e = 0; e < ms; e += stepMs)
        {
            t += stepMs;
            tick();
        }
    }
    // for ms: a transition every periodMs, ticks every 1 s
    void flap(uint32_t ms, uint32_t periodMs)
    {
        for (uint32_t e = 0; e < ms; e += periodMs)
        {
            wait(periodMs);
            flip();
        }
    }
    void accounted() const
    {
        TEST_ASSERT_EQUAL_UINT32(transitions, own + summed + l.pending());
        TEST_ASSERT_TRUE(maxOwnInWindow <= LinkLog::BURST);
    }
};

static void test_single_transitions_always_logged(void)
{
    Run r;
    r.flip(); // the first one at t = 0
    TEST_ASSERT_EQUAL_UINT32(1, r.own);
    r.wait(3600000); // a long quiet period
    r.flip();
    TEST_ASSERT_EQUAL_UINT32(2, r.own);
    // A recovery streak at the 10 min cap: down / up 3 s apart per reset,
    // for 24 h - every transition logged, never a summary
    for (int i = 0; i < 144; i++)
    {
        r.wait(597000);
        r.flip();
        r.wait(3000);
        r.flip();
    }
    TEST_ASSERT_EQUAL_UINT32(r.transitions, r.own);
    TEST_ASSERT_EQUAL_UINT32(0, r.summaries);
    TEST_ASSERT_FALSE(r.l.flapping());
}

static void test_fast_phase_resets_logged(void)
{
    // The fast phase: resets 30 s apart (or a little more), down then up at
    // any point before the next reset; 10 resets, many random spacings
    srand(7);
    for (int run = 0; run < 500; run++)
    {
        Run r;
        r.flip(); // the loss that started the streak
        r.wait(30000);
        for (int i = 0; i < 10; i++)
        {
            const uint32_t gap = 30000 + (uint32_t)(rand() % 3) * 1000;  // to the next reset
            const uint32_t up = 1000 + (uint32_t)(rand() % 28) * 1000;  // the link back after
            r.flip();              // down by the reset
            r.wait(up);
            r.flip();              // up
            r.wait(gap - up);
        }
        TEST_ASSERT_EQUAL_UINT32(r.transitions, r.own);
        TEST_ASSERT_EQUAL_UINT32(0, r.summaries);
        r.accounted();
    }
}

static void test_flapping_rate_limited(void)
{
    // A transition every 2 s for 10 min: 300 transitions
    Run r;
    r.flap(600000, 2000);
    TEST_ASSERT_EQUAL_UINT32(300, r.transitions);
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, r.own);
    TEST_ASSERT_TRUE(r.l.flapping());
    TEST_ASSERT_TRUE(r.summaries >= 8 && r.summaries <= 10);
    r.accounted();
    // It stops: the pending count is reported within a minute, then nothing
    const uint32_t before = r.own + r.summaries;
    r.wait(60000);
    TEST_ASSERT_EQUAL_UINT32(0, r.l.pending());
    TEST_ASSERT_EQUAL_UINT32(r.transitions, r.own + r.summed);
    r.wait(600000);
    TEST_ASSERT_TRUE(r.own + r.summaries - before <= 1);
    TEST_ASSERT_FALSE(r.l.flapping()); // ended by poll(), not by the next transition
    // The next single transition gets its own line again
    const uint32_t own = r.own;
    r.flip();
    TEST_ASSERT_EQUAL_UINT32(own + 1, r.own);
}

static void test_steady_10s_flap_summed(void)
{
    // Three down / up cycles per minute (a marginal cable) for an hour:
    // five own lines, then one summary per minute - not 360 lines
    Run r;
    r.flap(3600000, 10000);
    TEST_ASSERT_EQUAL_UINT32(360, r.transitions);
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, r.own);
    TEST_ASSERT_TRUE(r.summaries >= 58 && r.summaries <= 60);
    r.accounted();
    // Slower than the limit (one every 15 s, four per minute) after a quiet
    // minute: all own lines
    r.wait(120000);
    TEST_ASSERT_FALSE(r.l.flapping());
    const uint32_t own = r.own, sums = r.summaries;
    r.flap(3600000, 15000);
    TEST_ASSERT_EQUAL_UINT32(own + 240, r.own);
    TEST_ASSERT_EQUAL_UINT32(sums, r.summaries);
    r.accounted();
}

static void test_window_boundary_double_burst(void)
{
    // The old fixed window's case: one at 0, five at 55..59 s, six at
    // 60..65 s gave 12 own lines in 11 s; now at most five in any minute
    Run r;
    r.flip();
    r.wait(55000);
    for (int i = 0; i < 11; i++)
    {
        r.flip();
        r.wait(1000);
    }
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, r.own);
    TEST_ASSERT_TRUE(r.l.flapping());
    r.wait(130000);
    r.accounted();
    TEST_ASSERT_EQUAL_UINT32(0, r.l.pending());
    // Exactly BURST in a minute: all own, no summary
    Run s;
    for (uint32_t i = 0; i < LinkLog::BURST; i++)
    {
        s.flip();
        s.wait(10000);
    }
    s.wait(120000);
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, s.own);
    TEST_ASSERT_EQUAL_UINT32(0, s.summaries);
    // One more inside the minute is summed, and reported a minute later
    Run u;
    for (uint32_t i = 0; i <= LinkLog::BURST; i++)
    {
        u.flip();
        u.wait(5000);
    }
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, u.own);
    TEST_ASSERT_EQUAL_UINT32(1, u.l.pending());
    u.wait(60000);
    TEST_ASSERT_EQUAL_UINT32(1, u.summaries);
    TEST_ASSERT_EQUAL_UINT32(1, u.summed);
}

static void test_random_bound(void)
{
    // Random bursts and pauses: the bound and the accounting always hold
    srand(11);
    Run r;
    for (int i = 0; i < 20000; i++)
    {
        const int k = rand() % 10;
        r.wait(k < 6 ? 1000 * (1 + rand() % 5) : k < 9 ? 1000 * (10 + rand() % 50) : 1000 * (60 + rand() % 120));
        r.flip();
    }
    r.wait(200000);
    r.accounted();
    TEST_ASSERT_EQUAL_UINT32(0, r.l.pending());
    TEST_ASSERT_TRUE(r.summaries > 0);
}

static void test_wrap_and_alias(void)
{
    // A flap across the wrap: summaries keep coming
    Run r;
    r.t = 0xFFFFFFFFu - 30000;
    r.flip();
    r.flap(600000, 2000);
    TEST_ASSERT_EQUAL_UINT32(LinkLog::BURST, r.own);
    TEST_ASSERT_TRUE(r.summaries >= 8);
    r.wait(120000);
    r.accounted();
    TEST_ASSERT_EQUAL_UINT32(r.transitions, r.own + r.summed);
    const uint32_t own = r.own;
    r.flip();
    TEST_ASSERT_EQUAL_UINT32(own + 1, r.own);
    // A flap, then quiet for 2^32 ms + 30 s (the clock aliases to 30 s
    // after the last transition): poll() ended the flapping long ago, the
    // next transition gets its own line
    Run a;
    a.flap(120000, 2000);
    TEST_ASSERT_TRUE(a.l.flapping());
    a.wait(120000);
    TEST_ASSERT_FALSE(a.l.flapping());
    const uint32_t lastAt = a.t - 120000;
    a.t = lastAt + 30000 - 1000; // poll()s in between happened; land 30 s after it, mod 2^32
    a.wait(1000);
    const uint32_t ownA = a.own;
    a.flip();
    TEST_ASSERT_EQUAL_UINT32(ownA + 1, a.own);
}

static void test_burst_then_under_limit(void)
{
    // A 20 s burst (one every 2 s), then one every 20 s (three a minute,
    // under the limit) for an hour: after the burst's summary every
    // transition has its own line again
    Run r;
    r.flap(20000, 2000);
    TEST_ASSERT_TRUE(r.l.flapping());
    const uint32_t burst = r.transitions;
    r.flap(3600000, 20000);
    r.wait(120000);
    r.accounted();
    TEST_ASSERT_EQUAL_UINT32(1, r.summaries);
    TEST_ASSERT_FALSE(r.l.flapping());
    // Summed: the burst's rest and those up to its summary (60 s, three)
    TEST_ASSERT_TRUE(r.summed <= burst - LinkLog::BURST + 3);
    TEST_ASSERT_TRUE(r.own >= r.transitions - (burst - LinkLog::BURST + 3));
}

static void test_recorded_failure_replay(void)
{
    // The link transitions of a recorded Ethernet hardware failure (M7,
    // s from the first): test resets with a forced start
    // failure (nine transitions in 20 s), then the recovery streak at about
    // three a minute. Reconstructed from the log (the downs it did not
    // show at the resets): 32 transitions. The burst is summed, the streak
    // logged one by one (an earlier rule summed 22 of them)
    static const uint32_t at[] = {0,   1,   2,   3,   15,  17,  19,  51,  75,  77,  107, 108, 158, 160, 190, 192,
                                  238, 240, 270, 302, 350, 352, 382, 414, 462, 464, 494, 555, 603, 605, 755, 757};
    Run r;
    r.t = 1000000;
    const uint32_t t0 = r.t;
    for (uint32_t a : at)
    {
        while (r.t < t0 + a * 1000)
        {
            r.wait(1000);
        }
        r.flip();
    }
    r.wait(200000);
    r.accounted();
    TEST_ASSERT_EQUAL_UINT32(32, r.transitions);
    TEST_ASSERT_EQUAL_UINT32(28, r.own);
    TEST_ASSERT_EQUAL_UINT32(4, r.summed);
    TEST_ASSERT_EQUAL_UINT32(1, r.summaries);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_single_transitions_always_logged);
    RUN_TEST(test_fast_phase_resets_logged);
    RUN_TEST(test_flapping_rate_limited);
    RUN_TEST(test_steady_10s_flap_summed);
    RUN_TEST(test_burst_then_under_limit);
    RUN_TEST(test_recorded_failure_replay);
    RUN_TEST(test_window_boundary_double_burst);
    RUN_TEST(test_random_bound);
    RUN_TEST(test_wrap_and_alias);
    return UNITY_END();
}
