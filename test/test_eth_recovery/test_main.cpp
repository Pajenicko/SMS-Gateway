/**
 * Native unit tests for EthRecovery (src/Network/EthRecovery.h): the
 * phantom link (up, nothing received; its signature: up within 5 s of the
 * loss, or our own frames echoed) is reset after 30 s (65 s without the
 * signature, so 30 s LLDP / EAPOL alone never trigger it), ten times 30 s
 * apart, then with a doubling backoff up to 10 min; a slow but working
 * network (spanning tree, 802.1X / MAB, a slow DHCP server: frames arrive,
 * the address comes late) is never reset; no address with frames arriving
 * only after 3 min; a link lost and not back after 30 s; a board without a
 * cable never; a static address only once its gateway has answered, and a
 * second unsuccessful reset there goes to the 10 min interval; a router
 * outage costs nothing; a healthy minute ends a streak; the clock wraps.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <vector>

#include "../../src/Network/EthRecovery.h"

using namespace EthRecovery;

void setUp(void) {}
void tearDown(void) {}

// A simulated port and PHY, stepped once a second
struct Sim
{
    Policy p;
    uint32_t t = 0;
    uint32_t rx = 0;
    bool link = false, ip = false, staticIp = false, gw = false;
    bool frames = false;            // the link delivers frames (one every 2 s)
    uint32_t periodMs = 0;          // instead: one frame every periodMs (+ jitter), e.g. LLDP / EAPOL only
    uint32_t jitterMs = 0;
    uint32_t nextFrame = 0;
    uint32_t own = 0;
    bool echo = false;              // our own frames come back now and then (the phantom)
    bool busy = false;
    std::vector<uint32_t> resets;   // times of the resets
    std::vector<Reason> reasons;
    // Runs for `s` seconds; `onReset` reacts to a reset (the bench: link down for 3 s, then the state back)
    template <typename F> void run(uint32_t s, F onReset)
    {
        for (uint32_t k = 0; k < s; k++, t += 1000)
        {
            if (link && frames && (t / 1000) % 2 == 0)
            {
                rx++;
            }
            if (link && periodMs && (int32_t)(t - nextFrame) >= 0)
            {
                rx++;
                static uint32_t seed = 12345;
                seed = seed * 1103515245u + 12345u;
                nextFrame = t + periodMs + (jitterMs ? (seed >> 8) % (2 * jitterMs) : 0) - jitterMs;
            }
            if (link && echo && (t / 1000) % 7 == 0)
            {
                own++;
            }
            Input in;
            in.link = link;
            in.hasIp = ip;
            in.staticIp = staticIp;
            in.gatewayResolved = gw;
            in.rxFrames = rx;
            in.rxOwn = own;
            in.resetRunning = busy;
            if (p.step(in, t) == Action::ResetPhy)
            {
                resets.push_back(t);
                reasons.push_back(p.lastReason());
                onReset(*this);
            }
        }
    }
    void run(uint32_t s)
    {
        run(s, [](Sim &) {});
    }
};

static void test_healthy_link_never_touched(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(7200);
    TEST_ASSERT_EQUAL(0, (int)s.resets.size());
    // a static address whose gateway never answered, on a LAN with some traffic: nothing done
    Sim q;
    q.link = q.ip = q.staticIp = q.frames = true;
    q.run(7200);
    TEST_ASSERT_EQUAL(0, (int)q.resets.size());
}

static void test_never_linked_board_never_reset(void)
{
    Sim s; // no cable from boot (WiFi only)
    s.run(6 * 3600);
    TEST_ASSERT_EQUAL(0, (int)s.resets.size());
}

// Spanning tree (forwarding after 30 s), 802.1X then MAB (90-120 s), a slow DHCP server: the switch delivers
// frames (BPDUs, EAPOL, broadcasts) from the link-up on, the address comes late - never a reset
static void slowNetwork(uint32_t addressAfterS)
{
    Sim s;
    s.link = s.frames = true;
    s.run(addressAfterS);
    s.ip = true;
    s.run(3600);
    TEST_ASSERT_EQUAL_MESSAGE(0, (int)s.resets.size(), "slow network reset");
}

static void test_slow_networks_never_reset(void)
{
    slowNetwork(33);
    slowNetwork(93);
    slowNetwork(123);
    slowNetwork(175);
}

// The bench sequence: the phantom link (up, nothing received); a reset takes the link down for 3 s and it
// comes back as the phantom again, until the port is back
static void phantomAgain(Sim &s)
{
    s.link = false;
    s.run(3);
    s.link = true;
    s.echo = true; // the phantom echoes our own broadcasts (bench: rxOwn rises)
}

// The bench: the port goes down, 2 s later the PHY reports the phantom link
static void phantomStarts(Sim &s)
{
    s.link = s.ip = s.frames = false;
    s.run(2);
    s.link = s.echo = true;
}

static void test_phantom_link_fast_then_backoff(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    phantomStarts(s); // the link-up 2 s after the loss: the signature, 30 s
    s.run(2400, phantomAgain);
    TEST_ASSERT_TRUE(s.resets.size() >= 14);
    TEST_ASSERT_EQUAL_UINT32(132000, s.resets[0]); // 30 s after the phantom's link-up (t = 102 s)
    TEST_ASSERT_EQUAL(Reason::Silent, s.reasons[0]);
    for (size_t k = 1; k < FAST_TRIES; k++)
    {
        // 30 s of silence from the link-up after the reset (the link was down 3 s)
        TEST_ASSERT_UINT32_WITHIN(4000, 32000, s.resets[k] - s.resets[k - 1]);
    }
    TEST_ASSERT_EQUAL_UINT32(60000, s.resets[10] - s.resets[9]);
    TEST_ASSERT_EQUAL_UINT32(120000, s.resets[11] - s.resets[10]);
    TEST_ASSERT_EQUAL_UINT32(240000, s.resets[12] - s.resets[11]);
}

static void test_phantom_recovered_when_the_port_returns(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    phantomStarts(s);
    s.run(60, phantomAgain); // port down 60 s: resets meanwhile
    const size_t before = s.resets.size();
    // the port returns: the next reset brings the real link (frames, address 10 s later)
    s.run(40, [](Sim &x) {
        x.link = false;
        x.run(3);
        x.link = x.frames = true;
        x.run(10);
        x.ip = true;
    });
    TEST_ASSERT_EQUAL(before + 1, s.resets.size());
    s.run(3600);
    TEST_ASSERT_EQUAL(before + 1, s.resets.size());
    TEST_ASSERT_EQUAL_UINT32(0, s.p.streak()); // a healthy minute ended the streak
}

static void test_no_address_with_frames_fallback(void)
{
    Sim s;
    s.link = s.frames = true; // a working link, no DHCP server
    s.run(1000);
    TEST_ASSERT_TRUE(s.resets.size() >= 4);
    TEST_ASSERT_EQUAL_UINT32(NO_IP_MS, s.resets[0]);
    TEST_ASSERT_EQUAL(Reason::NoIp, s.reasons[0]);
    TEST_ASSERT_EQUAL_UINT32(NO_IP_MS, s.resets[1] - s.resets[0]); // the fallback time from each reset
}

static void test_lost_link_down_after_30_s(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    s.link = s.ip = false; // the port gone for good (or the PHY never links again)
    s.run(3 * 3600);
    TEST_ASSERT_EQUAL_UINT32(130000, s.resets[0]);
    TEST_ASSERT_EQUAL(Reason::Down, s.reasons[0]);
    for (size_t k = 1; k < FAST_TRIES; k++)
    {
        TEST_ASSERT_EQUAL_UINT32(30000, s.resets[k] - s.resets[k - 1]);
    }
    // then 60, 120, 240, 480 s and the 10 min cap
    const size_t n = s.resets.size();
    TEST_ASSERT_TRUE(n > 16);
    TEST_ASSERT_EQUAL_UINT32(480000, s.resets[13] - s.resets[12]);
    for (size_t k = 14; k < n; k++)
    {
        TEST_ASSERT_EQUAL_UINT32(BACKOFF_MAX_MS, s.resets[k] - s.resets[k - 1]);
    }
}

static void test_reset_that_leaves_the_link_down(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    phantomStarts(s);
    // the first reset clears the phantom link, but the PHY then never completes auto-negotiation
    s.run(80, [](Sim &x) { x.link = false; });
    TEST_ASSERT_EQUAL(2, (int)s.resets.size());
    TEST_ASSERT_EQUAL(Reason::Down, s.reasons[1]);
    TEST_ASSERT_UINT32_WITHIN(1000, 30500, s.resets[1] - s.resets[0]); // not 2 min: inside the streak
}

static void test_static_address(void)
{
    // the gateway answered once, then the phantom link: reset after 30 s; a second unsuccessful one goes to
    // the 10 min interval
    Sim s;
    s.link = s.ip = s.staticIp = s.frames = s.gw = true;
    s.run(100);
    s.gw = false;
    s.link = s.frames = false;
    s.run(2);
    s.link = true; // the phantom (the static address stays)
    s.run(1800, phantomAgain);
    TEST_ASSERT_TRUE(s.resets.size() >= 3);
    TEST_ASSERT_EQUAL_UINT32(132000, s.resets[0]);
    TEST_ASSERT_UINT32_WITHIN(4000, 32000, s.resets[1] - s.resets[0]);
    TEST_ASSERT_EQUAL_UINT32(BACKOFF_MAX_MS, s.resets[2] - s.resets[1]);
}

static void test_router_outage_costs_nothing(void)
{
    // DHCP: the lease stays, the router is gone, the LAN still talks
    Sim d;
    d.link = d.ip = d.frames = true;
    d.run(7200);
    TEST_ASSERT_EQUAL(0, (int)d.resets.size());
    // static: the gateway answered, then stops; LAN clients keep sending
    Sim s;
    s.link = s.ip = s.staticIp = s.frames = s.gw = true;
    s.run(100);
    s.gw = false;
    s.run(7200);
    TEST_ASSERT_EQUAL(0, (int)s.resets.size());
}

static void test_flap_under_the_healthy_minute_keeps_the_streak(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    phantomStarts(s);
    s.run(31, phantomAgain); // one reset
    TEST_ASSERT_EQUAL_UINT32(1, s.p.streak());
    s.ip = s.frames = true;
    s.run(59); // healthy, but under a minute
    TEST_ASSERT_EQUAL_UINT32(1, s.p.streak());
    phantomStarts(s);
    s.run(40, phantomAgain);
    TEST_ASSERT_EQUAL_UINT32(2, s.p.streak()); // the same streak continued
    s.ip = s.frames = true;
    s.run(61);
    TEST_ASSERT_EQUAL_UINT32(0, s.p.streak());
    TEST_ASSERT_EQUAL_UINT32(BACKOFF_FIRST_MS, s.p.backoffMs());
}

static void test_clock_wrap(void)
{
    Sim s;
    s.t = 0xFFFFFFFFu - 100000;
    s.link = s.ip = s.frames = true;
    s.run(50);
    phantomStarts(s);
    s.run(200, phantomAgain);
    TEST_ASSERT_TRUE(s.resets.size() >= 3);
    TEST_ASSERT_UINT32_WITHIN(4000, 32000, s.resets[1] - s.resets[0]);
    TEST_ASSERT_UINT32_WITHIN(4000, 32000, s.resets[2] - s.resets[1]);
}

// Only LLDP / 802.1X EAPOL every 30 s (+-2 s jitter, or 31 s) until the address at 93 / 123 s, after a slow
// replug (no signature): never reset
static void periodicOnly(uint32_t periodMs, uint32_t jitterMs, uint32_t addressAfterS, bool boot)
{
    Sim s;
    if (!boot)
    {
        s.link = s.ip = s.frames = true;
        s.run(100);
        s.link = s.ip = s.frames = false;
        s.run(20); // replugged after 20 s
    }
    s.link = true;
    s.periodMs = periodMs;
    s.jitterMs = jitterMs;
    s.nextFrame = s.t + periodMs;
    s.run(addressAfterS);
    s.ip = true;
    s.run(1800);
    TEST_ASSERT_EQUAL_MESSAGE(0, (int)s.resets.size(), "reset on a port with 30 s control frames only");
}

static void test_periodic_control_frames_only(void)
{
    periodicOnly(30000, 0, 93, false);
    periodicOnly(30000, 2000, 93, false);
    periodicOnly(31000, 0, 123, false);
    periodicOnly(31000, 2000, 123, true);
}

// A quick flap (a re-plug, a bounced port) on a port whose only frames are LLDP / EAPOL every 31 s: the
// first foreign frame clears the signature - no reset, also not by the 30 s window
static void test_quick_flap_then_31_s_control_frames(void)
{
    for (uint32_t address : {93u, 123u})
    {
        Sim s;
        s.link = s.ip = s.frames = true;
        s.run(100);
        s.link = s.ip = s.frames = false;
        s.run(3);
        s.link = true;
        s.periodMs = 31000;
        s.nextFrame = s.t + 1000; // the switch's first frame right after the link-up
        s.run(address);
        s.ip = true;
        s.run(1800);
        TEST_ASSERT_EQUAL_MESSAGE(0, (int)s.resets.size(), "quick flap then 31 s control frames");
    }
}

// The flap our own reset causes is no signature: without an echo the next reset waits 65 s
static void test_own_reset_flap_is_no_signature(void)
{
    Sim s;
    s.link = true; // from boot, no echo: 65 s
    s.run(200, [](Sim &x) {
        x.link = false;
        x.run(3);
        x.link = true;
    });
    TEST_ASSERT_TRUE(s.resets.size() >= 2);
    TEST_ASSERT_EQUAL_UINT32(SILENT_MS, s.resets[0]);
    TEST_ASSERT_UINT32_WITHIN(4000, SILENT_MS + 3000, s.resets[1] - s.resets[0]);
}

static void test_echo_is_the_signature(void)
{
    // the phantom from boot (no link loss before it), but our own frames come back: 30 s
    Sim s;
    s.link = s.echo = true;
    s.run(45);
    TEST_ASSERT_EQUAL(1, (int)s.resets.size());
    TEST_ASSERT_UINT32_WITHIN(7000, 33000, s.resets[0]); // 30 s, from the first echo on (every 7 s)
    // the same without the echo: 65 s
    Sim q;
    q.link = true;
    q.run(70);
    TEST_ASSERT_EQUAL(1, (int)q.resets.size());
    TEST_ASSERT_EQUAL_UINT32(SILENT_MS, q.resets[0]);
}

static void test_static_gateway_never_seen(void)
{
    // a static address, the phantom from boot (the port dark): no gateway answer ever. Recovered after
    // 10 min of total silence, then at the 10 min cadence
    Sim s;
    s.link = s.ip = s.staticIp = true;
    s.run(3600, phantomAgain);
    TEST_ASSERT_TRUE(s.resets.size() >= 4);
    TEST_ASSERT_EQUAL_UINT32(STATIC_UNSEEN_MS, s.resets[0]);
    for (size_t k = 1; k < s.resets.size(); k++)
    {
        TEST_ASSERT_UINT32_WITHIN(4000, STATIC_UNSEEN_MS + 3000, s.resets[k] - s.resets[k - 1]);
    }
    // a quiet isolated static LAN with one frame every 5 min: never reset
    Sim q;
    q.link = q.ip = q.staticIp = true;
    q.periodMs = 300000;
    q.run(6 * 3600);
    TEST_ASSERT_EQUAL(0, (int)q.resets.size());
}

static void test_quiet_dhcp_segment_without_server(void)
{
    // a PC straight on the cable, no DHCP server, nobody talking: reset at 65 s, then 65 s apart (our own
    // reset's flap is no signature), then the backoff - harmless, there is no address to lose
    Sim s;
    s.link = true;
    s.run(3600, [](Sim &x) {
        x.link = false;
        x.run(3);
        x.link = true;
    });
    TEST_ASSERT_EQUAL_UINT32(SILENT_MS, s.resets[0]);
    TEST_ASSERT_TRUE(s.resets.size() >= 12);
    TEST_ASSERT_UINT32_WITHIN(4000, SILENT_MS + 3000, s.resets[1] - s.resets[0]);
}

static void test_busy_reset_not_counted(void)
{
    Sim s;
    s.link = s.ip = s.frames = true;
    s.run(100);
    s.busy = true; // the reset task still runs: nothing new asked, nothing counted
    phantomStarts(s);
    s.run(300);
    TEST_ASSERT_EQUAL(0, (int)s.resets.size());
    TEST_ASSERT_EQUAL_UINT32(0, s.p.phyResets());
    s.busy = false;
    s.run(2);
    TEST_ASSERT_EQUAL(1, (int)s.resets.size());
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_healthy_link_never_touched);
    RUN_TEST(test_never_linked_board_never_reset);
    RUN_TEST(test_slow_networks_never_reset);
    RUN_TEST(test_phantom_link_fast_then_backoff);
    RUN_TEST(test_phantom_recovered_when_the_port_returns);
    RUN_TEST(test_no_address_with_frames_fallback);
    RUN_TEST(test_lost_link_down_after_30_s);
    RUN_TEST(test_reset_that_leaves_the_link_down);
    RUN_TEST(test_static_address);
    RUN_TEST(test_router_outage_costs_nothing);
    RUN_TEST(test_flap_under_the_healthy_minute_keeps_the_streak);
    RUN_TEST(test_clock_wrap);
    RUN_TEST(test_periodic_control_frames_only);
    RUN_TEST(test_echo_is_the_signature);
    RUN_TEST(test_quick_flap_then_31_s_control_frames);
    RUN_TEST(test_own_reset_flap_is_no_signature);
    RUN_TEST(test_static_gateway_never_seen);
    RUN_TEST(test_quiet_dhcp_segment_without_server);
    RUN_TEST(test_busy_reset_not_counted);
    return UNITY_END();
}
