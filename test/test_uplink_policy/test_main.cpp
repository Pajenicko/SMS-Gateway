/**
 * Native unit tests for UplinkPolicy (src/Network/UplinkPolicy.h): the open
 * setup access point only on a device without an admin password and
 * without local network (debounced); with a password never an access point
 * on a link loss, and - only when switched on - the WPA2 recovery access
 * point for 5 minutes after boot, kept while a client is associated up to
 * 30 minutes; the WiFi driver only when needed.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <initializer_list>

#include "../../src/Network/UplinkPolicy.h"

using namespace UplinkPolicy;

void setUp(void) {}
void tearDown(void) {}

static const uint32_t WINDOW = 300000;
static const uint32_t CAP = 1800000;

static ApInput in(bool password, bool local, Ap running, uint32_t now, uint32_t changed, bool recovery = true,
                  bool pass = true, unsigned clients = 0)
{
    ApInput i;
    i.hasPassword = password;
    i.recoveryEnabled = recovery;
    i.passphraseStored = pass;
    i.localAccess = local;
    i.running = running;
    i.now = now;
    i.uptimeMs = now;
    i.localChangedAt = changed;
    i.restoreDelay = 10000;
    i.stopDelay = 5000;
    i.recoveryWindow = WINDOW;
    i.recoveryCap = CAP;
    i.apClients = clients;
    return i;
}

#define EXPECT(ap, input) TEST_ASSERT_EQUAL((int)(ap), (int)apWanted(input))

static void test_station_wanted(void)
{
    TEST_ASSERT_TRUE(stationWanted(true, true));
    TEST_ASSERT_FALSE(stationWanted(true, false));
    TEST_ASSERT_FALSE(stationWanted(false, true)); // default: off
}

static void test_fresh_device(void)
{
    EXPECT(Ap::Off, in(false, false, Ap::Off, 9999, 0));
    EXPECT(Ap::Setup, in(false, false, Ap::Off, 10000, 0));
    EXPECT(Ap::Setup, in(false, false, Ap::Setup, 900000, 0));
    EXPECT(Ap::Off, in(false, true, Ap::Off, 600000, 2000));
    EXPECT(Ap::Setup, in(false, true, Ap::Setup, 104999, 100000));
    EXPECT(Ap::Off, in(false, true, Ap::Setup, 105000, 100000));
    EXPECT(Ap::Off, in(false, false, Ap::Off, 205000, 200000));
    EXPECT(Ap::Setup, in(false, false, Ap::Off, 210000, 200000));
    // No recovery AP without a password, whatever the setting
    EXPECT(Ap::Off, in(false, true, Ap::Off, 1000, 0));
}

static void test_recovery_off_by_setting(void)
{
    for (bool local : {false, true})
    {
        EXPECT(Ap::Off, in(true, local, Ap::Off, 0, 0, false));
        EXPECT(Ap::Off, in(true, local, Ap::Off, 1000000, 900000, false));
    }
    // No passphrase stored (NVS failed): off
    EXPECT(Ap::Off, in(true, false, Ap::Off, 1000, 0, true, false));
}

static void test_recovery_window(void)
{
    for (bool local : {false, true})
    {
        EXPECT(Ap::Recovery, in(true, local, Ap::Off, 0, 0));
        EXPECT(Ap::Recovery, in(true, local, Ap::Recovery, WINDOW - 1, 0));
        EXPECT(Ap::Off, in(true, local, Ap::Recovery, WINDOW, 0)); // nobody connected
        EXPECT(Ap::Off, in(true, local, Ap::Off, 3600000, 0));
    }
}

static void test_recovery_kept_while_connected(void)
{
    EXPECT(Ap::Recovery, in(true, true, Ap::Recovery, WINDOW, 0, true, true, 1));
    EXPECT(Ap::Recovery, in(true, true, Ap::Recovery, CAP - 1, 0, true, true, 2));
    EXPECT(Ap::Off, in(true, true, Ap::Recovery, CAP, 0, true, true, 1)); // the cap
    // Not restarted after the window, even with a (stale) client count
    EXPECT(Ap::Off, in(true, true, Ap::Off, WINDOW + 1000, 0, true, true, 1));
    // Once the client left it stops
    EXPECT(Ap::Off, in(true, true, Ap::Recovery, WINDOW + 60000, 0, true, true, 0));
}

static void test_password_set_never_on_link_loss(void)
{
    for (uint32_t since : {0u, 10000u, 1000000u})
    {
        EXPECT(Ap::Off, in(true, false, Ap::Off, 2000000 + since, 2000000));
    }
}

static void test_setup_ap_survives_password(void)
{
    EXPECT(Ap::Setup, in(true, false, Ap::Setup, 900000, 0));
    EXPECT(Ap::Setup, in(true, true, Ap::Setup, 903000, 900000));
    EXPECT(Ap::Off, in(true, true, Ap::Setup, 905000, 900000));
    EXPECT(Ap::Off, in(true, false, Ap::Off, 1000000, 900000, false));
}

static void test_wrap(void)
{
    EXPECT(Ap::Setup, in(false, false, Ap::Off, 5000, 0xFFFFE000u));
    EXPECT(Ap::Off, in(false, false, Ap::Off, 1000, 0xFFFFE000u));
}

static void test_driver(void)
{
    TEST_ASSERT_FALSE(driverWanted(false, Ap::Off));
    TEST_ASSERT_TRUE(driverWanted(true, Ap::Off));
    TEST_ASSERT_TRUE(driverWanted(false, Ap::Setup));
    TEST_ASSERT_TRUE(driverWanted(false, Ap::Recovery));
}

// 49.7 days after boot millis() wraps to small values again: the recovery
// window is judged by the 64-bit uptime, so the AP does not come back
static void test_recovery_after_millis_wrap(void)
{
    ApInput i = in(true, true, Ap::Off, 1000, 0);
    i.uptimeMs = 0x100000000ULL + 1000; // millis() reads 1000
    EXPECT(Ap::Off, i);
    i.running = Ap::Recovery;
    i.apClients = 1;
    EXPECT(Ap::Off, i);
    // the first boot minutes are still the window
    ApInput j = in(true, true, Ap::Off, 1000, 0);
    EXPECT(Ap::Recovery, j);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_station_wanted);
    RUN_TEST(test_fresh_device);
    RUN_TEST(test_recovery_off_by_setting);
    RUN_TEST(test_recovery_window);
    RUN_TEST(test_recovery_kept_while_connected);
    RUN_TEST(test_password_set_never_on_link_loss);
    RUN_TEST(test_setup_ap_survives_password);
    RUN_TEST(test_wrap);
    RUN_TEST(test_driver);
    RUN_TEST(test_recovery_after_millis_wrap);
    return UNITY_END();
}
