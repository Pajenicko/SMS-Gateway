/**
 * Native unit tests for ConfigCodec (src/Storage/ConfigCodec.h): the field
 * checks, the JSON round trip, and a damaged or partly invalid settings file.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <cstring>
#include <string>

#include "../../src/Storage/ConfigCodec.h"

using namespace ConfigCodec;

void setUp(void) {}
void tearDown(void) {}

static void test_defaults(void)
{
    Settings s;
    TEST_ASSERT_FALSE(s.ethStatic);
    TEST_ASSERT_FALSE(s.wifiEnabled); // WiFi off by default
    TEST_ASSERT_FALSE(s.signedOnly);
    TEST_ASSERT_FALSE(s.recoveryAp); // recovery AP after boot: off by default
    TEST_ASSERT_TRUE(s.modemEnabled); // the modem is on by default (M2)
    TEST_ASSERT_EQUAL_STRING("Europe/Prague", s.timezone);
    TEST_ASSERT_NULL(check(s));
}

static void test_version_field(void)
{
    Settings r;
    int v = -1;
    char why[96];
    char buf[MAX_TEXT + 1];
    const size_t n = encode(Settings(), buf, sizeof(buf));
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(buf, n, r, why, sizeof(why), &v));
    TEST_ASSERT_EQUAL(VERSION, v);
    // A newer firmware's file: the known fields are taken, the caller logs it
    const char *t = "{\"v\":7,\"recoveryAp\":true,\"newThing\":1}";
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(t, strlen(t), r, why, sizeof(why), &v));
    TEST_ASSERT_EQUAL(7, v);
    TEST_ASSERT_TRUE(r.recoveryAp);
    // An M1 file (no "modemEnabled"): the modem is on
    TEST_ASSERT_TRUE(r.modemEnabled);
    t = "{\"v\":1,\"modemEnabled\":\"no\"}";
    TEST_ASSERT_EQUAL((int)Decode::Repaired, (int)decode(t, strlen(t), r, why, sizeof(why), &v));
    TEST_ASSERT_TRUE(r.modemEnabled);
    TEST_ASSERT_EQUAL_STRING("modemEnabled", why);
    // No "v": 0
    t = "{\"signedOnly\":true}";
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(t, strlen(t), r, why, sizeof(why), &v));
    TEST_ASSERT_EQUAL(0, v);
    // Not a positive number: noted
    for (const char *bad : {"{\"v\":\"1\"}", "{\"v\":0}", "{\"v\":-3}", "{\"v\":1.5}"})
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)Decode::Repaired, (int)decode(bad, strlen(bad), r, why, sizeof(why), &v), bad);
        TEST_ASSERT_NOT_NULL(strstr(why, "v"));
    }
}

static void test_ipv4(void)
{
    uint32_t a = 0;
    TEST_ASSERT_TRUE(parseIPv4("192.0.2.120", a));
    TEST_ASSERT_EQUAL_HEX32(0xC0000278, a);
    TEST_ASSERT_TRUE(parseIPv4("0.0.0.0", a));
    TEST_ASSERT_TRUE(parseIPv4("255.255.255.255", a));
    for (const char *bad : {"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4 ", " 1.2.3.4", "1..2.3", "a.b.c.d",
                            "1.2.3.-4", "1234.1.1.1", "::1", "1.2.3.4/24"})
    {
        TEST_ASSERT_FALSE_MESSAGE(parseIPv4(bad, a), bad);
    }
    TEST_ASSERT_FALSE(parseIPv4(nullptr, a));
    TEST_ASSERT_TRUE(validNetmask(0xFFFFFF00));
    TEST_ASSERT_TRUE(validNetmask(0x80000000));
    TEST_ASSERT_TRUE(validNetmask(0xFFFFFFFC)); // /30
    TEST_ASSERT_FALSE(validNetmask(0xFFFFFFFE)); // /31
    TEST_ASSERT_FALSE(validNetmask(0xFFFFFFFF));
    TEST_ASSERT_FALSE(validNetmask(0));
    TEST_ASSERT_FALSE(validNetmask(0xFF00FF00));
}

static void test_ethernet_check(void)
{
    TEST_ASSERT_NULL(checkEthernet(false, "garbage", "", "", "", "")); // DHCP: addresses not used
    TEST_ASSERT_NULL(checkEthernet(true, "192.168.1.50", "255.255.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NULL(checkEthernet(true, "10.0.0.5", "255.0.0.0", "10.0.0.1", "8.8.8.8", "1.1.1.1"));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "", "255.255.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.50", "255.0.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.50", "255.255.255.0", "192.168.2.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.1", "255.255.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.0", "255.255.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.255", "255.255.255.0", "192.168.1.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "127.0.0.2", "255.0.0.0", "127.0.0.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "224.0.0.5", "255.255.255.0", "224.0.0.1", "", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.50", "255.255.255.0", "192.168.1.1", "x", ""));
    TEST_ASSERT_NOT_NULL(checkEthernet(true, "192.168.1.50", "255.255.255.0", "192.168.1.1", "", "0.0.0.0"));
}

static void test_wifi_check(void)
{
    TEST_ASSERT_NULL(checkWifi(false, "", ""));
    TEST_ASSERT_NOT_NULL(checkWifi(true, "", ""));        // enabled needs an SSID
    TEST_ASSERT_NULL(checkWifi(true, "office", ""));       // open network
    TEST_ASSERT_NULL(checkWifi(true, "office", "12345678"));
    TEST_ASSERT_NOT_NULL(checkWifi(true, "office", "1234567"));
    std::string p63(63, 'a'), p64hex(64, 'A'), p64(64, 'z'), ssid33(33, 's'), ssid32(32, 's');
    TEST_ASSERT_NULL(checkWifi(true, "office", p63.c_str()));
    TEST_ASSERT_NULL(checkWifi(true, "office", p64hex.c_str()));
    TEST_ASSERT_NOT_NULL(checkWifi(true, "office", p64.c_str()));
    TEST_ASSERT_NULL(checkWifi(true, ssid32.c_str(), ""));
    TEST_ASSERT_NOT_NULL(checkWifi(true, ssid33.c_str(), ""));
    TEST_ASSERT_NOT_NULL(checkWifi(true, "office", "pass\x01word"));
}

static void test_apn_pin_tz(void)
{
    TEST_ASSERT_NULL(checkApn(""));
    TEST_ASSERT_NULL(checkApn("internet.t-mobile.cz"));
    TEST_ASSERT_NULL(checkApn("a_b-c.d"));
    TEST_ASSERT_NOT_NULL(checkApn("in\"ternet"));
    TEST_ASSERT_NOT_NULL(checkApn("a,b"));
    TEST_ASSERT_NOT_NULL(checkApn("a\r\nAT+CFUN=0"));
    TEST_ASSERT_NOT_NULL(checkApn(std::string(64, 'a').c_str()));
    TEST_ASSERT_NULL(checkApn(std::string(63, 'a').c_str()));
    TEST_ASSERT_NULL(checkPin(""));
    TEST_ASSERT_NULL(checkPin("1234"));
    TEST_ASSERT_NULL(checkPin("12345678"));
    TEST_ASSERT_NOT_NULL(checkPin("123"));
    TEST_ASSERT_NOT_NULL(checkPin("123456789"));
    TEST_ASSERT_NOT_NULL(checkPin("12a4"));
    TEST_ASSERT_NULL(checkTimezone("UTC"));
    TEST_ASSERT_NULL(checkTimezone("America/New_York"));
    TEST_ASSERT_NOT_NULL(checkTimezone("Mars/Olympus"));
    TEST_ASSERT_NOT_NULL(checkTimezone("CET-1CEST,M3.5.0,M10.5.0/3")); // POSIX strings are not names
}

static Settings sample()
{
    Settings s;
    s.ethStatic = true;
    copy(s.ethIp, sizeof(s.ethIp), "192.168.1.50");
    copy(s.ethMask, sizeof(s.ethMask), "255.255.255.0");
    copy(s.ethGateway, sizeof(s.ethGateway), "192.168.1.1");
    copy(s.ethDns1, sizeof(s.ethDns1), "1.1.1.1");
    s.wifiEnabled = true;
    copy(s.wifiSsid, sizeof(s.wifiSsid), "Office \"5G\" \\ net");
    copy(s.wifiPassword, sizeof(s.wifiPassword), "pa'ss\"word<>&");
    copy(s.timezone, sizeof(s.timezone), "America/New_York");
    copy(s.lteApn, sizeof(s.lteApn), "internet.t-mobile.cz");
    copy(s.ltePin, sizeof(s.ltePin), "0000");
    s.signedOnly = true;
    s.recoveryAp = true;
    s.modemEnabled = false;
    return s;
}

static void test_round_trip(void)
{
    const Settings s = sample();
    TEST_ASSERT_NULL(check(s));
    char buf[MAX_TEXT + 1];
    const size_t n = encode(s, buf, sizeof(buf));
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_size_t(strlen(buf), n);
    Settings r;
    char why[96];
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(buf, n, r, why, sizeof(why)));
    TEST_ASSERT_EQUAL_STRING("", why);
    TEST_ASSERT_EQUAL(0, memcmp(&s, &r, sizeof(Settings)) == 0 ? 0 : 1);
    TEST_ASSERT_TRUE(r.ethStatic);
    TEST_ASSERT_EQUAL_STRING(s.wifiSsid, r.wifiSsid);
    TEST_ASSERT_EQUAL_STRING(s.wifiPassword, r.wifiPassword);
    // Every field at its longest still fits the document and the text cap
    Settings big;
    copy(big.ethIp, sizeof(big.ethIp), "255.255.255.255");
    copy(big.ethMask, sizeof(big.ethMask), "255.255.255.255");
    copy(big.ethGateway, sizeof(big.ethGateway), "255.255.255.255");
    copy(big.ethDns1, sizeof(big.ethDns1), "255.255.255.255");
    copy(big.ethDns2, sizeof(big.ethDns2), "255.255.255.255");
    copy(big.wifiSsid, sizeof(big.wifiSsid), std::string(32, '"').c_str()); // escaped: twice as long
    copy(big.wifiPassword, sizeof(big.wifiPassword), std::string(64, 'f').c_str());
    copy(big.timezone, sizeof(big.timezone), "America/Argentina/Buenos_Aires");
    copy(big.lteApn, sizeof(big.lteApn), std::string(63, 'a').c_str());
    copy(big.ltePin, sizeof(big.ltePin), "12345678");
    TEST_ASSERT_TRUE(encode(big, buf, sizeof(buf)) > 0);
    // A buffer too small: 0, never a cut text
    TEST_ASSERT_EQUAL_size_t(0, encode(s, buf, 20));
}

static void test_missing_fields_keep_defaults(void)
{
    Settings r;
    const char *t = "{\"v\":1,\"wifiSsid\":\"x\"}";
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(t, strlen(t), r, nullptr, 0));
    TEST_ASSERT_EQUAL_STRING("x", r.wifiSsid);
    TEST_ASSERT_FALSE(r.wifiEnabled);
    TEST_ASSERT_EQUAL_STRING("Europe/Prague", r.timezone);
    // Unknown keys (a later firmware's) are ignored
    t = "{\"v\":2,\"future\":[1,2,3],\"signedOnly\":true}";
    TEST_ASSERT_EQUAL((int)Decode::Ok, (int)decode(t, strlen(t), r, nullptr, 0));
    TEST_ASSERT_TRUE(r.signedOnly);
}

static void test_invalid_fields_repaired(void)
{
    Settings r;
    char why[96];
    const char *t = "{\"timezone\":\"Mars/Base\",\"ltePin\":\"12\",\"signedOnly\":\"yes\",\"lteApn\":\"ok.apn\"}";
    TEST_ASSERT_EQUAL((int)Decode::Repaired, (int)decode(t, strlen(t), r, why, sizeof(why)));
    TEST_ASSERT_EQUAL_STRING("Europe/Prague", r.timezone);
    TEST_ASSERT_EQUAL_STRING("", r.ltePin);
    TEST_ASSERT_FALSE(r.signedOnly);
    TEST_ASSERT_EQUAL_STRING("ok.apn", r.lteApn); // the valid fields are taken
    TEST_ASSERT_NOT_NULL(strstr(why, "timezone"));
    TEST_ASSERT_NOT_NULL(strstr(why, "ltePin"));
    TEST_ASSERT_NOT_NULL(strstr(why, "signedOnly"));
    // A static setup that does not check out as a whole: DHCP, addresses kept
    t = "{\"ethStatic\":true,\"ethIp\":\"192.168.1.50\",\"ethMask\":\"255.255.255.0\",\"ethGateway\":\"10.0.0.1\"}";
    TEST_ASSERT_EQUAL((int)Decode::Repaired, (int)decode(t, strlen(t), r, why, sizeof(why)));
    TEST_ASSERT_FALSE(r.ethStatic);
    TEST_ASSERT_EQUAL_STRING("192.168.1.50", r.ethIp);
    // WiFi enabled without an SSID: off
    t = "{\"wifiEnabled\":true}";
    TEST_ASSERT_EQUAL((int)Decode::Repaired, (int)decode(t, strlen(t), r, why, sizeof(why)));
    TEST_ASSERT_FALSE(r.wifiEnabled);
    // A string too long for its field
    std::string longSsid = "{\"wifiSsid\":\"" + std::string(40, 's') + "\"}";
    TEST_ASSERT_EQUAL((int)Decode::Repaired, (int)decode(longSsid.c_str(), longSsid.size(), r, why, sizeof(why)));
    TEST_ASSERT_EQUAL_STRING("", r.wifiSsid);
    TEST_ASSERT_NULL(check(r));
}

static void test_corrupt(void)
{
    Settings r;
    for (const char *bad : {"", "{", "{\"wifiSsid\":\"x\"", "[1,2]", "null", "42", "\xff\xfe", "{\"a\":1}}"})
    {
        r.signedOnly = true;
        const Decode d = decode(bad, strlen(bad), r, nullptr, 0);
        if (strcmp(bad, "{\"a\":1}}") == 0)
        {
            // ArduinoJson stops after the first value: the object itself is fine
            TEST_ASSERT_EQUAL((int)Decode::Ok, (int)d);
            continue;
        }
        TEST_ASSERT_EQUAL_MESSAGE((int)Decode::Corrupt, (int)d, bad);
        TEST_ASSERT_FALSE(r.signedOnly); // defaults, nothing taken
    }
    // A cut file (power lost while writing a non-atomic copy)
    char buf[MAX_TEXT + 1];
    const size_t n = encode(sample(), buf, sizeof(buf));
    TEST_ASSERT_EQUAL((int)Decode::Corrupt, (int)decode(buf, n / 2, r, nullptr, 0));
    // Longer than any valid file
    std::string huge = "{\"x\":\"" + std::string(MAX_TEXT, 'a') + "\"}";
    TEST_ASSERT_EQUAL((int)Decode::Corrupt, (int)decode(huge.c_str(), huge.size(), r, nullptr, 0));
    TEST_ASSERT_EQUAL((int)Decode::Corrupt, (int)decode(nullptr, 5, r, nullptr, 0));
}

static void test_copy(void)
{
    char d[4];
    TEST_ASSERT_TRUE(copy(d, sizeof(d), "abc"));
    TEST_ASSERT_EQUAL_STRING("abc", d);
    TEST_ASSERT_FALSE(copy(d, sizeof(d), "abcd"));
    TEST_ASSERT_EQUAL_STRING("abc", d);
    TEST_ASSERT_TRUE(copy(d, sizeof(d), nullptr));
    TEST_ASSERT_EQUAL_STRING("", d);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_defaults);
    RUN_TEST(test_version_field);
    RUN_TEST(test_ipv4);
    RUN_TEST(test_ethernet_check);
    RUN_TEST(test_wifi_check);
    RUN_TEST(test_apn_pin_tz);
    RUN_TEST(test_round_trip);
    RUN_TEST(test_missing_fields_keep_defaults);
    RUN_TEST(test_invalid_fields_repaired);
    RUN_TEST(test_corrupt);
    RUN_TEST(test_copy);
    return UNITY_END();
}
