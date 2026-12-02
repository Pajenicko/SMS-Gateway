/**
 * SMS Gateway Pro - native tests: the pure rules of the webhook's HTTPS
 * client (Notify/TlsPolicy.h): the mode selection, the SHA-256
 * fingerprint parsing and comparison, the certificate dates; the https
 * URL parsing next to it (Notify/Config.h)
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include <unity.h>

#include <cstring>
#include <ctime>
#include <string>

#include "../../src/Notify/Config.h"
#include "../../src/Notify/TlsPolicy.h"

using namespace Notify;

void setUp(void) {}
void tearDown(void) {}

static void test_mode_and_clock_rules(void)
{
    TEST_ASSERT_EQUAL((int)TlsMode::None, (int)tlsMode(false, TlsVerify::Bundle));
    TEST_ASSERT_EQUAL((int)TlsMode::None, (int)tlsMode(false, TlsVerify::Insecure));
    TEST_ASSERT_EQUAL((int)TlsMode::Bundle, (int)tlsMode(true, TlsVerify::Bundle));
    TEST_ASSERT_EQUAL((int)TlsMode::CaPem, (int)tlsMode(true, TlsVerify::Ca));
    TEST_ASSERT_EQUAL((int)TlsMode::Pin, (int)tlsMode(true, TlsVerify::Pin));
    TEST_ASSERT_EQUAL((int)TlsMode::Insecure, (int)tlsMode(true, TlsVerify::Insecure));
    // an unknown byte from a file is never insecure
    TEST_ASSERT_EQUAL((int)TlsMode::Bundle, (int)tlsMode(true, (TlsVerify)9));
    // the clock rule: the verified modes wait for a valid clock, pin / insecure / http do not
    TEST_ASSERT_TRUE(needsClock(TlsMode::Bundle));
    TEST_ASSERT_TRUE(needsClock(TlsMode::CaPem));
    TEST_ASSERT_FALSE(needsClock(TlsMode::Pin));
    TEST_ASSERT_FALSE(needsClock(TlsMode::Insecure));
    TEST_ASSERT_FALSE(needsClock(TlsMode::None));
    TEST_ASSERT_NOT_NULL(strstr(tlsModeName(TlsMode::Insecure), "INSECURE"));
    TEST_ASSERT_EQUAL_STRING("insecure", tlsVerifyKey(TlsVerify::Insecure));
    TEST_ASSERT_EQUAL_STRING("bundle", tlsVerifyKey(TlsVerify::Bundle));
}

static const char *const FP_COLON =
    "48:2D:1C:3E:FB:8B:F6:E2:30:B7:09:99:FA:D4:FF:F1:B4:BE:E1:89:A0:57:8A:78:7D:EE:26:37:55:28:57:B8";
static const char *const FP_HEX = "482d1c3efb8bf6e230b70999fad4fff1b4bee189a0578a787dee2637552857b8";

static void test_fingerprint_parsing(void)
{
    uint8_t a[32], b[32];
    TEST_ASSERT_TRUE(parseFingerprint(FP_COLON, a));
    TEST_ASSERT_TRUE(parseFingerprint(FP_HEX, b));
    TEST_ASSERT_EQUAL_MEMORY(a, b, 32);
    TEST_ASSERT_EQUAL_HEX8(0x48, a[0]);
    TEST_ASSERT_EQUAL_HEX8(0xB8, a[31]);
    std::string pre = std::string("sha256 Fingerprint=") + FP_COLON;
    TEST_ASSERT_TRUE(parseFingerprint(pre.c_str(), b));
    TEST_ASSERT_EQUAL_MEMORY(a, b, 32);
    pre = std::string("SHA256:") + FP_HEX;
    TEST_ASSERT_TRUE(parseFingerprint(pre.c_str(), b));
    std::string spaced = FP_COLON;
    for (char &ch : spaced)
    {
        ch = ch == ':' ? ' ' : ch;
    }
    TEST_ASSERT_TRUE(parseFingerprint(spaced.c_str(), b));
    TEST_ASSERT_EQUAL_MEMORY(a, b, 32);
    const std::string bad[] = {
        "",
        std::string(FP_HEX).substr(0, 62),           // 31 bytes
        std::string(FP_HEX) + "00",                   // 33 bytes
        std::string(FP_HEX).substr(0, 63),           // odd
        std::string(FP_COLON) + ":",                  // trailing separator
        std::string(":") + FP_COLON,                  // leading separator
        "48:2D1C" + std::string(FP_COLON).substr(7), // mixed separators
        "48:2D 1C" + std::string(FP_COLON).substr(8),
        std::string(FP_HEX).replace(10, 1, "g"),      // not hex
        "sha1:" + std::string(FP_HEX),
        std::string(FP_COLON).replace(2, 1, "::"),
    };
    for (const std::string &x : bad)
    {
        TEST_ASSERT_FALSE_MESSAGE(parseFingerprint(x.c_str(), b), x.c_str());
    }
    TEST_ASSERT_FALSE(parseFingerprint(nullptr, b));
}

static void test_fingerprint_compare(void)
{
    uint8_t a[32], b[32];
    TEST_ASSERT_TRUE(parseFingerprint(FP_HEX, a));
    memcpy(b, a, 32);
    TEST_ASSERT_TRUE(fingerprintEqual(a, b));
    for (int i = 0; i < 32 * 8; i++)
    {
        memcpy(b, a, 32);
        b[i / 8] ^= (uint8_t)(1 << (i % 8));
        TEST_ASSERT_FALSE(fingerprintEqual(a, b));
    }
}

static void test_cert_epoch(void)
{
    TEST_ASSERT_EQUAL_INT64(0, certEpoch({1970, 1, 1, 0, 0, 0}));
    TEST_ASSERT_EQUAL_INT64(951782400, certEpoch({2000, 2, 29, 0, 0, 0}));
    TEST_ASSERT_EQUAL_INT64(1798761599, certEpoch({2026, 12, 31, 23, 59, 59}));
    TEST_ASSERT_EQUAL_INT64(-1, certEpoch({2026, 13, 1, 0, 0, 0}));
    TEST_ASSERT_EQUAL_INT64(-1, certEpoch({2026, 1, 0, 0, 0, 0}));
    TEST_ASSERT_EQUAL_INT64(-1, certEpoch({1900, 1, 1, 0, 0, 0}));
    // against the C library for a spread of dates
    for (int64_t t = 0; t < 4102444800LL; t += 86400LL * 37 + 3601)
    {
        const time_t tt = (time_t)t;
        struct tm g;
        gmtime_r(&tt, &g);
        TEST_ASSERT_EQUAL_INT64(t, certEpoch({g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec}));
    }
}

static void test_cert_dates(void)
{
    const CertTime from = {2026, 1, 1, 0, 0, 0}, to = {2026, 12, 31, 23, 59, 59};
    const int64_t mid = certEpoch({2026, 11, 25, 12, 0, 0});
    TEST_ASSERT_EQUAL(0, certDateFlags(from, to, mid));
    TEST_ASSERT_EQUAL(0, certDateFlags(from, to, certEpoch(from)));
    TEST_ASSERT_EQUAL(0, certDateFlags(from, to, certEpoch(to)));
    TEST_ASSERT_EQUAL(DATE_EXPIRED, certDateFlags(from, to, certEpoch(to) + 1));
    TEST_ASSERT_EQUAL(DATE_FUTURE, certDateFlags(from, to, certEpoch(from) - 1));
    // an unreadable date fails both ways
    TEST_ASSERT_EQUAL(DATE_EXPIRED | DATE_FUTURE, certDateFlags({0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0}, mid));
}

static void test_https_url_and_host_header_port(void)
{
    HttpUrl u;
    TEST_ASSERT_NULL(parseUrl("https://10.20.30.40:8443/hook?a=1", u));
    TEST_ASSERT_TRUE(u.tls);
    TEST_ASSERT_EQUAL_STRING("10.20.30.40", u.host);
    TEST_ASSERT_EQUAL(8443, u.port);
    TEST_ASSERT_EQUAL_STRING("/hook?a=1", u.path);
    TEST_ASSERT_NULL(parseUrl("https://h?q", u));
    TEST_ASSERT_EQUAL_STRING("/?q", u.path);
    TEST_ASSERT_EQUAL(443, u.port);
    TEST_ASSERT_NOT_NULL(parseUrl("https://h/#f", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://[::1]/", u));
    TEST_ASSERT_NOT_NULL(parseUrl("https://h/a\r\nX: 1", u));
}


static std::string pemBlock(size_t b64)
{
    std::string body;
    for (size_t i = 0; i < b64; i++)
    {
        body += (char)('A' + i % 26);
        if (i % 64 == 63)
        {
            body += "\n";
        }
    }
    return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
}

static void test_pem_check(void)
{
    size_t n = 0;
    const std::string one = pemBlock(1200);
    TEST_ASSERT_NULL(checkPem(one.c_str(), one.size(), &n));
    TEST_ASSERT_EQUAL(1, n);
    const std::string two = one + "\r\n" + pemBlock(800);
    TEST_ASSERT_NULL(checkPem(two.c_str(), two.size(), &n));
    TEST_ASSERT_EQUAL(2, n);
    std::string padded = pemBlock(1198);
    padded.replace(padded.find("\n-----END"), 0, "==");
    TEST_ASSERT_NULL(checkPem(padded.c_str(), padded.size()));
    const std::string three = two + pemBlock(400);
    TEST_ASSERT_NOT_NULL(checkPem(three.c_str(), three.size())); // more than two
    const std::string big = pemBlock(4100);
    TEST_ASSERT_NOT_NULL(checkPem(big.c_str(), big.size())); // over 4096 bytes
    TEST_ASSERT_TRUE(big.size() > CA_PEM_MAX);
    std::string notB64 = one;
    notB64[40] = '%';
    std::string padMid = one;
    padMid[40] = '=';
    const std::string bad[] = {"",
                               "hello",
                               "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                               one.substr(0, one.size() - 10), // no END
                               notB64,
                               padMid,                         // data after padding
                               pemBlock(30),                   // too short
                               pemBlock(1201),                 // not a multiple of 4
                               "junk\n" + one,
                               one + "junk"};
    for (const std::string &b : bad)
    {
        TEST_ASSERT_NOT_NULL_MESSAGE(checkPem(b.c_str(), b.size()), b.substr(0, 40).c_str());
    }
}


static void test_tls_settings_rules(void)
{
    // the date check: verified modes with a clock only
    const CertTime from = {2026, 1, 1, 0, 0, 0}, to = {2026, 12, 31, 0, 0, 0};
    const int64_t mid = certEpoch({2026, 6, 1, 0, 0, 0}), late = certEpoch({2027, 6, 1, 0, 0, 0});
    TEST_ASSERT_TRUE(certDateCheck(TlsMode::Bundle, mid, from, to).checked);
    TEST_ASSERT_EQUAL(0, certDateCheck(TlsMode::Bundle, mid, from, to).flags);
    TEST_ASSERT_EQUAL(DATE_EXPIRED, certDateCheck(TlsMode::CaPem, late, from, to).flags);
    TEST_ASSERT_FALSE(certDateCheck(TlsMode::Pin, late, from, to).checked);       // the pin: no dates
    TEST_ASSERT_FALSE(certDateCheck(TlsMode::Insecure, late, from, to).checked);  // nothing
    TEST_ASSERT_FALSE(certDateCheck(TlsMode::Bundle, 0, from, to).checked);       // no clock (held before)
    TEST_ASSERT_EQUAL(0, certDateCheck(TlsMode::Pin, late, from, to).flags);
    // STARTTLS: any byte buffered after the 220 refuses the handshake
    TEST_ASSERT_NULL(startTlsGuard(0));
    TEST_ASSERT_NOT_NULL(startTlsGuard(1));
    TEST_ASSERT_NOT_NULL(strstr(startTlsGuard(18), "before the handshake"));
    // the iPAddress SAN of an IP URL
    const uint8_t ip[4] = {10, 20, 30, 40};
    const uint8_t same[4] = {10, 20, 30, 40}, other[4] = {10, 20, 30, 41};
    const uint8_t v6[16] = {0};
    TEST_ASSERT_TRUE(sanIpMatches(same, 4, ip));
    TEST_ASSERT_FALSE(sanIpMatches(other, 4, ip));
    TEST_ASSERT_FALSE(sanIpMatches(v6, 16, ip));
    TEST_ASSERT_FALSE(sanIpMatches(nullptr, 4, ip));
    // a pasted fingerprint with its line end / spaces around it
    uint8_t a[32], b[32];
    TEST_ASSERT_TRUE(parseFingerprint(FP_HEX, a));
    std::string padded = std::string("  \t") + FP_COLON + " \r\n";
    TEST_ASSERT_TRUE(parseFingerprint(padded.c_str(), b));
    TEST_ASSERT_EQUAL_MEMORY(a, b, 32);
    std::string inner = std::string(FP_HEX).insert(20, " ");
    TEST_ASSERT_FALSE(parseFingerprint(inner.c_str(), b)); // whitespace inside is still refused
    TEST_ASSERT_FALSE(parseFingerprint(std::string(200, 'a').c_str(), b));
}

static void test_settings_files_states(void)
{
    // the three main states (+ the rest)
    TEST_ASSERT_EQUAL((int)SettingsFiles::TakeBack, (int)settingsFiles(false, false, true, true));      // missing + decodable
    TEST_ASSERT_EQUAL((int)SettingsFiles::UseAndDeleteCorrupt, (int)settingsFiles(true, true, true, true)); // present + decodable
    TEST_ASSERT_EQUAL((int)SettingsFiles::Use, (int)settingsFiles(true, true, true, false));            // present + damaged: kept
    TEST_ASSERT_EQUAL((int)SettingsFiles::Use, (int)settingsFiles(true, true, false, false));
    TEST_ASSERT_EQUAL((int)SettingsFiles::SetAsideDamaged, (int)settingsFiles(true, false, true, true)); // the damaged file goes aside
    TEST_ASSERT_EQUAL((int)SettingsFiles::SetAsideDamaged, (int)settingsFiles(true, false, false, false));
    TEST_ASSERT_EQUAL((int)SettingsFiles::Defaults, (int)settingsFiles(false, false, true, false));     // missing + damaged
    TEST_ASSERT_EQUAL((int)SettingsFiles::Defaults, (int)settingsFiles(false, false, false, false));
}

static void test_same_receiver_and_headers(void)
{
    TEST_ASSERT_TRUE(sameReceiver("https://Hooks.Example.com/a", "https://hooks.example.com:443/b?x"));
    TEST_ASSERT_FALSE(sameReceiver("https://hooks.example.com/a", "http://hooks.example.com/a"));
    TEST_ASSERT_FALSE(sameReceiver("https://hooks.example.com/a", "https://evil.example.com/a"));
    TEST_ASSERT_FALSE(sameReceiver("https://h/a", "https://h:8443/a"));
    TEST_ASSERT_FALSE(sameReceiver("", "https://h/a"));
    TEST_ASSERT_FALSE(sameReceiver("https://h/a", "nonsense"));
    const char *reserved[] = {"Content-Encoding", "Date", "range", "Proxy-Authorization", "proxy-connection",
                              "TE", "Trailer", "Keep-Alive", "Upgrade", "Expect", "Transfer-Encoding"};
    for (const char *r : reserved)
    {
        TEST_ASSERT_TRUE_MESSAGE(reservedHeader(r), r);
    }
    TEST_ASSERT_FALSE(reservedHeader("Authorization"));
    TEST_ASSERT_FALSE(reservedHeader("Proxy"));
    TEST_ASSERT_FALSE(reservedHeader("X-Proxy-Id"));
    TEST_ASSERT_TRUE(credentialHeader("authorization"));
    TEST_ASSERT_TRUE(credentialHeader("Cookie"));
    TEST_ASSERT_FALSE(credentialHeader("X-Tenant"));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_mode_and_clock_rules);
    RUN_TEST(test_pem_check);
    RUN_TEST(test_fingerprint_parsing);
    RUN_TEST(test_fingerprint_compare);
    RUN_TEST(test_cert_epoch);
    RUN_TEST(test_cert_dates);
    RUN_TEST(test_https_url_and_host_header_port);
    RUN_TEST(test_tls_settings_rules);
    RUN_TEST(test_settings_files_states);
    RUN_TEST(test_same_receiver_and_headers);
    return UNITY_END();
}
