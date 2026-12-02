/**
 * Deterministic fuzz / mutation test of the PDU decoder (src/Sms/Pdu.h)
 * and the AT line parsers (src/Modem/AtParse.h): the bench PDUs of M0 and
 * synthetic ones are mutated (bit flips, octet changes, length fields set
 * to extremes, insertions, deletions, truncation, garbage hex) with a
 * fixed seed. Nothing may crash or read out of bounds (the native tests
 * build with AddressSanitizer / UBSan when the host has them,
 * scripts/native_sanitize.py), and every result must be self-consistent:
 * offsets inside the TPDU, text within its buffer and valid UTF-8.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../../src/Modem/AtParse.h"
#include "../../src/Sms/Pdu.h"
#include "../test_pdu/fixtures.h"

void setUp(void) {}
void tearDown(void) {}

static uint32_t seed = 0x5EED2026u;
static uint32_t rnd()
{
    // xorshift32
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed;
}

static std::vector<uint8_t> fromHexStr(const char *h)
{
    std::vector<uint8_t> v;
    for (size_t i = 0; h[i] && h[i + 1]; i += 2)
    {
        unsigned x;
        sscanf(h + i, "%2x", &x);
        v.push_back((uint8_t)x);
    }
    return v;
}

static std::string toHexStr(const std::vector<uint8_t> &v)
{
    static const char H[] = "0123456789ABCDEF";
    std::string s;
    for (uint8_t b : v)
    {
        s += H[b >> 4];
        s += H[b & 15];
    }
    return s;
}

static bool validUtf8(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len)
    {
        uint32_t cp;
        if (!Gsm7::nextUtf8(s, len, i, cp))
        {
            return false;
        }
    }
    return true;
}

static size_t decoded = 0, failed = 0;

// Decodes hex out of a heap copy of exactly its length (ASan sees any
// over-read) and checks the result
static void check(const std::string &hex, int announced)
{
    char *h = new char[hex.size() ? hex.size() : 1];
    memcpy(h, hex.data(), hex.size());
    static char text[Pdu::TEXT_MAX];
    uint8_t *pdu = new uint8_t[Pdu::MAX_PDU];
    Pdu::Decoded m;
    size_t off = 0, n = 0;
    const Pdu::Error e = Pdu::decodeHex(h, hex.size(), announced, m, text, sizeof(text), pdu, off, n);
    if (e == Pdu::Error::None)
    {
        decoded++;
        TEST_ASSERT_TRUE(n <= Pdu::MAX_PDU);
        TEST_ASSERT_TRUE(off < n);
        const size_t tl = n - off;
        TEST_ASSERT_TRUE(m.udOffset + m.udLen <= tl);
        TEST_ASSERT_TRUE(m.udhLen <= m.udLen);
        TEST_ASSERT_TRUE(m.textLen < sizeof(text));
        TEST_ASSERT_EQUAL(m.textLen, strlen(text));
        TEST_ASSERT_TRUE(validUtf8(text, m.textLen));
        TEST_ASSERT_TRUE(strlen(m.address.text) < Pdu::ADDR_TEXT);
        TEST_ASSERT_TRUE(validUtf8(m.address.text, strlen(m.address.text)));
        if (m.concat.present)
        {
            TEST_ASSERT_TRUE(m.concat.seq >= 1 && m.concat.seq <= m.concat.total);
        }
        // The same TPDU decodes the same way without a text buffer
        Pdu::Decoded again;
        again.smsc = m.smsc;
        TEST_ASSERT_EQUAL((int)Pdu::Error::None, (int)Pdu::decodeTpdu(pdu + off, tl, again, nullptr, 0));
        TEST_ASSERT_EQUAL(m.udLen, again.udLen);
    }
    else
    {
        failed++;
    }
    delete[] pdu;
    delete[] h;
}

static void mutate(std::vector<uint8_t> &v)
{
    const unsigned kind = rnd() % 9;
    if (v.empty())
    {
        v.push_back((uint8_t)rnd());
        return;
    }
    const size_t at = rnd() % v.size();
    switch (kind)
    {
    case 0: // bit flip
        v[at] ^= (uint8_t)(1u << (rnd() % 8));
        break;
    case 1: // random octet
        v[at] = (uint8_t)rnd();
        break;
    case 2: // extreme value
    {
        static const uint8_t X[] = {0x00, 0x01, 0x7F, 0x80, 0x8C, 0x8D, 0xA0, 0xA1, 0xFF};
        v[at] = X[rnd() % sizeof(X)];
        break;
    }
    case 3: // truncate
        v.resize(at);
        break;
    case 4: // delete one
        v.erase(v.begin() + (long)at);
        break;
    case 5: // insert one
        v.insert(v.begin() + (long)at, (uint8_t)rnd());
        break;
    case 6: // append garbage
        for (unsigned i = rnd() % 8; i > 0; i--)
            v.push_back((uint8_t)rnd());
        break;
    case 7: // length-like fields near the start (SMSC length, first octet, address length, UDL area)
        v[rnd() % (v.size() < 16 ? v.size() : 16)] = (uint8_t)rnd();
        break;
    default: // set the first octet's UDHI / MTI bits
        if (v.size() > (size_t)v[0] + 1 && v[0] < v.size())
        {
            v[v[0] + 1] ^= (uint8_t)(rnd() & 0x47);
        }
        break;
    }
}

static void test_mutated_pdus(void)
{
    std::vector<std::vector<uint8_t>> seeds;
    for (auto h : SR_VECTORS)
        seeds.push_back(fromHexStr(h));
    for (auto h : UCS2_VECTORS)
        seeds.push_back(fromHexStr(h));
    for (auto h : OPERATOR_VECTORS)
        seeds.push_back(fromHexStr(h));
    // Synthetic: alphanumeric sender, UDH with many IEs, status report with PI
    seeds.push_back(fromHexStr("00040BD0C7F7FBCC2E030000621142115432400AC8329BFD06"));
    seeds.push_back(fromHexStr("00440C9124700000001000086211421154324010" "0D7002AAAA05040B8423F02401010041"));
    seeds.push_back(fromHexStr("0006070C9124700000001062114211543240621142115452400007000002C834"));
    seeds.push_back(fromHexStr("00440C91247000000010000062114211543240070325010340A601"));

    const size_t rounds = 120000;
    for (size_t r = 0; r < rounds; r++)
    {
        std::vector<uint8_t> v = seeds[rnd() % seeds.size()];
        const unsigned steps = 1 + rnd() % 4;
        for (unsigned s = 0; s < steps; s++)
        {
            mutate(v);
        }
        const std::string hex = toHexStr(v);
        // The announced length: unchecked, right, or off by a little
        const int smscLen = v.empty() ? 0 : v[0];
        const int right = (int)v.size() - 1 - smscLen;
        const unsigned a = rnd() % 4;
        const int announced = a == 0 ? -1 : a == 1 ? right : right + (int)(rnd() % 5) - 2;
        check(hex, announced);
        // Every 16th round: also a hex string with a damaged character / odd length
        if ((r & 15) == 0 && !hex.empty())
        {
            std::string bad = hex;
            bad[rnd() % bad.size()] = "G \r-xz"[rnd() % 6];
            check(bad, -1);
            check(hex.substr(0, hex.size() - 1), -1);
        }
    }
    printf("fuzz: %zu decoded, %zu refused\n", decoded, failed);
    TEST_ASSERT_TRUE(decoded + failed >= 100000);
    TEST_ASSERT_TRUE(decoded > 1000); // the mutations keep enough PDUs valid to reach the deep code
}

// Random octets as a TPDU straight into decodeTpdu
static void test_random_tpdus(void)
{
    static char text[Pdu::TEXT_MAX];
    for (int r = 0; r < 50000; r++)
    {
        const size_t n = rnd() % 180;
        uint8_t *t = new uint8_t[n ? n : 1];
        for (size_t i = 0; i < n; i++)
        {
            t[i] = (uint8_t)rnd();
        }
        if (n)
        {
            t[0] &= 0xFE; // MTI 0 or 2 more often
        }
        Pdu::Decoded m;
        if (Pdu::decodeTpdu(t, n, m, text, sizeof(text)) == Pdu::Error::None)
        {
            TEST_ASSERT_TRUE(m.udOffset + m.udLen <= n);
            TEST_ASSERT_TRUE(validUtf8(text, m.textLen));
        }
        delete[] t;
    }
}

// The AT line parsers on random and mutated lines
static void test_at_lines(void)
{
    static const char *const LINES[] = {
        "+CMGL: 4,1,,159", "+CMGR: 1,,25", "+CMTI: \"ME\",4", "+CDSI: \"SM\",12", "+CSQ: 23,99",
        "+CEREG: 0,1", "+CREG: 1", "+COPS: 0,0,\"T-Mobile CZ\",7", "+CPMS: \"ME\",0,180,\"ME\",0,180,\"ME\",0,180",
        "+CPMS: 3,15,3,15,3,15", "+CSCA: \"+420603052000\",145", "+CLIP: \"+420700000001\",145,,,,0",
        "+CCLK: \"26/11/24,11:50:23+04\"", "+CPIN: READY", "+CMS ERROR: 38", "+CME ERROR: 10", "OK", "> ",
    };
    char line[96];
    for (int r = 0; r < 60000; r++)
    {
        const char *base = LINES[rnd() % (sizeof(LINES) / sizeof(LINES[0]))];
        size_t n = strlen(base);
        memcpy(line, base, n);
        for (unsigned k = rnd() % 4; k > 0; k--)
        {
            const unsigned op = rnd() % 3;
            if (op == 0 && n)
                line[rnd() % n] = (char)(rnd() % 95 + 32);
            else if (op == 1 && n)
                n = rnd() % n;
            else if (n + 1 < sizeof(line))
                line[n++] = "\",:0123456789+-/"[rnd() % 16];
        }
        line[n] = '\0';
        int code, a, b, c;
        AtParse::Urc u;
        AtParse::classify(line, (rnd() & 1) ? "+CPIN:" : nullptr, code, u);
        AtParse::cmglHeader(line, a, b, c);
        AtParse::cmgrHeader(line, a, b);
        char st[4];
        AtParse::storedIndication(line, st, a);
        AtParse::csq(line, a, b);
        AtParse::regStat(line, rnd() & 1, a);
        char name[24];
        AtParse::cops(line, name, sizeof(name), a);
        AtParse::cpms(line, a, b);
        AtParse::csca(line, name, sizeof(name));
        AtParse::clip(line, name, sizeof(name));
        int64_t e;
        AtParse::cclk(line, e, a);
        AtParse::cpin(line);
        AtParse::isHexLine(line, n);
    }
    TEST_PASS();
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_mutated_pdus);
    RUN_TEST(test_random_tpdus);
    RUN_TEST(test_at_lines);
    return UNITY_END();
}
