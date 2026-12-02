/**
 * Native unit tests for the PDU codec (src/Sms/Pdu.h, PduSubmit.h,
 * Gsm7.h): the PDUs captured on the bench in M0, every data coding group,
 * user data headers, GSM-7 with the extension table and fill bits, UCS-2
 * with surrogate pairs, strict length validation, SMS-SUBMIT encoding and
 * the part planner, and encode -> decode round trips.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../../src/Sms/Pdu.h"
#include "../../src/Sms/PduSubmit.h"
#include "fixtures.h"

void setUp(void) {}
void tearDown(void) {}

static char text[Pdu::TEXT_MAX];
static uint8_t buf[Pdu::MAX_PDU];

// Decodes a +CMGL style hex PDU with the announced TPDU length
static Pdu::Error decode(const char *hex, int announced, Pdu::Decoded &m)
{
    size_t off = 0, n = 0;
    return Pdu::decodeHex(hex, strlen(hex), announced, m, text, sizeof(text), buf, off, n);
}

static int tpduLenOf(const char *hex)
{
    const size_t n = strlen(hex) / 2;
    unsigned sl = 0;
    sscanf(hex, "%2x", &sl);
    return (int)(n - 1 - sl);
}

static std::string hexOf(const uint8_t *p, size_t n)
{
    static const char H[] = "0123456789ABCDEF";
    std::string s;
    for (size_t i = 0; i < n; i++)
    {
        s += H[p[i] >> 4];
        s += H[p[i] & 15];
    }
    return s;
}

// A DELIVER with no SMSC ("00"), originator +420700000001
static std::string deliver(const char *fo, const char *dcs, const char *udl, const std::string &ud,
                           const char *scts = "62114211543240", const char *oa = "0C91247000000010")
{
    return std::string("00") + fo + oa + "00" + dcs + scts + udl + ud;
}

// --- bench vectors -----------------------------------------------------------------------

static void test_status_reports(void)
{
    for (int i = 0; i < 4; i++)
    {
        Pdu::Decoded m;
        TEST_ASSERT_EQUAL(25, tpduLenOf(SR_VECTORS[i]));
        TEST_ASSERT_EQUAL_STRING("ok", Pdu::errorText(decode(SR_VECTORS[i], 25, m)));
        TEST_ASSERT_EQUAL((int)Pdu::Kind::StatusReport, (int)m.kind);
        TEST_ASSERT_EQUAL(i, m.mr);
        TEST_ASSERT_EQUAL_STRING("+420700000001", m.address.text);
        TEST_ASSERT_EQUAL_HEX8(0x91, m.address.toa);
        TEST_ASSERT_EQUAL(0, m.status);
        TEST_ASSERT_EQUAL_STRING("+420603052000", m.smsc.text);
        TEST_ASSERT_TRUE(m.scts.valid);
        TEST_ASSERT_TRUE(m.dischargeTime.valid);
        TEST_ASSERT_EQUAL(4, m.scts.tzQuarters);
        TEST_ASSERT_FALSE(m.hasUserData);
        TEST_ASSERT_FALSE(m.trailing);
        TEST_ASSERT_FALSE(m.moreMessages); // 0x06: MMS set = no more
    }
    // MR 0: received by the SMSC 2026-11-24 11:45:23 +01:00, discharged 2 s later
    Pdu::Decoded m;
    decode(SR_VECTORS[0], 25, m);
    TEST_ASSERT_EQUAL(26, m.scts.year);
    TEST_ASSERT_EQUAL(11, m.scts.month);
    TEST_ASSERT_EQUAL(24, m.scts.day);
    TEST_ASSERT_EQUAL(11, m.scts.hour);
    TEST_ASSERT_EQUAL(45, m.scts.minute);
    TEST_ASSERT_EQUAL(23, m.scts.second);
    TEST_ASSERT_EQUAL_INT64(1795517123LL, m.scts.epochUtc()); // 2026-11-24 10:45:23 UTC
    TEST_ASSERT_EQUAL_INT64(2, m.dischargeTime.epochUtc() - m.scts.epochUtc());
}

static void test_ucs2_concatenated(void)
{
    for (int i = 0; i < 6; i++)
    {
        Pdu::Decoded m;
        TEST_ASSERT_EQUAL_STRING("ok", Pdu::errorText(decode(UCS2_VECTORS[i], tpduLenOf(UCS2_VECTORS[i]), m)));
        TEST_ASSERT_EQUAL((int)Pdu::Kind::Deliver, (int)m.kind);
        TEST_ASSERT_EQUAL((int)Pdu::Alphabet::Ucs2, (int)m.alphabet);
        TEST_ASSERT_EQUAL(-1, m.messageClass);
        TEST_ASSERT_TRUE(m.udhi);
        TEST_ASSERT_TRUE(m.concat.present);
        TEST_ASSERT_FALSE(m.concat.ref16);
        TEST_ASSERT_EQUAL(1, m.concat.ref);
        TEST_ASSERT_EQUAL(6, m.concat.total);
        TEST_ASSERT_EQUAL(UCS2_SEQ[i], m.concat.seq);
        TEST_ASSERT_EQUAL(6u, m.udhLen);
        TEST_ASSERT_EQUAL_STRING("+420700000001", m.address.text);
        TEST_ASSERT_EQUAL_STRING(UCS2_TEXT[i], text);
        TEST_ASSERT_EQUAL(strlen(UCS2_TEXT[i]), m.textLen);
        TEST_ASSERT_FALSE(m.loneSurrogate);
        // M0: the first and the last part had TP-MMS = 1 (0x44)
        TEST_ASSERT_EQUAL(UCS2_SEQ[i] != 1 && UCS2_SEQ[i] != 6, m.moreMessages);
    }
}

static void test_operator_gsm7_class1(void)
{
    for (int i = 0; i < 4; i++)
    {
        Pdu::Decoded m;
        TEST_ASSERT_EQUAL(OPERATOR_TPDU_LEN[i], tpduLenOf(OPERATOR_VECTORS[i]));
        TEST_ASSERT_EQUAL_STRING("ok", Pdu::errorText(decode(OPERATOR_VECTORS[i], OPERATOR_TPDU_LEN[i], m)));
        TEST_ASSERT_EQUAL_HEX8(0xB9, m.address.toa);
        TEST_ASSERT_EQUAL(3, m.address.ton()); // network specific: digits without '+'
        TEST_ASSERT_EQUAL_STRING("4603", m.address.text);
        TEST_ASSERT_EQUAL_HEX8(0x11, m.dcs);
        TEST_ASSERT_EQUAL((int)Pdu::Alphabet::Gsm7, (int)m.alphabet);
        TEST_ASSERT_EQUAL(1, m.messageClass);
        TEST_ASSERT_TRUE(m.statusReportIndication); // 0x60: SRI
        TEST_ASSERT_TRUE(m.concat.present);
        TEST_ASSERT_EQUAL(0xEE, m.concat.ref);
        TEST_ASSERT_EQUAL(4, m.concat.total);
        TEST_ASSERT_EQUAL(OPERATOR_SEQ[i], m.concat.seq);
        TEST_ASSERT_EQUAL_STRING(OPERATOR_TEXT[i], text);
        TEST_ASSERT_EQUAL(4, m.scts.tzQuarters);
    }
}

static void test_length_mismatch_and_hex(void)
{
    Pdu::Decoded m;
    const int n = tpduLenOf(UCS2_VECTORS[5]);
    TEST_ASSERT_EQUAL((int)Pdu::Error::LengthMismatch, (int)decode(UCS2_VECTORS[5], n + 1, m));
    TEST_ASSERT_EQUAL((int)Pdu::Error::LengthMismatch, (int)decode(UCS2_VECTORS[5], n - 1, m));
    TEST_ASSERT_EQUAL((int)Pdu::Error::None, (int)decode(UCS2_VECTORS[5], -1, m));
    std::string s = UCS2_VECTORS[5];
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadHex, (int)decode(s.substr(0, s.size() - 1).c_str(), -1, m));
    s[10] = 'G';
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadHex, (int)decode(s.c_str(), -1, m));
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadHex, (int)decode("", -1, m));
    // Lower-case hex is fine
    std::string lower = UCS2_VECTORS[5];
    for (char &c : lower)
    {
        c = (char)tolower(c);
    }
    TEST_ASSERT_EQUAL((int)Pdu::Error::None, (int)decode(lower.c_str(), n, m));
    TEST_ASSERT_EQUAL_STRING("motné lorum", text);
    // Too long for any PDU
    std::string big(2 * (Pdu::MAX_PDU + 1), '0');
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadHex, (int)decode(big.c_str(), -1, m));
}

// Every strict prefix of every bench vector is an error, never a message
static void test_truncation(void)
{
    std::vector<const char *> all;
    for (auto v : SR_VECTORS)
        all.push_back(v);
    for (auto v : UCS2_VECTORS)
        all.push_back(v);
    for (auto v : OPERATOR_VECTORS)
        all.push_back(v);
    for (const char *v : all)
    {
        const std::string s = v;
        for (size_t len = 2; len < s.size(); len += 2)
        {
            Pdu::Decoded m;
            const std::string p = s.substr(0, len);
            const Pdu::Error e = decode(p.c_str(), -1, m);
            TEST_ASSERT_NOT_EQUAL_MESSAGE((int)Pdu::Error::None, (int)e, p.c_str());
            TEST_ASSERT_NOT_EQUAL((int)Pdu::Error::None, (int)decode(p.c_str(), tpduLenOf(v), m));
        }
    }
}

// --- synthetic PDUs ------------------------------------------------------------------------

static Pdu::Error decodeStr(const std::string &hex, Pdu::Decoded &m)
{
    return decode(hex.c_str(), -1, m);
}

static void test_alphanumeric_sender(void)
{
    Pdu::Decoded m;
    // "Google": 6 septets = 11 useful semi-octets, TOA 0xD0
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240", "0BD0C7F7FBCC2E03"), m));
    TEST_ASSERT_TRUE(m.address.alphanumeric);
    TEST_ASSERT_EQUAL_STRING("Google", m.address.text);
    TEST_ASSERT_EQUAL_STRING("Hello", text);
    // "T-Mobile": 8 septets = 14 semi-octets
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240", "0ED0D456F32D4EB3CB"), m));
    TEST_ASSERT_EQUAL_STRING("T-Mobile", m.address.text);
}

static void test_national_and_unknown_numbers(void)
{
    Pdu::Decoded m;
    // national 0xA1 "700000001" (9 digits, odd: filler F)
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240", "09A107000000F1"), m));
    TEST_ASSERT_EQUAL_STRING("700000001", m.address.text);
    TEST_ASSERT_EQUAL(2, m.address.ton());
    // unknown 0x81, '*' '#' digits
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240", "04811A2B"), m));
    TEST_ASSERT_EQUAL_STRING("*1#2", m.address.text);
    // a filler inside the digits is refused
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadAddress,
                      (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240", "0481F122"), m));
    // address length > 20 digits
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadAddress,
                      (int)decodeStr(deliver("04", "00", "05", "C8329BFD06", "62114211543240",
                                             "1591111111111111111111"),
                                     m));
}

static void test_gsm7_extension_and_fill_bits(void)
{
    Pdu::Decoded m;
    // "€[]{}" = 10 septets
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "0A", "9BF286B7F16D509B14"), m));
    TEST_ASSERT_EQUAL_STRING("€[]{}", text);
    TEST_ASSERT_EQUAL(5u, m.textChars);
    // UDH (concat ref 0x2A, 2 parts, part 1) + "Hi": UDL 7 + 2, one fill bit
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "00", "09", "0500032A02019069"), m));
    TEST_ASSERT_EQUAL_STRING("Hi", text);
    TEST_ASSERT_EQUAL(0x2A, m.concat.ref);
    TEST_ASSERT_EQUAL(2, m.concat.total);
    TEST_ASSERT_EQUAL(1, m.concat.seq);
    // Every default-alphabet septet decodes to valid UTF-8 (no ESC)
    uint8_t ud[140] = {};
    size_t k = 0;
    for (uint8_t s = 0; s < 128; s++)
    {
        if (s != 0x1B)
        {
            Gsm7::putSeptet(ud, 0, k++, s);
        }
    }
    const std::string all = deliver("04", "00", "7F", hexOf(ud, Gsm7::octetsFor(0, k)));
    TEST_ASSERT_EQUAL(0, (int)decodeStr(all, m));
    TEST_ASSERT_EQUAL(127u, m.textChars);
    TEST_ASSERT_EQUAL('@', text[0]);
    TEST_ASSERT_EQUAL_STRING("à", text + m.textLen - 2);
    // ESC + undefined -> the default character; ESC at the end -> space
    uint8_t ud2[8] = {};
    Gsm7::putSeptet(ud2, 0, 0, 0x1B);
    Gsm7::putSeptet(ud2, 0, 1, 'A');
    Gsm7::putSeptet(ud2, 0, 2, 0x1B);
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "03", hexOf(ud2, 3)), m));
    TEST_ASSERT_EQUAL_STRING("A ", text);
}

static void test_ucs2_surrogates(void)
{
    Pdu::Decoded m;
    // "😀a" = D83D DE00 0061
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "08", "06", "D83DDE000061"), m));
    TEST_ASSERT_EQUAL_STRING("\xF0\x9F\x98\x80" "a", text);
    TEST_ASSERT_FALSE(m.loneSurrogate);
    TEST_ASSERT_EQUAL(2u, m.textChars);
    // lone high, lone low, high at the end
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "08", "06", "D83D0061DE00"), m));
    TEST_ASSERT_EQUAL_STRING("\xEF\xBF\xBD" "a\xEF\xBF\xBD", text);
    TEST_ASSERT_TRUE(m.loneSurrogate);
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "08", "04", "0061D83D"), m));
    TEST_ASSERT_EQUAL_STRING("a\xEF\xBF\xBD", text);
    // odd octet count: the last octet is ignored and flagged
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "08", "03", "006100"), m));
    TEST_ASSERT_EQUAL_STRING("a", text);
    TEST_ASSERT_TRUE(m.oddUcs2);
    // 70 x U+20AC: the longest UCS-2 text fits TEXT_MAX
    std::string ud;
    for (int i = 0; i < 70; i++)
        ud += "20AC";
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "08", "8C", ud), m));
    TEST_ASSERT_EQUAL(210u, m.textLen);
    // 160 x 'Δ' (2 bytes each): the longest GSM-7 text fits
    uint8_t g[140] = {};
    for (int i = 0; i < 160; i++)
        Gsm7::putSeptet(g, 0, (size_t)i, 0x10);
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "A0", hexOf(g, 140)), m));
    TEST_ASSERT_EQUAL(320u, m.textLen);
    // a small buffer is reported, never overrun
    char small[8];
    size_t off = 0, n = 0;
    const std::string h = deliver("04", "00", "A0", hexOf(g, 140));
    TEST_ASSERT_EQUAL((int)Pdu::Error::NoRoom, (int)Pdu::decodeHex(h.c_str(), h.size(), -1, m, small, sizeof(small),
                                                                   buf, off, n));
    TEST_ASSERT_EQUAL('\0', small[6]);
}

static void test_udh_elements(void)
{
    Pdu::Decoded m;
    // 16-bit concat ref 0x1234, 3 parts, part 2; then "AB" in UCS-2
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "08", "0B", "0608041234030200410042"), m));
    TEST_ASSERT_TRUE(m.concat.present);
    TEST_ASSERT_TRUE(m.concat.ref16);
    TEST_ASSERT_EQUAL_HEX16(0x1234, m.concat.ref);
    TEST_ASSERT_EQUAL(3, m.concat.total);
    TEST_ASSERT_EQUAL(2, m.concat.seq);
    TEST_ASSERT_EQUAL_STRING("AB", text);
    // unknown IE 0x70 (2 octets) skipped, 16-bit ports kept, national single shift (Turkish 1) flagged
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "08", "10", "0D7002AAAA05040B8423F0240101" "0041"), m));
    TEST_ASSERT_FALSE(m.concat.present);
    TEST_ASSERT_TRUE(m.hasPorts);
    TEST_ASSERT_EQUAL_HEX16(0x0B84, m.destPort);
    TEST_ASSERT_EQUAL_HEX16(0x23F0, m.srcPort);
    TEST_ASSERT_TRUE(m.nationalShift);
    TEST_ASSERT_EQUAL(1, m.singleShift);
    TEST_ASSERT_EQUAL_STRING("A", text);
    // concat with seq 0 / seq > total is ignored
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "08", "08", "0500030A02000041"), m));
    TEST_ASSERT_FALSE(m.concat.present);
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "08", "08", "0500030A02030041"), m));
    TEST_ASSERT_FALSE(m.concat.present);
    // an IE running past the UDH, a UDHL past the user data
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadUdh, (int)decodeStr(deliver("44", "08", "06", "040004010200"), m));
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadUdh, (int)decodeStr(deliver("44", "08", "04", "08000301"), m));
    // GSM-7: a UDH that takes more septets than UDL
    TEST_ASSERT_EQUAL((int)Pdu::Error::BadUdh, (int)decodeStr(deliver("44", "00", "06", "0500032A0201"), m));
    // GSM-7 locking shift (Portuguese 3) + "Hi": decoded with the default table
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("44", "00", "07", "03250103" "40A601"), m));
    TEST_ASSERT_EQUAL_STRING("Hi", text);
    TEST_ASSERT_TRUE(m.nationalShift);
    TEST_ASSERT_EQUAL(3, m.lockingShift);
}

static void test_data_coding_groups(void)
{
    struct Case
    {
        const char *dcs;
        Pdu::Alphabet a;
        int cls;
        Pdu::Waiting w;
        bool compressed;
    };
    const Case cases[] = {
        {"00", Pdu::Alphabet::Gsm7, -1, Pdu::Waiting::None, false},
        {"10", Pdu::Alphabet::Gsm7, 0, Pdu::Waiting::None, false},
        {"12", Pdu::Alphabet::Gsm7, 2, Pdu::Waiting::None, false},
        {"16", Pdu::Alphabet::Bit8, 2, Pdu::Waiting::None, false},
        {"18", Pdu::Alphabet::Ucs2, 0, Pdu::Waiting::None, false},
        {"0C", Pdu::Alphabet::Gsm7, -1, Pdu::Waiting::None, false}, // reserved alphabet -> GSM-7
        {"24", Pdu::Alphabet::Bit8, -1, Pdu::Waiting::None, true},
        {"48", Pdu::Alphabet::Ucs2, -1, Pdu::Waiting::None, false}, // automatic deletion group
        {"F0", Pdu::Alphabet::Gsm7, 0, Pdu::Waiting::None, false},
        {"F1", Pdu::Alphabet::Gsm7, 1, Pdu::Waiting::None, false},
        {"F6", Pdu::Alphabet::Bit8, 2, Pdu::Waiting::None, false},
        {"F7", Pdu::Alphabet::Bit8, 3, Pdu::Waiting::None, false},
        {"C8", Pdu::Alphabet::Gsm7, -1, Pdu::Waiting::Discard, false},
        {"D9", Pdu::Alphabet::Gsm7, -1, Pdu::Waiting::Store, false},
        {"E0", Pdu::Alphabet::Ucs2, -1, Pdu::Waiting::Store, false},
        {"80", Pdu::Alphabet::Gsm7, -1, Pdu::Waiting::None, false}, // reserved group
    };
    for (const Case &c : cases)
    {
        Pdu::Decoded m;
        // 4 octets of user data: 4 septets (GSM-7 fits in 4 octets) or 4 octets
        const Pdu::Error e = decodeStr(deliver("04", c.dcs, "04", "41424344"), m);
        TEST_ASSERT_EQUAL_MESSAGE(0, (int)e, c.dcs);
        TEST_ASSERT_EQUAL_MESSAGE((int)c.a, (int)m.alphabet, c.dcs);
        TEST_ASSERT_EQUAL_MESSAGE(c.cls, m.messageClass, c.dcs);
        TEST_ASSERT_EQUAL_MESSAGE((int)c.w, (int)m.waiting, c.dcs);
        TEST_ASSERT_EQUAL_MESSAGE(c.compressed, m.compressed, c.dcs);
        if (c.a == Pdu::Alphabet::Bit8)
        {
            TEST_ASSERT_EQUAL(0u, m.textLen);
            TEST_ASSERT_EQUAL(4u, m.udLen);
        }
    }
    Pdu::Decoded m;
    decodeStr(deliver("04", "C8", "00", ""), m);
    TEST_ASSERT_TRUE(m.waitingActive);
    TEST_ASSERT_EQUAL(0, m.waitingType);
    decodeStr(deliver("04", "D3", "00", ""), m);
    TEST_ASSERT_FALSE(m.waitingActive);
    TEST_ASSERT_EQUAL(3, m.waitingType);
}

static void test_timestamps(void)
{
    Pdu::Decoded m;
    // -05:00 = 20 quarters, sign bit: low nibble 8 | 2, high nibble 0 -> 0x0A
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "00", "", "6211421154320A"), m));
    TEST_ASSERT_TRUE(m.scts.valid);
    TEST_ASSERT_EQUAL(-20, m.scts.tzQuarters);
    TEST_ASSERT_EQUAL_INT64(1795517123LL + 3600 + 5 * 3600, m.scts.epochUtc());
    // invalid BCD: flagged, not an error
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "00", "", "6211421154A240"), m));
    TEST_ASSERT_FALSE(m.scts.valid);
    TEST_ASSERT_EQUAL_INT64(0, m.scts.epochUtc());
    // month 13
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "00", "", "62314211543240"), m));
    TEST_ASSERT_FALSE(m.scts.valid);
}

static void test_trailing_and_other_types(void)
{
    Pdu::Decoded m;
    TEST_ASSERT_EQUAL(0, (int)decodeStr(deliver("04", "00", "05", "C8329BFD06FFFF"), m));
    TEST_ASSERT_TRUE(m.trailing);
    TEST_ASSERT_EQUAL_STRING("Hello", text);
    // MTI 1 (SUBMIT / SUBMIT-REPORT) and 3 are not decoded
    TEST_ASSERT_EQUAL((int)Pdu::Error::Unsupported, (int)decodeStr("0001000C91247000000010000005C8329BFD06", m));
    TEST_ASSERT_EQUAL((int)Pdu::Error::Unsupported, (int)decodeStr("0003", m));
    // UDL above the maximum
    TEST_ASSERT_NOT_EQUAL(0, (int)decodeStr(deliver("04", "00", "A1", std::string(282, '0')), m));
    TEST_ASSERT_NOT_EQUAL(0, (int)decodeStr(deliver("04", "08", "8D", std::string(282, '0')), m));
    // status report with PI: PID, DCS, UDL and user data "Hi"
    TEST_ASSERT_EQUAL(0, (int)decodeStr("0006070C9124700000001062114211543240621142115452400007000002C834", m));
    TEST_ASSERT_TRUE(m.hasUserData);
    TEST_ASSERT_EQUAL_STRING("Hi", text);
    TEST_ASSERT_EQUAL(7, m.mr);
    // status 0x46 (permanent error), no PI
    TEST_ASSERT_EQUAL(0, (int)decodeStr("0006070C91247000000010621142115432406211421154524046", m));
    TEST_ASSERT_EQUAL(0x46, m.status);
    // a damaged optional tail (PI 0xFF: extension octet missing; UDL past the end) keeps the report
    TEST_ASSERT_EQUAL(0, (int)decodeStr("0006070C91247000000010621142115432406211421154524000FF", m));
    TEST_ASSERT_TRUE(m.trailing);
    TEST_ASSERT_EQUAL(7, m.mr);
    TEST_ASSERT_FALSE(m.hasUserData);
    TEST_ASSERT_EQUAL(0, (int)decodeStr("0006070C9124700000001062114211543240621142115452400007000005C834", m));
    TEST_ASSERT_TRUE(m.trailing);
    TEST_ASSERT_FALSE(m.hasUserData);
    TEST_ASSERT_EQUAL_STRING("", text);
    TEST_ASSERT_EQUAL(0u, m.udLen);
}

// --- SMS-SUBMIT ------------------------------------------------------------------------------

static PduSubmit::Part parts[PduSubmit::MAX_PARTS];

static PduSubmit::Error enc(const char *t, PduSubmit::Encoding e, PduSubmit::Plan &plan, bool report = false,
                            uint16_t validity = 24 * 60, const char *to = "+420700000001")
{
    PduSubmit::Options o;
    o.to = to;
    o.report = report;
    o.validityMin = validity;
    o.encoding = e;
    o.concatRef = 0x5A;
    return PduSubmit::encode(t, strlen(t), o, parts, PduSubmit::MAX_PARTS, plan);
}

static void test_submit_single(void)
{
    PduSubmit::Plan plan;
    TEST_ASSERT_EQUAL(0, (int)enc("Hello", PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(1u, plan.parts);
    TEST_ASSERT_EQUAL((int)PduSubmit::Encoding::Gsm7, (int)plan.encoding);
    char hex[PduSubmit::MAX_HEX];
    TEST_ASSERT_EQUAL(2u + 2 * parts[0].len, PduSubmit::toHex(parts[0], hex, sizeof(hex)));
    // FO 0x11 (SUBMIT, VPF relative), MR 0, DA, PID 0, DCS 0, VP 0xA7 (24 h), UDL 5
    TEST_ASSERT_EQUAL_STRING("0011000C912470000000100000A705C8329BFD06", hex);
    TEST_ASSERT_EQUAL(19, parts[0].len);
    // with a report: FO 0x31; UCS-2 forced: DCS 0x08
    TEST_ASSERT_EQUAL(0, (int)enc("Hi", PduSubmit::Encoding::Ucs2, plan, true, 72 * 60, "+420123456789"));
    PduSubmit::toHex(parts[0], hex, sizeof(hex));
    TEST_ASSERT_EQUAL_STRING("0031000C912410325476980008A90400480069", hex);
    // odd digit count: filler
    TEST_ASSERT_EQUAL(0, (int)enc("A", PduSubmit::Encoding::Gsm7, plan, false, 5, "+4209"));
    PduSubmit::toHex(parts[0], hex, sizeof(hex));
    TEST_ASSERT_EQUAL_STRING("001100049124900000000141", hex);
    // extension characters take 2 septets
    TEST_ASSERT_EQUAL(0, (int)enc("€[]{}", PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(10u, plan.units);
    PduSubmit::toHex(parts[0], hex, sizeof(hex));
    TEST_ASSERT_EQUAL_STRING("0011000C912470000000100000A70A9BF286B7F16D509B14", hex);
    // a too small hex buffer
    TEST_ASSERT_EQUAL(0u, PduSubmit::toHex(parts[0], hex, 10));
}

static void test_submit_errors(void)
{
    PduSubmit::Plan plan;
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadNumber, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 60, "420700000001"));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadNumber, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 60, "+"));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadNumber, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 60, "+1234567890123456"));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadNumber, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 60, "+42 0"));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadNumber, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 60, nullptr));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadValidity, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 0));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadValidity, (int)enc("x", PduSubmit::Encoding::Auto, plan, false, 72 * 60 + 1));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::NotGsm7, (int)enc("č", PduSubmit::Encoding::Gsm7, plan));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadUtf8, (int)enc("\xC3", PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadUtf8, (int)enc("\xC0\x80", PduSubmit::Encoding::Auto, plan)); // overlong
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadUtf8, (int)enc("\xED\xA0\x80", PduSubmit::Encoding::Auto, plan)); // surrogate
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::BadUtf8, (int)enc("\xF4\x90\x80\x80", PduSubmit::Encoding::Auto, plan));
    // too few slots
    PduSubmit::Options o;
    o.to = "+420700000001";
    const std::string t(200, 'a');
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::NoRoom, (int)PduSubmit::encode(t.c_str(), t.size(), o, parts, 1, plan));
}

static void test_validity(void)
{
    TEST_ASSERT_EQUAL(0, PduSubmit::validityPeriod(1));
    TEST_ASSERT_EQUAL(0, PduSubmit::validityPeriod(5));
    TEST_ASSERT_EQUAL(1, PduSubmit::validityPeriod(6));
    TEST_ASSERT_EQUAL(11, PduSubmit::validityPeriod(60));
    TEST_ASSERT_EQUAL(143, PduSubmit::validityPeriod(720));
    TEST_ASSERT_EQUAL(144, PduSubmit::validityPeriod(721));
    TEST_ASSERT_EQUAL(167, PduSubmit::validityPeriod(1440));
    TEST_ASSERT_EQUAL(168, PduSubmit::validityPeriod(1441));
    TEST_ASSERT_EQUAL(168, PduSubmit::validityPeriod(2880));
    TEST_ASSERT_EQUAL(169, PduSubmit::validityPeriod(4320));
    // every validity is covered: the period is never shorter than asked
    for (uint16_t m = 1; m <= PduSubmit::MAX_VALIDITY_MIN; m++)
    {
        TEST_ASSERT_TRUE(PduSubmit::validityMinutes(PduSubmit::validityPeriod(m)) >= m);
    }
}

// Turns a SUBMIT part into a DELIVER from the same address, for decoding
static std::string asDeliver(const PduSubmit::Part &p)
{
    const uint8_t *t = p.tpdu;
    const uint8_t daLen = t[2];
    const size_t daOctets = (daLen + 1) / 2;
    std::string s = "00";
    const uint8_t fo = (uint8_t)(0x04 | (t[0] & 0x40));
    s += hexOf(&fo, 1);
    s += hexOf(t + 2, 2 + daOctets);           // DA length + TOA + digits
    s += hexOf(t + 4 + daOctets, 2);           // PID, DCS
    s += "62114211543240";                     // SCTS
    s += hexOf(t + 4 + daOctets + 3, p.len - (4 + daOctets + 3)); // UDL + UD (VP skipped)
    return s;
}

static std::string decodeParts(size_t n, bool &ok)
{
    std::string all;
    ok = true;
    for (size_t i = 0; i < n; i++)
    {
        Pdu::Decoded m;
        const std::string h = asDeliver(parts[i]);
        if (decode(h.c_str(), parts[i].len + 5, m) != Pdu::Error::None) // - MR - VP + SCTS
        {
            ok = false;
            return all;
        }
        if (n > 1 && (!m.concat.present || m.concat.seq != i + 1 || m.concat.total != n || m.concat.ref != 0x5A))
        {
            ok = false;
        }
        all += text;
    }
    return all;
}

static void test_split_gsm7(void)
{
    PduSubmit::Plan plan;
    std::string t(160, 'a');
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(1u, plan.parts);
    TEST_ASSERT_EQUAL(140 + 14, parts[0].len); // 14 header octets with a 12-digit number
    t += "b";
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(2u, plan.parts);
    TEST_ASSERT_EQUAL(153, parts[0].units);
    TEST_ASSERT_EQUAL(8, parts[1].units);
    bool ok;
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    // an ESC pair at the boundary moves to the next part
    t = std::string(152, 'a') + "€" + std::string(7, 'z'); // 161 septets
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(2u, plan.parts);
    TEST_ASSERT_EQUAL(152, parts[0].units);
    TEST_ASSERT_EQUAL(9, parts[1].units);
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    // 10 parts = 1530 septets; one more is refused
    t = std::string(1530, 'x');
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Gsm7, plan));
    TEST_ASSERT_EQUAL(10u, plan.parts);
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    t += "x";
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::TooLong, (int)enc(t.c_str(), PduSubmit::Encoding::Gsm7, plan));
    // euro signs (2 septets each): 76 per part (152 septets), 760 fit in 10 parts, 765 do not
    t = "";
    for (int i = 0; i < 760; i++)
        t += "€";
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL((int)PduSubmit::Encoding::Gsm7, (int)plan.encoding);
    TEST_ASSERT_EQUAL(10u, plan.parts);
    TEST_ASSERT_EQUAL(152, parts[0].units);
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    for (int i = 0; i < 5; i++)
        t += "€";
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::TooLong, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
}

static void test_split_ucs2(void)
{
    PduSubmit::Plan plan;
    std::string t;
    for (int i = 0; i < 70; i++)
        t += "č";
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL((int)PduSubmit::Encoding::Ucs2, (int)plan.encoding);
    TEST_ASSERT_EQUAL(1u, plan.parts);
    TEST_ASSERT_EQUAL(140 + 14, parts[0].len);
    t += "č";
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(2u, plan.parts);
    TEST_ASSERT_EQUAL(67, parts[0].units);
    bool ok;
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    // a surrogate pair at units 67/68 moves to the next part
    t = "";
    for (int i = 0; i < 66; i++)
        t += "ř";
    t += "\xF0\x9F\x98\x80" "end";
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(2u, plan.parts);
    TEST_ASSERT_EQUAL(66, parts[0].units);
    TEST_ASSERT_EQUAL(5, parts[1].units);
    TEST_ASSERT_EQUAL_STRING(t.c_str(), decodeParts(plan.parts, ok).c_str());
    TEST_ASSERT_TRUE(ok);
    // 670 units = 10 parts; one more is refused
    t = std::string(670, 'a');
    TEST_ASSERT_EQUAL(0, (int)enc(t.c_str(), PduSubmit::Encoding::Ucs2, plan));
    TEST_ASSERT_EQUAL(10u, plan.parts);
    t += "a";
    TEST_ASSERT_EQUAL((int)PduSubmit::Error::TooLong, (int)enc(t.c_str(), PduSubmit::Encoding::Ucs2, plan));
    // empty text: one empty part
    TEST_ASSERT_EQUAL(0, (int)enc("", PduSubmit::Encoding::Auto, plan));
    TEST_ASSERT_EQUAL(1u, plan.parts);
    TEST_ASSERT_EQUAL(0, parts[0].units);
}

// Random texts from a mixed pool, fixed seed: encode -> decode = the text
static void test_round_trip(void)
{
    static const char *const POOL[] = {"a", "Z", "0", " ", "\n", "@", "€", "[", "]", "{", "}", "^", "~", "|", "\\",
                                       "Δ", "é", "à", "Ä", "ß", "č", "ř", "ž", "ů", "Ж", "中", "\xF0\x9F\x98\x80",
                                       "\xF0\x9F\x91\x8D", "\x0C", "¤", "¿", "§"};
    const size_t poolN = sizeof(POOL) / sizeof(POOL[0]);
    uint32_t seed = 12345;
    auto rnd = [&seed]() {
        seed = seed * 1103515245u + 12345u;
        return (seed >> 16) & 0x7FFF;
    };
    int checked = 0;
    for (int round = 0; round < 3000; round++)
    {
        std::string t;
        const int n = (int)(rnd() % 700);
        const bool gsmOnly = (round % 3) == 0;
        for (int i = 0; i < n; i++)
        {
            const char *c = POOL[rnd() % (gsmOnly ? 16 : poolN)];
            t += c;
        }
        const PduSubmit::Encoding e = (PduSubmit::Encoding)(round % 3);
        PduSubmit::Plan plan;
        const PduSubmit::Error err = enc(t.c_str(), e, plan);
        if (err == PduSubmit::Error::TooLong || err == PduSubmit::Error::NotGsm7)
        {
            continue;
        }
        TEST_ASSERT_EQUAL(0, (int)err);
        for (size_t p = 0; p < plan.parts; p++)
        {
            TEST_ASSERT_TRUE(parts[p].len <= PduSubmit::MAX_TPDU);
            TEST_ASSERT_TRUE(parts[p].units <= (plan.parts > 1 ? (plan.encoding == PduSubmit::Encoding::Ucs2 ? 67 : 153)
                                                               : (plan.encoding == PduSubmit::Encoding::Ucs2 ? 70 : 160)));
        }
        bool ok;
        const std::string back = decodeParts(plan.parts, ok);
        TEST_ASSERT_TRUE(ok);
        TEST_ASSERT_EQUAL_STRING(t.c_str(), back.c_str());
        checked++;
    }
    TEST_ASSERT_TRUE(checked > 1500);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_status_reports);
    RUN_TEST(test_ucs2_concatenated);
    RUN_TEST(test_operator_gsm7_class1);
    RUN_TEST(test_length_mismatch_and_hex);
    RUN_TEST(test_truncation);
    RUN_TEST(test_alphanumeric_sender);
    RUN_TEST(test_national_and_unknown_numbers);
    RUN_TEST(test_gsm7_extension_and_fill_bits);
    RUN_TEST(test_ucs2_surrogates);
    RUN_TEST(test_udh_elements);
    RUN_TEST(test_data_coding_groups);
    RUN_TEST(test_timestamps);
    RUN_TEST(test_trailing_and_other_types);
    RUN_TEST(test_submit_single);
    RUN_TEST(test_submit_errors);
    RUN_TEST(test_validity);
    RUN_TEST(test_split_gsm7);
    RUN_TEST(test_split_ucs2);
    RUN_TEST(test_round_trip);
    return UNITY_END();
}
