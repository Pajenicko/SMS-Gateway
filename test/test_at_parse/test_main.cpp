/**
 * Native unit tests for the pure parts of the modem task: the AT line /
 * URC classifier and answer parsers (src/Modem/AtParse.h), the CMGS result
 * classification (src/Sms/CmsClass.h), number masking and normalisation
 * (src/Sms/Numbers.h) and the seen-records table (src/Modem/SeenTable.h).
 * The lines are the ones the A7682E sent on the bench in M0.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>

#include "../../src/Hardware/Hold.h"
#include "../../src/Modem/AtParse.h"
#include "../../src/Modem/LineAssembler.h"
#include "../../src/Modem/ListPairer.h"
#include "../../src/Modem/MalformedTracker.h"
#include "../../src/Modem/PinPolicy.h"
#include "../../src/Sms/CmgsResult.h"
#include "../../src/Modem/SeenTable.h"
#include "../../src/Sms/CmsClass.h"
#include "../../src/Sms/Numbers.h"
#include "../../src/Sms/StatusReport.h"

void setUp(void) {}
void tearDown(void) {}

using L = AtParse::Line;
using U = AtParse::Urc;

static L cls(const char *s, const char *pending, int &code, U &urc)
{
    return AtParse::classify(s, pending, code, urc);
}

static void test_classify_finals(void)
{
    int code;
    U u;
    TEST_ASSERT_EQUAL((int)L::Ok, (int)cls("OK", nullptr, code, u));
    TEST_ASSERT_EQUAL((int)L::Error, (int)cls("ERROR", nullptr, code, u));
    TEST_ASSERT_EQUAL((int)L::CmsError, (int)cls("+CMS ERROR: 38", nullptr, code, u));
    TEST_ASSERT_EQUAL(38, code);
    TEST_ASSERT_EQUAL((int)L::CmsError, (int)cls("+CMS ERROR: 303", "+CMGS:", code, u));
    TEST_ASSERT_EQUAL(303, code);
    TEST_ASSERT_EQUAL((int)L::CmeError, (int)cls("+CME ERROR: 10", nullptr, code, u));
    TEST_ASSERT_EQUAL(10, code);
    // verbose text (CMEE=2) has no number
    TEST_ASSERT_EQUAL((int)L::CmeError, (int)cls("+CME ERROR: SIM not inserted", nullptr, code, u));
    TEST_ASSERT_EQUAL(-1, code);
    TEST_ASSERT_EQUAL((int)L::Prompt, (int)cls("> ", nullptr, code, u));
    TEST_ASSERT_EQUAL((int)L::Echo, (int)cls("ATE0", nullptr, code, u));
    TEST_ASSERT_EQUAL((int)L::Empty, (int)cls("", nullptr, code, u));
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("+CMGS: 4", "+CMGS:", code, u));
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("0791246030500200", "+CMGL:", code, u));
    // OKAY is not OK
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("OKAY", nullptr, code, u));
}

static void test_classify_urcs(void)
{
    int code;
    U u;
    struct Case
    {
        const char *line;
        U urc;
    };
    const Case cases[] = {
        {"+CMTI: \"ME\",4", U::Cmti},     {"+CDSI: \"ME\",12", U::Cdsi},      {"+CMT: ,25", U::Cmt},
        {"+CDS: 25", U::Cds},             {"RING", U::Ring},                  {"+CLIP: \"+420700000001\",145,,,,0", U::Clip},
        {"*ATREADY: 1", U::AtReady},      {"+CPIN: READY", U::Cpin},          {"SMS DONE", U::SmsDone},
        {"PB DONE", U::PbDone},           {"POWERD DOWN", U::PowerDown},      {"+SMS FULL", U::SmsFull},
        {"+CEREG: 1", U::Reg},            {"+CGEV: ME PDN ACT 1", U::Noise},  {"*PSUTTZ: 26/11/24", U::Noise},
        {"VOICE CALL: END", U::Noise},    {"NO CARRIER", U::Noise},
    };
    for (const Case &c : cases)
    {
        TEST_ASSERT_EQUAL_MESSAGE((int)L::Urc, (int)cls(c.line, "+CMGL:", code, u), c.line);
        TEST_ASSERT_EQUAL_MESSAGE((int)c.urc, (int)u, c.line);
    }
    // The answer of the command in progress is not a URC
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("+CPIN: READY", "+CPIN:", code, u));
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("+CEREG: 0,1", "+CEREG:", code, u));
    // +CDSI between the prompt and the CMGS result (M0) is a URC
    TEST_ASSERT_EQUAL((int)L::Urc, (int)cls("+CDSI: \"ME\",3", "+CMGS:", code, u));
    // Unknown lines are information (ignored outside a command)
    TEST_ASSERT_EQUAL((int)L::Info, (int)cls("Manufacturer: SIMCOM INCORPORATED", nullptr, code, u));
}

static void test_cmgl_cmgr_headers(void)
{
    int idx, stat, len;
    TEST_ASSERT_TRUE(AtParse::cmglHeader("+CMGL: 4,1,,159", idx, stat, len));
    TEST_ASSERT_EQUAL(4, idx);
    TEST_ASSERT_EQUAL(1, stat);
    TEST_ASSERT_EQUAL(159, len);
    TEST_ASSERT_TRUE(AtParse::cmglHeader("+CMGL: 12,0,\"alpha, with comma\",25", idx, stat, len));
    TEST_ASSERT_EQUAL(12, idx);
    TEST_ASSERT_EQUAL(25, len);
    TEST_ASSERT_FALSE(AtParse::cmglHeader("+CMGL: 4,1,,0", idx, stat, len));
    TEST_ASSERT_FALSE(AtParse::cmglHeader("+CMGL: 4,7,,20", idx, stat, len));
    TEST_ASSERT_FALSE(AtParse::cmglHeader("+CMGL: x,1,,20", idx, stat, len));
    TEST_ASSERT_FALSE(AtParse::cmglHeader("+CMGL: 4", idx, stat, len));
    TEST_ASSERT_FALSE(AtParse::cmglHeader("+CMGR: 4,1,,20", idx, stat, len));
    TEST_ASSERT_TRUE(AtParse::cmgrHeader("+CMGR: 1,,25", stat, len));
    TEST_ASSERT_EQUAL(1, stat);
    TEST_ASSERT_EQUAL(25, len);
    TEST_ASSERT_FALSE(AtParse::cmgrHeader("+CMGR: 1,,", stat, len));
    char st[4];
    TEST_ASSERT_TRUE(AtParse::storedIndication("+CMTI: \"ME\",4", st, idx));
    TEST_ASSERT_EQUAL_STRING("ME", st);
    TEST_ASSERT_EQUAL(4, idx);
    TEST_ASSERT_TRUE(AtParse::storedIndication("+CDSI: \"SM\",14", st, idx));
    TEST_ASSERT_EQUAL_STRING("SM", st);
    TEST_ASSERT_FALSE(AtParse::storedIndication("+CMTI: \"LONGNAME\",4", st, idx));
    TEST_ASSERT_FALSE(AtParse::storedIndication("+CMTI: \"ME\"", st, idx));
    TEST_ASSERT_TRUE(AtParse::isHexLine("07912460", 8));
    TEST_ASSERT_FALSE(AtParse::isHexLine("0791246", 7));
    TEST_ASSERT_FALSE(AtParse::isHexLine("+CMTI", 5));
}

static void test_status_answers(void)
{
    int a, b;
    TEST_ASSERT_TRUE(AtParse::csq("+CSQ: 23,99", a, b));
    TEST_ASSERT_EQUAL(23, a);
    TEST_ASSERT_EQUAL(-67, b);
    TEST_ASSERT_TRUE(AtParse::csq("+CSQ: 99,99", a, b));
    TEST_ASSERT_EQUAL(0, b);
    TEST_ASSERT_TRUE(AtParse::regStat("+CEREG: 0,1", true, a));
    TEST_ASSERT_EQUAL(1, a);
    TEST_ASSERT_TRUE(AtParse::registered(a));
    TEST_ASSERT_TRUE(AtParse::regStat("+CREG: 2,5,\"1A2B\",\"01C3D4E5\",7", true, a));
    TEST_ASSERT_EQUAL(5, a);
    TEST_ASSERT_TRUE(AtParse::registered(a));
    TEST_ASSERT_TRUE(AtParse::regStat("+CEREG: 2", false, a));
    TEST_ASSERT_EQUAL(2, a);
    TEST_ASSERT_FALSE(AtParse::registered(a));
    TEST_ASSERT_FALSE(AtParse::regStat("+CEREG: 0", true, a));
    char name[24];
    TEST_ASSERT_TRUE(AtParse::cops("+COPS: 0,0,\"T-Mobile CZ\",7", name, sizeof(name), a));
    TEST_ASSERT_EQUAL_STRING("T-Mobile CZ", name);
    TEST_ASSERT_EQUAL(7, a);
    TEST_ASSERT_TRUE(AtParse::cops("+COPS: 0", name, sizeof(name), a));
    TEST_ASSERT_EQUAL_STRING("", name);
    char small[5];
    TEST_ASSERT_TRUE(AtParse::cops("+COPS: 0,0,\"T-Mobile CZ\",7", small, sizeof(small), a));
    TEST_ASSERT_EQUAL_STRING("T-Mo", small);
    TEST_ASSERT_TRUE(AtParse::cpms("+CPMS: \"ME\",3,180,\"ME\",3,180,\"ME\",3,180", a, b));
    TEST_ASSERT_EQUAL(3, a);
    TEST_ASSERT_EQUAL(180, b);
    TEST_ASSERT_TRUE(AtParse::cpms("+CPMS: 12,15,12,15,12,15", a, b));
    TEST_ASSERT_EQUAL(12, a);
    TEST_ASSERT_EQUAL(15, b);
    TEST_ASSERT_FALSE(AtParse::cpms("+CPMS: 16,15", a, b));
    char mem[4];
    TEST_ASSERT_TRUE(AtParse::cpmsStorage("+CPMS: \"SM\",4,15,\"SM\",4,15,\"SM\",4,15", mem));
    TEST_ASSERT_EQUAL_STRING("SM", mem);
    TEST_ASSERT_TRUE(AtParse::cpmsStorage("+CPMS: \"ME\",6,180,\"ME\",6,180,\"ME\",6,180", mem));
    TEST_ASSERT_EQUAL_STRING("ME", mem);
    TEST_ASSERT_FALSE(AtParse::cpmsStorage("+CPMS: 4,15,4,15,4,15", mem)); // answer of CPMS=: no names
    TEST_ASSERT_FALSE(AtParse::cpmsStorage("+CPMS: \"LONGNAME\",1,2", mem));
    TEST_ASSERT_TRUE(AtParse::csca("+CSCA: \"+420603052000\",145", name, sizeof(name)));
    TEST_ASSERT_EQUAL_STRING("+420603052000", name);
    TEST_ASSERT_TRUE(AtParse::csca("+CSCA: \"\",129", name, sizeof(name)));
    TEST_ASSERT_EQUAL_STRING("", name);
    TEST_ASSERT_TRUE(AtParse::clip("+CLIP: \"+420700000001\",145,,,,0", name, sizeof(name)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", name);
    TEST_ASSERT_EQUAL((int)AtParse::Sim::Ready, (int)AtParse::cpin("+CPIN: READY"));
    TEST_ASSERT_EQUAL((int)AtParse::Sim::Pin, (int)AtParse::cpin("+CPIN: SIM PIN"));
    TEST_ASSERT_EQUAL((int)AtParse::Sim::Puk, (int)AtParse::cpin("+CPIN: SIM PUK"));
    TEST_ASSERT_EQUAL((int)AtParse::Sim::Other, (int)AtParse::cpin("+CPIN: SIM PIN2"));
    TEST_ASSERT_EQUAL((int)AtParse::Sim::Unknown, (int)AtParse::cpin("+CSQ: 1,1"));
}

static void test_cclk(void)
{
    int64_t e;
    int tz;
    // M0: local time with +04 quarter hours (CET)
    TEST_ASSERT_TRUE(AtParse::cclk("+CCLK: \"26/11/24,11:50:23+04\"", e, tz));
    TEST_ASSERT_EQUAL(4, tz);
    TEST_ASSERT_EQUAL_INT64(1795517423LL, e); // 2026-11-24 10:50:23 UTC
    TEST_ASSERT_TRUE(AtParse::cclk("+CCLK: \"26/07/01,00:30:00+08\"", e, tz));
    TEST_ASSERT_EQUAL(8, tz);
    TEST_ASSERT_EQUAL_INT64(1782858600LL, e); // 2026-06-30 22:30 UTC
    TEST_ASSERT_TRUE(AtParse::cclk("+CCLK: \"26/03/01,02:00:00-20\"", e, tz));
    TEST_ASSERT_EQUAL(-20, tz);
    // before the network time arrived (M0) / malformed
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: \"70/01/01,00:00:05+00\"", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: \"23/12/31,23:59:59+00\"", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: \"26/13/01,00:00:00+00\"", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: \"26/11/24 11:50:23+04\"", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: \"26/11/24,11:50:23+04", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CCLK: 26/11/24", e, tz));
    TEST_ASSERT_FALSE(AtParse::cclk("+CSQ: 1", e, tz));
}

static void test_cms_classification(void)
{
    using R = CmsClass::Result;
    // M0: 38 for an invalid national number, 21 for an unknown country code
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)CmsClass::classify(38));
    TEST_ASSERT_EQUAL(2, CmsClass::maxAttempts(38));
    TEST_ASSERT_EQUAL((int)R::NotSentPermanent, (int)CmsClass::classify(21));
    for (int c : {41, 42, 47, 330, 331, 314})
    {
        TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)CmsClass::classify(c));
        TEST_ASSERT_EQUAL(5, CmsClass::maxAttempts(c));
    }
    for (int c : {1, 21, 28, 29, 50, 96, 304, 305})
    {
        TEST_ASSERT_EQUAL((int)R::NotSentPermanent, (int)CmsClass::classify(c));
    }
    for (int c : {332, 500, 300, 111, 127, 512, 999, -1})
    {
        TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)CmsClass::classify(c));
    }
    // Before the prompt nothing went out: never ambiguous
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)CmsClass::beforePrompt(332));
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)CmsClass::beforePrompt(-1));
    TEST_ASSERT_EQUAL((int)R::NotSentPermanent, (int)CmsClass::beforePrompt(304));
    TEST_ASSERT_EQUAL_STRING("ambiguous", CmsClass::name(R::Ambiguous));
}

static void test_numbers(void)
{
    char out[Numbers::MAX_TEXT];
    Numbers::mask("+420700000001", out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("+420******001", out);
    Numbers::mask("700000001", out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("*******01", out);
    Numbers::mask("+4209", out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("+**09", out);
    Numbers::mask("4603", out, sizeof(out));
    TEST_ASSERT_EQUAL_STRING("****", out);
    Numbers::mask("T-Mobile", out, sizeof(out), true);
    TEST_ASSERT_EQUAL_STRING("T-Mobile", out);
    Numbers::mask("A\nB", out, sizeof(out), true);
    TEST_ASSERT_EQUAL_STRING("A?B", out);
    Numbers::mask("Bankov\xC3\xA9", out, sizeof(out), true); // UTF-8 in an alphanumeric sender stays
    TEST_ASSERT_EQUAL_STRING("Bankov\xC3\xA9", out);
    char tiny[6];
    Numbers::mask("+420700000001", tiny, sizeof(tiny));
    TEST_ASSERT_EQUAL_STRING("+420*", tiny);

    TEST_ASSERT_TRUE(Numbers::normalize("+420700000001", 1, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_TRUE(Numbers::normalize("700000001", 2, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_TRUE(Numbers::normalize("420700000001", 0, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_TRUE(Numbers::normalize("00420700000001", 0, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_TRUE(Numbers::normalize("0700000001", 2, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_TRUE(Numbers::normalize("420700000001", 1, "420", 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+420700000001", out);
    TEST_ASSERT_FALSE(Numbers::normalize("T-Mobile", 5, "420", 9, out, sizeof(out)));
    TEST_ASSERT_FALSE(Numbers::normalize("*123#", 0, "420", 9, out, sizeof(out)));
    TEST_ASSERT_FALSE(Numbers::normalize("", 1, "420", 9, out, sizeof(out)));
    TEST_ASSERT_FALSE(Numbers::normalize("1234567890123456", 1, "420", 9, out, sizeof(out)));
    // no country code given: national numbers keep their digits
    TEST_ASSERT_TRUE(Numbers::normalize("0700000001", 2, nullptr, 9, out, sizeof(out)));
    TEST_ASSERT_EQUAL_STRING("+700000001", out);
}

static void test_seen_table(void)
{
    using S = SeenTable::State;
    static SeenTable t;
    TEST_ASSERT_EQUAL(8u, sizeof(SeenTable::Entry));
    t.beginScan(0);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(0, 4, 0xAAAA));
    t.set(0, 4, 0xAAAA, S::Delivered);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(0, 5, 0xBBBB));
    t.set(0, 5, 0xBBBB, S::Failed);
    TEST_ASSERT_EQUAL(0u, t.endScan(0));
    // The next scan lists the same records: known
    t.beginScan(0);
    TEST_ASSERT_EQUAL((int)S::Delivered, (int)t.seen(0, 4, 0xAAAA));
    TEST_ASSERT_EQUAL((int)S::Failed, (int)t.seen(0, 5, 0xBBBB));
    // The same index in the other storage is another record
    TEST_ASSERT_EQUAL(0u, t.endScan(0));
    t.beginScan(1);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(1, 4, 0xAAAA));
    t.set(1, 4, 0xAAAA, S::Delivered);
    TEST_ASSERT_EQUAL(0u, t.endScan(1));
    // A garbled read of index 4 (other hash) leaves the entry alone
    t.beginScan(0);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(0, 4, 0xDEAD));
    TEST_ASSERT_EQUAL((int)S::Delivered, (int)t.known(0, 4, 0xAAAA));
    // Index 4 holds another record now (handed over after its re-read); index 5 is gone
    t.beginScan(0);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(0, 4, 0xCCCC));
    t.set(0, 4, 0xCCCC, S::Delivered);
    TEST_ASSERT_EQUAL(1u, t.endScan(0));
    TEST_ASSERT_EQUAL(2u, t.count(S::Free)); // used entries: ME 4, SM 4
    // Ack: only for the delivered record with the same hash
    TEST_ASSERT_FALSE(t.ack(0, 4, 0xAAAA));
    TEST_ASSERT_TRUE(t.ack(0, 4, 0xCCCC));
    TEST_ASSERT_FALSE(t.ack(0, 4, 0xCCCC));
    uint16_t idx;
    uint32_t h;
    // Not deletable until a complete list showed the same record again
    TEST_ASSERT_FALSE(t.nextDeletable(0, idx, h));
    t.beginScan(0);
    TEST_ASSERT_EQUAL((int)S::Acked, (int)t.seen(0, 4, 0xCCCC));
    t.endScan(0);
    TEST_ASSERT_FALSE(t.nextDeletable(1, idx, h)); // only ME 4
    TEST_ASSERT_TRUE(t.nextDeletable(0, idx, h));
    TEST_ASSERT_EQUAL(4, idx);
    TEST_ASSERT_EQUAL_HEX32(0xCCCC, h);
    t.remove(0, 4);
    TEST_ASSERT_FALSE(t.nextDeletable(0, idx, h));
    // known() never changes the table
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.known(1, 4, 0x1234));
    TEST_ASSERT_EQUAL((int)S::Delivered, (int)t.known(1, 4, 0xAAAA));
    // An acked record listed with another hash is never confirmed (SM 4 is not listed: dropped)
    t.beginScan(1);
    t.set(1, 9, 0x99, S::Delivered);
    t.endScan(1);
    TEST_ASSERT_TRUE(t.ack(1, 9, 0x99));
    t.beginScan(1);
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(1, 9, 0x98));
    t.endScan(1); // not listed with its hash: dropped, never deleted
    TEST_ASSERT_FALSE(t.nextDeletable(1, idx, h));
    // A full table drops its oldest entry
    t.clear();
    for (uint16_t i = 0; i < SeenTable::CAPACITY; i++)
    {
        t.beginScan(0);
        t.set(0, i, i, S::Delivered);
    }
    TEST_ASSERT_EQUAL(0u, t.evicted());
    t.beginScan(0);
    t.set(0, 999, 1, S::Delivered);
    TEST_ASSERT_EQUAL(1u, t.evicted());
    TEST_ASSERT_EQUAL((int)S::Free, (int)t.seen(0, 0, 0)); // index 0 was the oldest
    TEST_ASSERT_EQUAL((int)S::Delivered, (int)t.seen(0, 1, 1));
    TEST_ASSERT_NOT_EQUAL(SeenTable::hashOf((const uint8_t *)"ab", 2), SeenTable::hashOf((const uint8_t *)"ba", 2));
}

static void test_status_report_key(void)
{
    // A bench report (MR 0, international TP-RA) and the same in national form
    static const char *const SR = "0006000C91247000000010621142115432406211421154524000";
    static const char *const SR_NATIONAL = "00060509A107000000F162114211543240621142115452404600";
    Pdu::Decoded m;
    char text[Pdu::TEXT_MAX];
    uint8_t buf[Pdu::MAX_PDU];
    size_t off, n;
    TEST_ASSERT_EQUAL(0, (int)Pdu::decodeHex(SR, strlen(SR), -1, m, text, sizeof(text), buf, off, n));
    StatusReport::Key k;
    TEST_ASSERT_TRUE(StatusReport::key(m, "420", 9, k));
    TEST_ASSERT_EQUAL(0, k.mr);
    TEST_ASSERT_EQUAL_STRING("+420700000001", k.recipient);
    TEST_ASSERT_EQUAL_INT64(1795517123LL, k.sctsUtc);
    TEST_ASSERT_EQUAL_INT64(1795517125LL, k.dischargeUtc);
    TEST_ASSERT_EQUAL((int)StatusReport::Outcome::Delivered, (int)k.outcome);
    // MR 5 to 9 national digits, status 0x46 (permanent error), an empty PI
    TEST_ASSERT_EQUAL(0, (int)Pdu::decodeHex(SR_NATIONAL, strlen(SR_NATIONAL), -1, m, text, sizeof(text), buf, off, n));
    TEST_ASSERT_TRUE(StatusReport::key(m, "420", 9, k));
    TEST_ASSERT_EQUAL(5, k.mr);
    TEST_ASSERT_EQUAL_STRING("+420700000001", k.recipient);
    TEST_ASSERT_EQUAL((int)StatusReport::Outcome::Failed, (int)k.outcome);
    TEST_ASSERT_EQUAL((int)StatusReport::Outcome::Pending, (int)StatusReport::outcome(0x20));
    TEST_ASSERT_EQUAL((int)StatusReport::Outcome::Delivered, (int)StatusReport::outcome(0x1F));
    // Not a report
    Pdu::Decoded d;
    TEST_ASSERT_FALSE(StatusReport::key(d, "420", 9, k));
}

// Feeds text; returns the lines / prompts as "L:<line>" / "P"
static std::string feedAll(LineAssembler &a, const char *text, bool prompt = false)
{
    std::string out;
    for (const char *p = text; *p; p++)
    {
        switch (a.feed((uint8_t)*p, prompt))
        {
        case LineAssembler::Out::Line:
            out += "L:";
            out += a.line();
            out += "|";
            break;
        case LineAssembler::Out::Prompt:
            out += "P|";
            break;
        default:
            break;
        }
    }
    return out;
}

static void test_line_assembler(void)
{
    static LineAssembler a;
    TEST_ASSERT_EQUAL_STRING("L:OK|L:+CMTI: \"ME\",4|", feedAll(a, "\r\nOK\r\n\r\n+CMTI: \"ME\",4\r\n").c_str());
    // The prompt has no line end and is only reported when waited for
    TEST_ASSERT_EQUAL_STRING("P|", feedAll(a, "\r\n> ", true).c_str());
    TEST_ASSERT_EQUAL_STRING("L:> x|", feedAll(a, "\r\n> x\r\n", false).c_str());
    // M0: +CDSI between the prompt and the result
    TEST_ASSERT_EQUAL_STRING("P|L:+CDSI: \"ME\",3|L:+CMGS: 5|L:OK|",
                             feedAll(a, "\r\n> \r\n+CDSI: \"ME\",3\r\n\r\n+CMGS: 5\r\n\r\nOK\r\n", true).c_str());
    // A UART error in the middle of a line drops that line up to its end
    TEST_ASSERT_EQUAL_STRING("", feedAll(a, "+CMGL: 4,1,,1").c_str());
    TEST_ASSERT_TRUE(a.partial());
    a.dropPartial();
    TEST_ASSERT_EQUAL_STRING("L:OK|", feedAll(a, "59\r\nOK\r\n").c_str());
    TEST_ASSERT_EQUAL(1u, a.dropped());
    // At a line boundary nothing is dropped
    feedAll(a, "OK\r\n");
    a.dropPartial();
    TEST_ASSERT_EQUAL_STRING("L:ERROR|", feedAll(a, "ERROR\r\n").c_str());
    TEST_ASSERT_EQUAL(1u, a.dropped());
    // A line too long is dropped, the next one is fine
    std::string longLine(LineAssembler::CAP + 10, 'A');
    longLine += "\r\nOK\r\n";
    TEST_ASSERT_EQUAL_STRING("L:OK|", feedAll(a, longLine.c_str()).c_str());
    TEST_ASSERT_EQUAL(1u, a.tooLong());
    // The longest PDU line fits
    std::string pdu(2 * Pdu::MAX_PDU, 'F');
    TEST_ASSERT_EQUAL_STRING(("L:" + pdu + "|").c_str(), feedAll(a, (pdu + "\r\n").c_str()).c_str());
}

static void test_list_pairer(void)
{
    using E = ListPairer::Ev;
    ListPairer p;
    TEST_ASSERT_EQUAL((int)E::None, (int)p.line("+CMGL: 4,1,,25", 14));
    TEST_ASSERT_EQUAL((int)E::Record, (int)p.line("0791AA", 6));
    TEST_ASSERT_EQUAL(4, p.idx);
    TEST_ASSERT_EQUAL(25, p.len);
    TEST_ASSERT_EQUAL((int)E::None, (int)p.line("+CMGL: 5,0,,30", 14));
    TEST_ASSERT_EQUAL((int)E::Record, (int)p.line("0011", 4));
    TEST_ASSERT_TRUE(p.complete());
    TEST_ASSERT_EQUAL(2u, p.records());
    // A header whose PDU was lost (an empty PDU line is skipped; another header follows): attributed to 4
    ListPairer q;
    q.line("+CMGL: 4,1,,25", 14);
    TEST_ASSERT_EQUAL((int)E::None, (int)q.line("+CMGL: 5,1,,25", 14));
    TEST_ASSERT_EQUAL((int)E::Record, (int)q.line("00", 2));
    TEST_ASSERT_FALSE(q.complete());
    TEST_ASSERT_EQUAL(1u, q.badCount());
    TEST_ASSERT_EQUAL(4, q.bad()[0]);
    TEST_ASSERT_EQUAL(0u, q.unattributed());
    // A header with length 0: attributed to its index, its PDU line skipped
    ListPairer z;
    TEST_ASSERT_EQUAL((int)E::Error, (int)z.line("+CMGL: 9,1,,0", 13));
    TEST_ASSERT_EQUAL((int)E::None, (int)z.line("", 0));
    TEST_ASSERT_EQUAL((int)E::None, (int)z.line("+CMGL: 10,1,,2", 14));
    TEST_ASSERT_EQUAL((int)E::Record, (int)z.line("0000", 4));
    z.finish();
    TEST_ASSERT_EQUAL(1u, z.badCount());
    TEST_ASSERT_EQUAL(9, z.bad()[0]);
    TEST_ASSERT_EQUAL(0u, z.unattributed());
    // A PDU line without a header; a dangling header at the end
    ListPairer r;
    TEST_ASSERT_EQUAL((int)E::Error, (int)r.line("0011", 4));
    TEST_ASSERT_EQUAL(1u, r.unattributed());
    TEST_ASSERT_EQUAL(ListPairer::UNATTRIBUTED, r.bad()[0]);
    ListPairer d;
    d.line("+CMGL: 4,1,,25", 14);
    TEST_ASSERT_FALSE(d.complete());
    d.finish(); // the final OK came without the PDU
    TEST_ASSERT_EQUAL(4, d.bad()[0]);
    // More than BAD_MAX bad indexes: the rest count as unattributed (one pseudo entry)
    ListPairer many;
    char hdr[32];
    for (int i = 0; i < 12; i++)
    {
        snprintf(hdr, sizeof(hdr), "+CMGL: %d,1,,0", i);
        many.line(hdr, strlen(hdr));
    }
    TEST_ASSERT_EQUAL(ListPairer::BAD_MAX + 1, many.badCount());
    TEST_ASSERT_EQUAL(4u, many.unattributed());
    // A PDU line that is not hex: the index is known for the re-read
    ListPairer b;
    b.line("+CMGL: 7,1,,25", 14);
    TEST_ASSERT_EQUAL((int)E::BadRecord, (int)b.line("07X1", 4));
    TEST_ASSERT_EQUAL(7, b.idx);
    TEST_ASSERT_FALSE(b.complete());
    // A malformed header
    ListPairer h;
    TEST_ASSERT_EQUAL((int)E::Error, (int)h.line("+CMGL: x,1,,25", 14));
    // CMGR: the index comes from the caller
    ListPairer c(true, 12);
    TEST_ASSERT_EQUAL((int)E::None, (int)c.line("+CMGR: 1,,25", 12));
    TEST_ASSERT_EQUAL((int)E::Record, (int)c.line("00", 2));
    TEST_ASSERT_EQUAL(12, c.idx);
    TEST_ASSERT_TRUE(c.complete());
}

static void test_malformed_tracker(void)
{
    using R = MalformedTracker::Result;
    static MalformedTracker t;
    const uint16_t bad9[] = {9};
    // Two clean lists with entry 9 malformed: not yet excluded
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)t.endList(0, true, bad9, 1));
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)t.endList(0, true, bad9, 1));
    // A list with a UART error changes nothing and is never complete
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)t.endList(0, false, bad9, 1));
    TEST_ASSERT_FALSE(t.failed(0, 9));
    // The third clean list: failed, the list counts as complete
    TEST_ASSERT_EQUAL((int)R::Complete, (int)t.endList(0, true, bad9, 1));
    TEST_ASSERT_TRUE(t.failed(0, 9));
    TEST_ASSERT_EQUAL(1u, t.takeNewlyFailed());
    TEST_ASSERT_EQUAL(0u, t.takeNewlyFailed());
    uint8_t st = 9;
    uint16_t idx = 0;
    TEST_ASSERT_EQUAL(1u, t.failedCount(&st, &idx));
    TEST_ASSERT_EQUAL(0, st);
    TEST_ASSERT_EQUAL(9, idx);
    TEST_ASSERT_EQUAL((int)R::Complete, (int)t.endList(0, true, bad9, 1)); // stays excluded
    // A new malformed entry next to it: not complete until it has its strikes too
    const uint16_t bad9and3[] = {9, 3};
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)t.endList(0, true, bad9and3, 2));
    // The same index in the other storage is another entry; an empty list is complete
    TEST_ASSERT_EQUAL((int)R::Complete, (int)t.endList(1, true, nullptr, 0));
    TEST_ASSERT_FALSE(t.failed(1, 9));
    // Entry 9 lists fine again: forgotten
    TEST_ASSERT_EQUAL((int)R::Complete, (int)t.endList(0, true, nullptr, 0));
    TEST_ASSERT_FALSE(t.failed(0, 9));
    TEST_ASSERT_EQUAL(0u, t.failedCount());
    // Unattributed lines are one pseudo entry
    const uint16_t un[] = {MalformedTracker::UNATTRIBUTED};
    t.endList(1, true, un, 1);
    t.endList(1, true, un, 1);
    TEST_ASSERT_EQUAL((int)R::Complete, (int)t.endList(1, true, un, 1));
    // Capacity: more malformed entries than slots - once the tracked ones
    // are failed, sending is not blocked (Overflow, an alarm), but the list
    // is never authoritative
    static MalformedTracker full;
    uint16_t lots[MalformedTracker::CAPACITY + 1];
    for (uint16_t i = 0; i < MalformedTracker::CAPACITY + 1; i++)
        lots[i] = i;
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)full.endList(0, true, lots, MalformedTracker::CAPACITY + 1));
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)full.endList(0, true, lots, MalformedTracker::CAPACITY + 1));
    TEST_ASSERT_EQUAL((int)R::Overflow, (int)full.endList(0, true, lots, MalformedTracker::CAPACITY + 1));
    TEST_ASSERT_TRUE(full.overflowing());
    TEST_ASSERT_TRUE(full.overflow() > 0);
    TEST_ASSERT_EQUAL((int)R::Incomplete, (int)full.endList(0, false, lots, MalformedTracker::CAPACITY + 1));
    TEST_ASSERT_FALSE(full.overflowing());
}

static void test_pin_policy(void)
{
    using P = PinPolicy::Outcome;
    using N = PinPolicy::Next;
    PinPolicy::Action a = PinPolicy::decide(P::Ok);
    TEST_ASSERT_FALSE(a.keepRefusal);
    TEST_ASSERT_EQUAL((int)N::Continue, (int)a.next);
    a = PinPolicy::decide(P::Refused);
    TEST_ASSERT_TRUE(a.keepRefusal);
    TEST_ASSERT_EQUAL((int)N::Block, (int)a.next);
    a = PinPolicy::decide(P::Transient);
    TEST_ASSERT_FALSE(a.keepRefusal);
    TEST_ASSERT_EQUAL((int)N::PowerCycle, (int)a.next);
    // A lost answer, then CPIN? READY: accepted - both flags cleared, nothing kept
    a = PinPolicy::decide(P::Lost, true);
    TEST_ASSERT_FALSE(a.keepRefusal);
    TEST_ASSERT_TRUE(a.clearFlags);
    TEST_ASSERT_EQUAL((int)N::Continue, (int)a.next);
    // ... not READY / not answered: kept as a refusal, never resent
    a = PinPolicy::decide(P::Lost, false);
    TEST_ASSERT_TRUE(a.keepRefusal);
    TEST_ASSERT_FALSE(a.clearFlags);
    TEST_ASSERT_EQUAL((int)N::Block, (int)a.next);
    // A reboot during the entry: kept (fail-safe), power cycle; READY at the next start clears
    a = PinPolicy::decide(P::LostReboot);
    TEST_ASSERT_TRUE(a.keepRefusal);
    TEST_ASSERT_EQUAL((int)N::PowerCycle, (int)a.next);
    TEST_ASSERT_TRUE(PinPolicy::clearOnReady(true));
    TEST_ASSERT_FALSE(PinPolicy::clearOnReady(false));
}

static void test_hold(void)
{
    // Never started: not active, also past 2^31 ms of uptime (the bug of a
    // deadline initialised 0 and compared signed)
    Hold h;
    TEST_ASSERT_FALSE(h.active(0));
    TEST_ASSERT_FALSE(h.active(0x80000001u));
    TEST_ASSERT_FALSE(h.active(0xFFFFFFFFu));
    // Started at 0x80000001 for 10 s
    h.start(0x80000001u, 10000);
    TEST_ASSERT_TRUE(h.active(0x80000001u));
    TEST_ASSERT_TRUE(h.active(0x80000001u + 9999));
    TEST_ASSERT_FALSE(h.active(0x80000001u + 10000));
    // Passed once = cleared for good, even when the clock later reads "before" again
    TEST_ASSERT_FALSE(h.active(0x80000001u + 10000 + 0x80000000u));
    TEST_ASSERT_FALSE(h.active(0x80000001u));
    // Across the wrap
    h.start(0xFFFFF000u, 10000);
    TEST_ASSERT_TRUE(h.active(0xFFFFFFFFu));
    TEST_ASSERT_TRUE(h.active(0x00000100u));
    TEST_ASSERT_FALSE(h.active(0xFFFFF000u + 10000));
    // A zero hold is never active; clear() ends one early
    h.start(5, 0);
    TEST_ASSERT_FALSE(h.active(5));
    h.start(5, 100);
    h.clear();
    TEST_ASSERT_FALSE(h.active(6));
}

static void test_cmgs_result(void)
{
    using R = CmsClass::Result;
    using F = CmgsResult::Final;
    auto after = [](F fin, int code, int mr, bool dirty) {
        CmgsResult::Observed o;
        o.pduWritten = true;
        o.fin = fin;
        o.code = code;
        o.mr = mr;
        o.dirty = dirty;
        return CmgsResult::decide(o);
    };
    // Sent only with +CMGS and OK (a stale OK without +CMGS is not proof)
    TEST_ASSERT_EQUAL((int)R::Sent, (int)after(F::Ok, -1, 6, false));
    TEST_ASSERT_EQUAL((int)R::Sent, (int)after(F::Ok, -1, 0, true));
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)after(F::Ok, -1, -1, false));
    // M0: +CMGS: 12 then +CMS ERROR: 38 / 21
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)after(F::Cms, 38, 12, false));
    TEST_ASSERT_EQUAL((int)R::NotSentPermanent, (int)after(F::Cms, 21, 13, false));
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)after(F::Cms, 332, -1, false));
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)after(F::Cms, -1, -1, false)); // verbose text
    // A UART error makes a refusal ambiguous
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)after(F::Cms, 38, -1, true));
    for (F f : {F::Error, F::Cme, F::Timeout, F::Reboot})
    {
        TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)after(f, 10, -1, false));
    }
    auto before = [](F fin, int code, bool dirty, bool recovered) {
        CmgsResult::Observed o;
        o.fin = fin;
        o.code = code;
        o.dirty = dirty;
        o.recovered = recovered;
        return CmgsResult::decide(o);
    };
    // Nothing written: not sent only when the modem surely left the prompt
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)before(F::Timeout, -1, false, true));
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)before(F::Ok, -1, false, true)); // a stale OK
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)before(F::Cms, 331, false, true));
    TEST_ASSERT_EQUAL((int)R::NotSentPermanent, (int)before(F::Cms, 304, false, true));
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)before(F::Timeout, -1, false, false));
    TEST_ASSERT_EQUAL((int)R::Ambiguous, (int)before(F::Cms, 304, true, true));
    TEST_ASSERT_EQUAL((int)R::NotSentRetry, (int)before(F::Reboot, -1, true, false));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_classify_finals);
    RUN_TEST(test_classify_urcs);
    RUN_TEST(test_cmgl_cmgr_headers);
    RUN_TEST(test_status_answers);
    RUN_TEST(test_cclk);
    RUN_TEST(test_cms_classification);
    RUN_TEST(test_numbers);
    RUN_TEST(test_seen_table);
    RUN_TEST(test_status_report_key);
    RUN_TEST(test_line_assembler);
    RUN_TEST(test_list_pairer);
    RUN_TEST(test_malformed_tracker);
    RUN_TEST(test_pin_policy);
    RUN_TEST(test_hold);
    RUN_TEST(test_cmgs_result);
    return UNITY_END();
}
