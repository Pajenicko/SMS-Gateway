/**
 * SMS Gateway Pro
 *
 * Pdu - decoding of received SMS PDUs as the modem lists them (+CMGR /
 * +CMGL in PDU mode: the SMSC address, then the TPDU): SMS-DELIVER and
 * SMS-STATUS-REPORT (3GPP TS 23.040 9.2.2.1 / 9.2.2.3), data coding
 * (TS 23.038 4), user data header and text. Pure C++ (no Arduino, no heap),
 * unit-tested natively (test/test_pdu, test/test_pdu_fuzz).
 *
 * Strict validation, never a read out of bounds:
 * - hex: even length, hex digits only, at most MAX_PDU octets;
 * - the TPDU length the modem announced (<length> of +CMGL / +CMGR) must
 *   equal the octets after the SMSC address (a mismatch means bytes were
 *   lost or garbled on the UART: the caller reads the PDU again);
 * - every length field (SMSC, address, UDL, UDH, each IE) must fit in the
 *   octets present. Missing octets = Truncated. Octets after the declared
 *   user data are tolerated and flagged (trailing).
 *
 * Decoded:
 * - first octet: MTI, MMS, SRI / SRQ, UDHI, RP, LP;
 * - addresses of every type of number: international (TON 1) as "+digits",
 *   other numeric types as the digits, alphanumeric (TON 5, packed GSM-7)
 *   as UTF-8 text; BCD digits * # a b c; type kept (toa);
 * - PID, DCS: general / auto-deletion groups (compression = binary),
 *   message waiting groups (discard / store, GSM-7 or UCS-2), data coding
 *   class group 0xF*; message class 0-3;
 * - SCTS / DT with the time zone in quarter hours (sign bit), BCD checked
 *   (an invalid stamp is flagged, not an error);
 * - UDH: concatenation (IEI 0x00 8-bit ref, 0x08 16-bit ref; an IE with
 *   total 0, seq 0 or seq > total is ignored as 23.040 9.2.3.24.1 says),
 *   application ports (0x04 / 0x05, kept), national language single /
 *   locking shift (0x24 / 0x25: kept and flagged, the text is decoded with
 *   the default tables), any other IE skipped;
 * - text: GSM-7 (fill bits after a UDH, extension table) or UCS-2 read as
 *   UTF-16 (a pair -> one character, a lone surrogate -> U+FFFD, U+0000
 *   dropped) into UTF-8; 8-bit / compressed data is not text (binary:
 *   udOffset / udLen). A sender may split a surrogate pair across two
 *   parts: each part then shows U+FFFD here; M3 joins the parts' UCS-2
 *   octets (from the stored raw TPDUs) before decoding, not the texts;
 * - STATUS-REPORT: the fields up to TP-ST are mandatory; a damaged
 *   optional tail (PI, PID, DCS, UDL, user data) does not discard the
 *   report: it is flagged (trailing) and its user data ignored.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "Gsm7.h"

namespace Pdu
{
// The longest TPDU is a STATUS-REPORT with user data: FO, MR, RA (2 +
// 10), SCTS 7, DT 7, ST, PI, PID, DCS, UDL, 140 octets = 173; with the
// SMSC address (at most 12 octets) 185
constexpr size_t MAX_TPDU = 176;
constexpr size_t MAX_PDU = 188;
constexpr size_t MAX_UD = 140;
// Address as text: 20 digits + '+' / alphanumeric 11 septets as UTF-8
// (at most 3 bytes each) + NUL
constexpr size_t ADDR_TEXT = 36;
// Text of one PDU: 160 septets as UTF-8 (the euro sign is 3 bytes for 2
// septets, Greek letters 2 bytes for 1: at most 2 bytes per septet) or
// 70 UCS-2 characters (at most 3 bytes each) + NUL
constexpr size_t TEXT_MAX = 321;

enum class Error : uint8_t
{
    None,
    BadHex,        // odd length, a non-hex digit, empty, too long
    LengthMismatch, // announced TPDU length != octets present
    Truncated,     // a field runs past the end
    BadAddress,    // address length > 20 digits / bad digit nibble
    BadUdh,        // UDHL or an IE runs past the user data
    Unsupported,   // MTI other than DELIVER / STATUS-REPORT
    NoRoom,        // the caller's text buffer is too small
};

inline const char *errorText(Error e)
{
    switch (e)
    {
    case Error::None:
        return "ok";
    case Error::BadHex:
        return "bad hex";
    case Error::LengthMismatch:
        return "length mismatch";
    case Error::Truncated:
        return "truncated";
    case Error::BadAddress:
        return "bad address";
    case Error::BadUdh:
        return "bad user data header";
    case Error::Unsupported:
        return "unsupported PDU type";
    case Error::NoRoom:
        return "text buffer too small";
    }
    return "?";
}

enum class Kind : uint8_t
{
    Deliver = 0,      // MTI 0
    StatusReport = 2, // MTI 2
};

enum class Alphabet : uint8_t
{
    Gsm7,
    Bit8,  // 8-bit data / binary
    Ucs2,
};

enum class Waiting : uint8_t
{
    None,
    Discard, // DCS 0xC*: message waiting indication, the message may be discarded
    Store,   // DCS 0xD* / 0xE*
};

struct Address
{
    uint8_t toa = 0;     // type of address octet (bit 7 set, TON bits 6-4, NPI bits 3-0)
    uint8_t digits = 0;  // address length field (semi-octets / useful semi-octets)
    bool alphanumeric = false;
    char text[ADDR_TEXT] = "";

    uint8_t ton() const { return (toa >> 4) & 0x07; }
};

struct Timestamp
{
    uint8_t year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0; // year 0..99 = 2000..2099
    int8_t tzQuarters = 0; // offset from UTC in quarter hours
    bool valid = false;    // BCD digits and ranges were fine

    // Seconds since 1970 (UTC); 0 when not valid
    int64_t epochUtc() const
    {
        if (!valid)
        {
            return 0;
        }
        // Days from civil (H. Hinnant), year 2000..2099
        const int y = 2000 + year - (month <= 2 ? 1 : 0);
        const int era = y / 400;
        const unsigned yoe = (unsigned)(y - era * 400);
        const unsigned mp = (unsigned)(month + (month > 2 ? -3 : 9));
        const unsigned doy = (153 * mp + 2) / 5 + day - 1;
        const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        const int64_t days = (int64_t)era * 146097 + doe - 719468;
        return days * 86400 + hour * 3600 + minute * 60 + second - (int64_t)tzQuarters * 900;
    }
};

struct Concat
{
    bool present = false;
    bool ref16 = false; // IEI 0x08
    uint16_t ref = 0;
    uint8_t total = 0;
    uint8_t seq = 0;
};

struct Decoded
{
    Kind kind = Kind::Deliver;
    // SMSC address (from the +CMGL / +CMGR PDU; may be empty)
    Address smsc;
    // First octet and its flags
    uint8_t firstOctet = 0;
    bool moreMessages = false; // TP-MMS = 0: more messages are waiting in the SC
    bool statusReportIndication = false; // DELIVER: SRI; STATUS-REPORT: SRQ
    bool udhi = false;
    bool replyPath = false;    // DELIVER: RP
    bool loopPrevention = false; // TP-LP (bit 3)
    // DELIVER: originator; STATUS-REPORT: recipient
    Address address;
    uint8_t pid = 0;
    uint8_t dcs = 0;
    Alphabet alphabet = Alphabet::Gsm7;
    bool compressed = false;
    int8_t messageClass = -1; // -1 = none, 0..3
    Waiting waiting = Waiting::None;
    bool waitingActive = false; // indication set (else cleared)
    uint8_t waitingType = 0;    // 0 voicemail, 1 fax, 2 e-mail, 3 other
    Timestamp scts;
    // STATUS-REPORT only
    uint8_t mr = 0;
    Timestamp dischargeTime;
    uint8_t status = 0;
    bool hasUserData = false; // STATUS-REPORT: TP-UDL present (PI)
    // User data (offsets into the TPDU)
    uint8_t udl = 0;      // TP-UDL as sent (septets for GSM-7, octets otherwise)
    size_t udOffset = 0;  // first octet of the user data (incl. the UDH) in the TPDU
    size_t udLen = 0;     // octets of the user data incl. the UDH
    size_t udhLen = 0;    // octets of the UDH incl. its length octet (0 = none)
    Concat concat;
    bool hasPorts = false;
    uint16_t destPort = 0, srcPort = 0;
    uint8_t singleShift = 0;  // national language single shift table (0 = none / IE absent)
    uint8_t lockingShift = 0; // national language locking shift table
    bool nationalShift = false; // a shift IE was present: decoded with the default tables
    bool trailing = false;    // octets after the declared user data (ignored)
    bool loneSurrogate = false; // UCS-2 text had a lone surrogate (U+FFFD)
    bool oddUcs2 = false;     // UCS-2 user data with an odd octet count (last octet ignored)
    // Text (UTF-8) for GSM-7 and UCS-2; empty for 8-bit
    size_t textLen = 0;
    size_t textChars = 0; // characters decoded
};

namespace detail
{
inline int hexNibble(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    return -1;
}

// A bounded reader over the TPDU
struct Reader
{
    const uint8_t *p;
    size_t len;
    size_t pos = 0;
    bool take(uint8_t &v)
    {
        if (pos >= len)
        {
            return false;
        }
        v = p[pos++];
        return true;
    }
    bool skip(size_t n)
    {
        if (n > len - pos)
        {
            return false;
        }
        pos += n;
        return true;
    }
    size_t left() const { return len - pos; }
};

inline bool bcd(uint8_t octet, uint8_t &v)
{
    // Semi-octets swapped: the low nibble is the tens digit
    const uint8_t lo = octet & 0x0F, hi = octet >> 4;
    if (lo > 9 || hi > 9)
    {
        return false;
    }
    v = (uint8_t)(lo * 10 + hi);
    return true;
}

inline bool timestamp(Reader &r, Timestamp &t)
{
    if (r.left() < 7)
    {
        return false;
    }
    const uint8_t *o = r.p + r.pos;
    r.pos += 7;
    bool ok = bcd(o[0], t.year) && bcd(o[1], t.month) && bcd(o[2], t.day) && bcd(o[3], t.hour) &&
              bcd(o[4], t.minute) && bcd(o[5], t.second);
    // Time zone: low nibble bit 3 = sign, its bits 2-0 the tens digit
    const uint8_t lo = o[6] & 0x07, hi = o[6] >> 4;
    if (hi > 9)
    {
        ok = false;
    }
    int q = lo * 10 + hi;
    if (q > 79)
    {
        ok = false;
    }
    t.tzQuarters = (int8_t)((o[6] & 0x08) ? -q : q);
    ok = ok && t.month >= 1 && t.month <= 12 && t.day >= 1 && t.day <= 31 && t.hour <= 23 && t.minute <= 59 &&
         t.second <= 59;
    t.valid = ok;
    return true;
}

// GSM-7 septets -> UTF-8 (ESC handling); count septets from startBit
inline Error gsm7Text(const uint8_t *data, size_t startBit, size_t septets, char *out, size_t cap, size_t &len,
                      size_t &chars)
{
    for (size_t i = 0; i < septets; i++)
    {
        const uint8_t s = Gsm7::septetAt(data, startBit, i);
        uint32_t cp;
        if (s == Gsm7::ESC)
        {
            if (i + 1 >= septets)
            {
                cp = ' '; // a lone ESC at the end
            }
            else
            {
                const uint8_t e = Gsm7::septetAt(data, startBit, ++i);
                const uint32_t x = Gsm7::extension(e);
                cp = x ? x : (e == Gsm7::ESC ? ' ' : Gsm7::DEFAULT_TABLE[e]);
            }
        }
        else
        {
            cp = Gsm7::DEFAULT_TABLE[s];
        }
        if (!Gsm7::putUtf8(out, cap, len, cp))
        {
            return Error::NoRoom;
        }
        chars++;
    }
    return Error::None;
}

inline Error address(Reader &r, Address &a, bool smscStyle)
{
    uint8_t n;
    a = Address();
    if (!r.take(n))
    {
        return Error::Truncated;
    }
    size_t octets;
    if (smscStyle)
    {
        // SMSC: length in octets incl. the type octet; 0 = none
        if (n == 0)
        {
            return Error::None;
        }
        if (n > 11)
        {
            return Error::BadAddress;
        }
        octets = n - 1;
    }
    else
    {
        if (n > 20)
        {
            return Error::BadAddress;
        }
        octets = (n + 1) / 2;
    }
    if (!r.take(a.toa) || r.left() < octets)
    {
        return Error::Truncated;
    }
    const uint8_t *d = r.p + r.pos;
    r.pos += octets;
    a.digits = n;
    size_t len = 0;
    if (!smscStyle && ((a.toa >> 4) & 0x07) == 5)
    {
        // Alphanumeric: GSM-7 packed, n useful semi-octets
        a.alphanumeric = true;
        size_t chars = 0;
        const size_t septets = (size_t)n * 4 / 7;
        return gsm7Text(d, 0, septets, a.text, ADDR_TEXT, len, chars) == Error::None ? Error::None
                                                                                     : Error::BadAddress;
    }
    if (((a.toa >> 4) & 0x07) == 1)
    {
        a.text[len++] = '+';
    }
    static const char DIGITS[] = "0123456789*#abc";
    const size_t semi = smscStyle ? octets * 2 : n;
    for (size_t i = 0; i < semi; i++)
    {
        const uint8_t nib = (i & 1) ? d[i / 2] >> 4 : d[i / 2] & 0x0F;
        if (nib == 0x0F)
        {
            // Filler: only as the last semi-octet
            if (i + 1 != semi)
            {
                a.text[0] = '\0';
                return Error::BadAddress;
            }
            break;
        }
        a.text[len++] = DIGITS[nib]; // at most 22 semi-octets + '+' < ADDR_TEXT
    }
    a.text[len] = '\0';
    return Error::None;
}

inline void dataCoding(Decoded &m)
{
    const uint8_t d = m.dcs;
    m.alphabet = Alphabet::Gsm7;
    if ((d & 0x80) == 0)
    {
        // 00xx xxxx general, 01xx xxxx automatic deletion
        m.compressed = (d & 0x20) != 0;
        if (d & 0x10)
        {
            m.messageClass = (int8_t)(d & 0x03);
        }
        switch ((d >> 2) & 0x03)
        {
        case 1:
            m.alphabet = Alphabet::Bit8;
            break;
        case 2:
            m.alphabet = Alphabet::Ucs2;
            break;
        default:
            break; // 0 GSM-7, 3 reserved: GSM-7 (23.038 4)
        }
        return;
    }
    switch (d >> 4)
    {
    case 0x0C:
    case 0x0D:
    case 0x0E:
        m.waiting = (d >> 4) == 0x0C ? Waiting::Discard : Waiting::Store;
        m.alphabet = (d >> 4) == 0x0E ? Alphabet::Ucs2 : Alphabet::Gsm7;
        m.waitingActive = (d & 0x08) != 0;
        m.waitingType = d & 0x03;
        return;
    case 0x0F:
        m.alphabet = (d & 0x04) ? Alphabet::Bit8 : Alphabet::Gsm7;
        m.messageClass = (int8_t)(d & 0x03);
        return;
    default:
        return; // 1000..1011 reserved: GSM-7
    }
}

// UDH information elements (ud points at UDHL)
inline bool udh(const uint8_t *ud, size_t udLen, Decoded &m)
{
    if (udLen < 1)
    {
        return false;
    }
    const size_t udhl = ud[0];
    if (udhl + 1 > udLen)
    {
        return false;
    }
    m.udhLen = udhl + 1;
    size_t i = 1;
    while (i < udhl + 1)
    {
        if (i + 2 > udhl + 1)
        {
            return false;
        }
        const uint8_t iei = ud[i];
        const uint8_t iedl = ud[i + 1];
        const uint8_t *v = ud + i + 2;
        if (i + 2 + iedl > udhl + 1)
        {
            return false;
        }
        switch (iei)
        {
        case 0x00:
            if (iedl == 3 && v[1] != 0 && v[2] != 0 && v[2] <= v[1])
            {
                m.concat.present = true;
                m.concat.ref16 = false;
                m.concat.ref = v[0];
                m.concat.total = v[1];
                m.concat.seq = v[2];
            }
            break;
        case 0x08:
            if (iedl == 4 && v[2] != 0 && v[3] != 0 && v[3] <= v[2])
            {
                m.concat.present = true;
                m.concat.ref16 = true;
                m.concat.ref = (uint16_t)(v[0] << 8 | v[1]);
                m.concat.total = v[2];
                m.concat.seq = v[3];
            }
            break;
        case 0x04:
            if (iedl == 2)
            {
                m.hasPorts = true;
                m.destPort = v[0];
                m.srcPort = v[1];
            }
            break;
        case 0x05:
            if (iedl == 4)
            {
                m.hasPorts = true;
                m.destPort = (uint16_t)(v[0] << 8 | v[1]);
                m.srcPort = (uint16_t)(v[2] << 8 | v[3]);
            }
            break;
        case 0x24:
            if (iedl == 1)
            {
                m.singleShift = v[0];
                m.nationalShift = true;
            }
            break;
        case 0x25:
            if (iedl == 1)
            {
                m.lockingShift = v[0];
                m.nationalShift = true;
            }
            break;
        default:
            break; // unknown IE: skipped
        }
        i += 2 + iedl;
    }
    return true;
}
} // namespace detail

// Hex -> octets; false on odd length, a non-hex digit or more than cap octets
inline bool fromHex(const char *hex, size_t hexLen, uint8_t *out, size_t cap, size_t &n)
{
    if (hexLen == 0 || (hexLen & 1) || hexLen / 2 > cap)
    {
        return false;
    }
    for (size_t i = 0; i < hexLen; i += 2)
    {
        const int a = detail::hexNibble(hex[i]), b = detail::hexNibble(hex[i + 1]);
        if (a < 0 || b < 0)
        {
            return false;
        }
        out[i / 2] = (uint8_t)(a << 4 | b);
    }
    n = hexLen / 2;
    return true;
}

// Splits a +CMGL / +CMGR PDU (octets, SMSC address first) into its SMSC
// address and the TPDU. tpduLen = the <length> the modem announced (-1 =
// do not check). The TPDU is pdu + tpduOffset
inline Error splitSmsc(const uint8_t *pdu, size_t n, int announced, Address &smsc, size_t &tpduOffset)
{
    detail::Reader r{pdu, n};
    const Error e = detail::address(r, smsc, true);
    if (e != Error::None)
    {
        return e;
    }
    tpduOffset = r.pos;
    if (announced >= 0 && (size_t)announced != n - tpduOffset)
    {
        return Error::LengthMismatch;
    }
    if (n - tpduOffset == 0)
    {
        return Error::Truncated;
    }
    return Error::None;
}

// Decodes a TPDU (no SMSC address). text / cap: the UTF-8 text (cap >=
// TEXT_MAX always suffices); text may be nullptr when only the fields are
// wanted
// TP-UDL and the user data at r (the caller decoded the DCS into m)
inline Error userData(detail::Reader &r, const uint8_t *t, Decoded &m, char *text, size_t cap)
{
    if (!r.take(m.udl))
    {
        return Error::Truncated;
    }
    const bool septets = m.alphabet == Alphabet::Gsm7 && !m.compressed;
    size_t udOctets;
    if (septets)
    {
        if (m.udl > 160)
        {
            return Error::Truncated;
        }
        udOctets = Gsm7::octetsFor(0, m.udl);
    }
    else
    {
        if (m.udl > MAX_UD)
        {
            return Error::Truncated;
        }
        udOctets = m.udl;
    }
    if (udOctets > r.left())
    {
        return Error::Truncated;
    }
    m.udOffset = r.pos;
    m.udLen = udOctets;
    m.trailing = r.left() > udOctets;
    const uint8_t *ud = t + m.udOffset;

    size_t textStartOctet = 0;
    if (m.udhi)
    {
        if (!detail::udh(ud, udOctets, m))
        {
            return Error::BadUdh;
        }
        textStartOctet = m.udhLen;
    }

    size_t len = 0;
    if (septets)
    {
        // Septets the UDH (with its fill bits) takes
        const size_t headerSeptets = (textStartOctet * 8 + 6) / 7;
        if (headerSeptets > m.udl)
        {
            return Error::BadUdh;
        }
        const size_t count = m.udl - headerSeptets;
        if (text)
        {
            const Error e = detail::gsm7Text(ud, headerSeptets * 7, count, text, cap, len, m.textChars);
            if (e != Error::None)
            {
                return e;
            }
        }
    }
    else if (m.alphabet == Alphabet::Ucs2 && !m.compressed)
    {
        const size_t bytes = udOctets - textStartOctet;
        m.oddUcs2 = (bytes & 1) != 0;
        const uint8_t *u = ud + textStartOctet;
        for (size_t i = 0; i + 1 < bytes; i += 2)
        {
            uint32_t cp = (uint32_t)u[i] << 8 | u[i + 1];
            if (cp >= 0xD800 && cp <= 0xDBFF)
            {
                const uint32_t lo = i + 3 < bytes ? ((uint32_t)u[i + 2] << 8 | u[i + 3]) : 0;
                if (lo >= 0xDC00 && lo <= 0xDFFF)
                {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 2;
                }
                else
                {
                    cp = Gsm7::REPLACEMENT;
                    m.loneSurrogate = true;
                }
            }
            else if (cp >= 0xDC00 && cp <= 0xDFFF)
            {
                cp = Gsm7::REPLACEMENT;
                m.loneSurrogate = true;
            }
            if (cp == 0)
            {
                continue; // U+0000 (padding of some senders): dropped, the text is a C string
            }
            if (text)
            {
                if (!Gsm7::putUtf8(text, cap, len, cp))
                {
                    return Error::NoRoom;
                }
            }
            m.textChars++;
        }
    }
    m.textLen = len;
    return Error::None;
}

// STATUS-REPORT after TP-ST: the parameter indicator (and its extension
// octets, bit 7), PID, DCS, UDL + user data as it says
inline Error statusReportTail(detail::Reader &r, const uint8_t *t, Decoded &m, char *text, size_t cap)
{
    uint8_t pi = 0;
    if (r.left() == 0 || !r.take(pi))
    {
        return Error::None;
    }
    uint8_t ext = pi;
    while (ext & 0x80)
    {
        if (!r.take(ext))
        {
            return Error::Truncated;
        }
    }
    if ((pi & 0x01) && !r.take(m.pid))
    {
        return Error::Truncated;
    }
    if ((pi & 0x02) && !r.take(m.dcs))
    {
        return Error::Truncated;
    }
    detail::dataCoding(m);
    if (!(pi & 0x04))
    {
        m.trailing = r.left() > 0;
        return Error::None;
    }
    m.hasUserData = true;
    return userData(r, t, m, text, cap);
}

inline Error decodeTpdu(const uint8_t *t, size_t n, Decoded &m, char *text, size_t cap)
{
    const Address smsc = m.smsc;
    m = Decoded();
    m.smsc = smsc;
    if (text && cap)
    {
        text[0] = '\0';
    }
    detail::Reader r{t, n};
    if (!r.take(m.firstOctet))
    {
        return Error::Truncated;
    }
    const uint8_t mti = m.firstOctet & 0x03;
    m.moreMessages = (m.firstOctet & 0x04) == 0;
    m.loopPrevention = (m.firstOctet & 0x08) != 0;
    m.statusReportIndication = (m.firstOctet & 0x20) != 0;
    m.udhi = (m.firstOctet & 0x40) != 0;
    m.replyPath = (m.firstOctet & 0x80) != 0;

    if (mti == 2)
    {
        m.kind = Kind::StatusReport;
        if (!r.take(m.mr))
        {
            return Error::Truncated;
        }
        const Error e = detail::address(r, m.address, false);
        if (e != Error::None)
        {
            return e;
        }
        if (!detail::timestamp(r, m.scts) || !detail::timestamp(r, m.dischargeTime) || !r.take(m.status))
        {
            return Error::Truncated;
        }
        // The optional tail: a damaged one keeps the report (flagged)
        const Decoded head = m;
        const Error te = statusReportTail(r, t, m, text, cap);
        if (te == Error::NoRoom)
        {
            return te;
        }
        if (te != Error::None)
        {
            m = head;
            m.trailing = true;
            if (text && cap)
            {
                text[0] = '\0';
            }
        }
        return Error::None;
    }
    else if (mti == 0)
    {
        m.kind = Kind::Deliver;
        const Error e = detail::address(r, m.address, false);
        if (e != Error::None)
        {
            return e;
        }
        if (!r.take(m.pid) || !r.take(m.dcs))
        {
            return Error::Truncated;
        }
        detail::dataCoding(m);
        if (!detail::timestamp(r, m.scts))
        {
            return Error::Truncated;
        }
    }
    else
    {
        return Error::Unsupported;
    }

    return userData(r, t, m, text, cap);
}

// The whole +CMGL / +CMGR PDU line: hex, announced TPDU length (-1 = not
// checked). tpdu / tpduLen (optional) return the TPDU octets (cap MAX_PDU)
inline Error decodeHex(const char *hex, size_t hexLen, int announced, Decoded &m, char *text, size_t cap,
                       uint8_t *pduBuf, size_t &tpduOffset, size_t &pduLen)
{
    m = Decoded();
    if (text && cap)
    {
        text[0] = '\0';
    }
    if (!fromHex(hex, hexLen, pduBuf, MAX_PDU, pduLen))
    {
        return Error::BadHex;
    }
    Address smsc;
    const Error e = splitSmsc(pduBuf, pduLen, announced, smsc, tpduOffset);
    if (e != Error::None)
    {
        return e;
    }
    m.smsc = smsc;
    return decodeTpdu(pduBuf + tpduOffset, pduLen - tpduOffset, m, text, cap);
}
} // namespace Pdu
