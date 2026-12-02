/**
 * TPDU builders for the store tests: SMS-DELIVER (single, concatenated
 * GSM-7 / UCS-2) and SMS-STATUS-REPORT, plus a message store opened on a
 * MemFs.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../../src/Sms/Gsm7.h"

namespace Fx
{
inline void addr(std::vector<uint8_t> &t, const char *number)
{
    const char *d = number[0] == '+' ? number + 1 : number;
    const size_t n = strlen(d);
    t.push_back((uint8_t)n);
    t.push_back(number[0] == '+' ? 0x91 : 0x81);
    for (size_t i = 0; i < n; i += 2)
    {
        const uint8_t lo = (uint8_t)(d[i] - '0');
        const uint8_t hi = i + 1 < n ? (uint8_t)(d[i + 1] - '0') : 0x0F;
        t.push_back((uint8_t)(hi << 4 | lo));
    }
}

inline uint8_t bcd(int v)
{
    return (uint8_t)((v % 10) << 4 | (v / 10));
}

// yy mm dd hh mm ss, tz 0
inline void scts(std::vector<uint8_t> &t, int yy, int mo, int dd, int hh, int mi, int ss)
{
    t.push_back(bcd(yy));
    t.push_back(bcd(mo));
    t.push_back(bcd(dd));
    t.push_back(bcd(hh));
    t.push_back(bcd(mi));
    t.push_back(bcd(ss));
    t.push_back(0);
}

// GSM-7 septets packed after `fillBits` bits of padding
inline std::vector<uint8_t> pack7(const std::vector<uint8_t> &septets, size_t fillBits)
{
    std::vector<uint8_t> out((fillBits + septets.size() * 7 + 7) / 8, 0);
    size_t bit = fillBits;
    for (uint8_t s : septets)
    {
        for (int b = 0; b < 7; b++, bit++)
        {
            if (s & (1 << b))
            {
                out[bit / 8] |= (uint8_t)(1 << (bit % 8));
            }
        }
    }
    return out;
}

// ASCII letters/digits/space only (GSM-7 default table matches ASCII there)
inline std::vector<uint8_t> septetsOf(const char *ascii)
{
    std::vector<uint8_t> s;
    for (; *ascii; ascii++)
    {
        s.push_back((uint8_t)*ascii);
    }
    return s;
}

// SMS-DELIVER, GSM-7; concat: ref/seq/total (total 0 = single)
inline std::vector<uint8_t> deliverGsm7(const char *from, const std::vector<uint8_t> &septets, uint8_t ref = 0,
                                        uint8_t seq = 0, uint8_t total = 0, int second = 0)
{
    std::vector<uint8_t> t;
    t.push_back(total ? 0x44 : 0x04);
    addr(t, from);
    t.push_back(0x00); // PID
    t.push_back(0x00); // DCS GSM-7
    scts(t, 26, 11, 24, 12, 0, second);
    if (total)
    {
        const std::vector<uint8_t> udh = {0x05, 0x00, 0x03, ref, total, seq};
        const size_t fill = (7 - (udh.size() * 8) % 7) % 7;
        const size_t headerSeptets = (udh.size() * 8 + fill) / 7;
        t.push_back((uint8_t)(headerSeptets + septets.size()));
        std::vector<uint8_t> body = pack7(septets, udh.size() * 8 + fill);
        for (size_t i = 0; i < udh.size(); i++)
        {
            body[i] = udh[i];
        }
        t.insert(t.end(), body.begin(), body.end());
    }
    else
    {
        t.push_back((uint8_t)septets.size());
        const std::vector<uint8_t> body = pack7(septets, 0);
        t.insert(t.end(), body.begin(), body.end());
    }
    return t;
}

// SMS-DELIVER, UCS-2 units; concat as above
inline std::vector<uint8_t> deliverUcs2(const char *from, const std::vector<uint16_t> &units, uint8_t ref = 0,
                                        uint8_t seq = 0, uint8_t total = 0)
{
    std::vector<uint8_t> t;
    t.push_back(total ? 0x44 : 0x04);
    addr(t, from);
    t.push_back(0x00);
    t.push_back(0x08);
    scts(t, 26, 11, 24, 12, 1, seq);
    std::vector<uint8_t> ud;
    if (total)
    {
        const uint8_t udh[] = {0x05, 0x00, 0x03, ref, total, seq};
        ud.insert(ud.end(), udh, udh + 6);
    }
    for (uint16_t u : units)
    {
        ud.push_back((uint8_t)(u >> 8));
        ud.push_back((uint8_t)u);
    }
    t.push_back((uint8_t)ud.size());
    t.insert(t.end(), ud.begin(), ud.end());
    return t;
}

// SMS-STATUS-REPORT
inline std::vector<uint8_t> statusReport(uint8_t mr, const char *recipient, uint8_t status, int sctsMin = 0,
                                         int sctsSec = 0)
{
    std::vector<uint8_t> t;
    t.push_back(0x06);
    t.push_back(mr);
    addr(t, recipient);
    scts(t, 26, 11, 24, 12, sctsMin, sctsSec);
    scts(t, 26, 11, 24, 12, sctsMin, sctsSec + 4);
    t.push_back(status);
    return t;
}

// 2026-11-24 12:00:00 UTC
constexpr uint32_t T0 = 1795521600;
} // namespace Fx
