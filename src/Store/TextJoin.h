/**
 * SMS Gateway Pro
 *
 * TextJoin - the text of a stored message decoded at read time (design
 * 3.4: only the raw TPDUs are stored). The parts' user data (without the
 * UDH) are joined as raw units before decoding, so a UCS-2 surrogate pair
 * or a GSM-7 escape split across two parts decodes as one character (M2:
 * phones split surrogate pairs across parts). Works for received DELIVER
 * TPDUs and for the gateway's own SUBMIT TPDUs (the sent log). Emits
 * Unicode code points to a callback (the JSON renderer escapes them), so
 * no text buffer is needed. Pure C++, unit-tested natively
 * (test/test_store_units).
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

#include "../Sms/Gsm7.h"
#include "../Sms/Pdu.h"

namespace Store
{
// The fields of an SMS-SUBMIT TPDU that TextJoin needs (DCS, UDH, user
// data offsets) in a Pdu::Decoded; the destination in m.address. false =
// not a SUBMIT / malformed
inline bool decodeSubmit(const uint8_t *t, size_t n, Pdu::Decoded &m)
{
    m = Pdu::Decoded();
    Pdu::detail::Reader r{t, n};
    uint8_t mr = 0, len = 0;
    if (!r.take(m.firstOctet) || (m.firstOctet & 0x03) != 1 || !r.take(mr) || !r.take(len))
    {
        return false;
    }
    m.udhi = (m.firstOctet & 0x40) != 0;
    m.mr = mr;
    uint8_t toa = 0;
    if (len > 20 || !r.take(toa) || r.left() < (size_t)(len + 1) / 2)
    {
        return false;
    }
    m.address.toa = toa;
    m.address.digits = len;
    size_t k = 0;
    if ((toa & 0x70) == 0x10 && k + 1 < sizeof(m.address.text))
    {
        m.address.text[k++] = '+';
    }
    for (uint8_t d = 0; d < len; d++)
    {
        const uint8_t o = t[r.pos + d / 2];
        const uint8_t v = (d & 1) ? o >> 4 : o & 0x0F;
        if (v > 9 || k + 1 >= sizeof(m.address.text))
        {
            return false;
        }
        m.address.text[k++] = (char)('0' + v);
    }
    m.address.text[k] = '\0';
    r.pos += (len + 1) / 2;
    if (!r.take(m.pid) || !r.take(m.dcs))
    {
        return false;
    }
    Pdu::detail::dataCoding(m);
    const uint8_t vpf = (m.firstOctet >> 3) & 0x03;
    const size_t vpLen = vpf == 2 ? 1 : vpf == 0 ? 0 : 7;
    if (r.left() < vpLen)
    {
        return false;
    }
    r.pos += vpLen;
    if (!r.take(m.udl))
    {
        return false;
    }
    const bool septets = m.alphabet == Pdu::Alphabet::Gsm7 && !m.compressed;
    const size_t udOctets = septets ? Gsm7::octetsFor(0, m.udl) : m.udl;
    if (m.udl > (septets ? 160 : 140) || udOctets > r.left())
    {
        return false;
    }
    m.udOffset = r.pos;
    m.udLen = udOctets;
    if (m.udhi && !Pdu::detail::udh(t + m.udOffset, udOctets, m))
    {
        return false;
    }
    return true;
}

class TextJoin
{
public:
    using Emit = void (*)(void *ctx, uint32_t cp);

    TextJoin(Emit emit, void *ctx) : emit_(emit), ctx_(ctx) {}

    // One part (in order). m = its decoded fields (decodeTpdu without
    // text, or decodeSubmit), t = the TPDU
    void part(const uint8_t *t, const Pdu::Decoded &m)
    {
        const uint8_t *ud = t + m.udOffset;
        if (m.alphabet == Pdu::Alphabet::Gsm7 && !m.compressed)
        {
            flushUcs2();
            const size_t headerSeptets = (m.udhLen * 8 + 6) / 7;
            if (headerSeptets > m.udl)
            {
                return;
            }
            for (size_t i = headerSeptets; i < m.udl; i++)
            {
                septet(Gsm7::septetAt(ud, 0, i));
            }
        }
        else if (m.alphabet == Pdu::Alphabet::Ucs2 && !m.compressed)
        {
            flushGsm7();
            for (size_t i = m.udhLen; i < m.udLen; i++)
            {
                octet(ud[i]);
            }
        }
        else
        {
            binary_ = true; // 8-bit data: no text (the renderer gives hex)
        }
    }

    // End: a pending ESC / high surrogate / odd octet
    void finish()
    {
        flushGsm7();
        flushUcs2();
    }

    bool binary() const { return binary_; }
    bool loneSurrogate() const { return lone_; }
    size_t chars() const { return chars_; }

private:
    void out(uint32_t cp)
    {
        if (cp == 0)
        {
            return; // U+0000 padding of some senders (as Pdu.h)
        }
        chars_++;
        emit_(ctx_, cp);
    }
    void septet(uint8_t s)
    {
        if (esc_)
        {
            esc_ = false;
            const uint32_t x = Gsm7::extension(s);
            out(x ? x : (s == Gsm7::ESC ? ' ' : Gsm7::DEFAULT_TABLE[s]));
            return;
        }
        if (s == Gsm7::ESC)
        {
            esc_ = true;
            return;
        }
        out(Gsm7::DEFAULT_TABLE[s]);
    }
    void flushGsm7()
    {
        if (esc_)
        {
            esc_ = false;
            out(' '); // a lone ESC at the end
        }
    }
    void octet(uint8_t b)
    {
        if (!haveByte_)
        {
            hiByte_ = b;
            haveByte_ = true;
            return;
        }
        haveByte_ = false;
        unit((uint16_t)(hiByte_ << 8 | b));
    }
    void unit(uint16_t u)
    {
        if (hiSur_)
        {
            const uint16_t h = hiSur_;
            hiSur_ = 0;
            if (u >= 0xDC00 && u <= 0xDFFF)
            {
                out(0x10000 + ((uint32_t)(h - 0xD800) << 10) + (u - 0xDC00));
                return;
            }
            lone_ = true;
            out(Gsm7::REPLACEMENT);
        }
        if (u >= 0xD800 && u <= 0xDBFF)
        {
            hiSur_ = u;
            return;
        }
        if (u >= 0xDC00 && u <= 0xDFFF)
        {
            lone_ = true;
            out(Gsm7::REPLACEMENT);
            return;
        }
        out(u);
    }
    void flushUcs2()
    {
        haveByte_ = false; // an odd octet is ignored (as Pdu.h)
        if (hiSur_)
        {
            hiSur_ = 0;
            lone_ = true;
            out(Gsm7::REPLACEMENT);
        }
    }

    Emit emit_;
    void *ctx_;
    bool esc_ = false;
    bool haveByte_ = false;
    uint8_t hiByte_ = 0;
    uint16_t hiSur_ = 0;
    bool binary_ = false;
    bool lone_ = false;
    size_t chars_ = 0;
};
} // namespace Store
