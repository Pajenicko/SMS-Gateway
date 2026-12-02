/**
 * SMS Gateway Pro
 *
 * ListPairer - pairs the header lines of AT+CMGL=4 / AT+CMGR=<i> with
 * their PDU lines (pure C++, unit-tested natively in test/test_at_parse).
 *
 *   +CMGL: <index>,<stat>,[<alpha>],<length>     +CMGR: <stat>,[<alpha>],<length>
 *   <PDU hex>                                    <PDU hex>
 *
 * line() returns Record when a header's PDU line arrived (the PDU is the
 * line just passed, the header fields are in idx / stat / len). Entries
 * that do not fit the format are collected as "bad" with their index
 * whenever it is known, so a damaged entry can be told apart from a damaged
 * list (Modem/MalformedTracker.h):
 * - a header that does not parse strictly (e.g. length 0): its index is
 *   read leniently, its PDU line is skipped;
 * - a header without its PDU line (another header follows, or the final
 *   result: call finish() before complete());
 * - a PDU line that is not hex (BadRecord).
 * A line that cannot be attributed to an index (a PDU line without a
 * header, a header without a readable index) counts as unattributed.
 * complete(): nothing bad, nothing unattributed.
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
#include <cstdlib>

#include "AtParse.h"

class ListPairer
{
public:
    static constexpr size_t BAD_MAX = 8;
    static constexpr uint16_t UNATTRIBUTED = 0xFFFF;

    enum class Ev : unsigned char
    {
        None,
        Record,    // header + PDU line: idx / stat / len and the line
        BadRecord, // header + a line that is not hex: idx is known (read again)
        Error,     // a line that does not fit and has no index
    };

    // cmgr: the answer of AT+CMGR=<index> (index given, no index in the header)
    explicit ListPairer(bool cmgr = false, int index = -1) : idx(index), cmgr_(cmgr), given_(index) {}

    Ev line(const char *s, size_t n)
    {
        if (AtParse::startsWith(s, cmgr_ ? "+CMGR:" : "+CMGL:"))
        {
            skipPdu_ = false;
            if (header_)
            {
                addBad(idx); // the previous header lost its PDU line
                header_ = false;
            }
            int i = given_, st = 0, len = 0;
            const bool ok = cmgr_ ? AtParse::cmgrHeader(s, st, len) : AtParse::cmglHeader(s, i, st, len);
            if (ok)
            {
                idx = i;
                stat = st;
                this->len = len;
                header_ = true;
                return Ev::None;
            }
            // Malformed header: attribute it to its index when that is readable
            skipPdu_ = true;
            if (cmgr_)
            {
                addBad(given_);
            }
            else if (lenientIndex(s, i))
            {
                addBad(i);
            }
            else
            {
                addBad(-1);
            }
            return Ev::Error;
        }
        if (skipPdu_)
        {
            skipPdu_ = false; // the PDU of a malformed header
            return Ev::None;
        }
        if (!header_)
        {
            addBad(-1); // a PDU line without a header
            return Ev::Error;
        }
        header_ = false;
        if (!AtParse::isHexLine(s, n))
        {
            addBad(idx);
            return Ev::BadRecord;
        }
        records_++;
        return Ev::Record;
    }

    // At the final result: a header still waiting for its PDU is bad
    void finish()
    {
        if (header_)
        {
            addBad(idx);
            header_ = false;
        }
    }

    bool complete() const { return badN_ == 0 && unattributed_ == 0 && !header_; }
    size_t records() const { return records_; }
    // The bad entries: indexes, UNATTRIBUTED for the lines without one (at most once)
    size_t badCount() const { return badN_; }
    const uint16_t *bad() const { return bad_; }
    size_t unattributed() const { return unattributed_; }

    int idx = -1, stat = 0, len = 0; // the last header

private:
    bool cmgr_;
    int given_;
    bool header_ = false;
    bool skipPdu_ = false;
    size_t records_ = 0;
    size_t unattributed_ = 0;
    uint16_t bad_[BAD_MAX + 1] = {};
    size_t badN_ = 0;

    bool contains(uint16_t v) const
    {
        for (size_t k = 0; k < badN_; k++)
        {
            if (bad_[k] == v)
            {
                return true;
            }
        }
        return false;
    }

    // An index (or -1 = none known). At most BAD_MAX indexes; more count as
    // unattributed. The list holds UNATTRIBUTED at most once (the last slot
    // is kept for it)
    void addBad(int i)
    {
        bool un = i < 0 || i > 65534;
        uint16_t v = un ? UNATTRIBUTED : (uint16_t)i;
        if (!un && contains(v))
        {
            return;
        }
        if (!un && badN_ - (contains(UNATTRIBUTED) ? 1 : 0) >= BAD_MAX)
        {
            un = true;
            v = UNATTRIBUTED;
        }
        if (un)
        {
            unattributed_++;
            if (contains(UNATTRIBUTED))
            {
                return;
            }
        }
        bad_[badN_++] = v;
    }

    // "+CMGL: <digits>," with anything after it
    static bool lenientIndex(const char *s, int &i)
    {
        s += 6;
        while (*s == ' ')
        {
            s++;
        }
        if (*s < '0' || *s > '9')
        {
            return false;
        }
        char *end = nullptr;
        const long v = strtol(s, &end, 10);
        if (!end || *end != ',' || v < 0 || v > 65534)
        {
            return false;
        }
        i = (int)v;
        return true;
    }
};
