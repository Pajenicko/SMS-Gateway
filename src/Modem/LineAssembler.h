/**
 * SMS Gateway Pro
 *
 * LineAssembler - bytes from the modem UART -> lines (pure C++, unit-tested
 * natively in test/test_at_parse).
 *
 * - CR and LF end a line; empty lines are skipped.
 * - The prompt "> " has no line end: it is reported on its own, only when
 *   the caller waits for it (promptWanted).
 * - A line longer than CAP - 1 bytes is dropped up to its end (counted).
 * - dropPartial(): the UART reported an error (FIFO overflow, ring buffer
 *   full, frame error). Bytes were lost somewhere before this point, so
 *   the partial line in the assembler may be spliced: it is dropped with
 *   the rest of it up to the next line end (counted). At a line boundary
 *   nothing is dropped. Lines completed before the error may be spliced
 *   too; the caller marks the command in progress dirty and never trusts
 *   its records (ModemTask: re-read with CMGR on a clean stream).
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

class LineAssembler
{
public:
    // A PDU line is at most 2 * 188 hex digits; answer lines are short
    static constexpr size_t CAP = 512;

    enum class Out : uint8_t
    {
        None,
        Line,
        Prompt,
    };

    // One byte. After Line / Prompt, line() / length() are valid until the
    // next feed()
    Out feed(uint8_t b, bool promptWanted)
    {
        if (ready_)
        {
            ready_ = false;
            len_ = 0;
        }
        if (b == '\r' || b == '\n')
        {
            if (skip_)
            {
                skip_ = false;
                len_ = 0;
                return Out::None;
            }
            if (len_ == 0)
            {
                return Out::None;
            }
            buf_[len_] = '\0';
            ready_ = true;
            return Out::Line;
        }
        if (skip_)
        {
            return Out::None;
        }
        if (len_ + 1 >= CAP)
        {
            skip_ = true;
            tooLong_++;
            return Out::None;
        }
        buf_[len_++] = (char)b;
        if (promptWanted && len_ == 2 && buf_[0] == '>' && buf_[1] == ' ')
        {
            buf_[2] = '\0';
            ready_ = true;
            return Out::Prompt;
        }
        return Out::None;
    }

    // A UART error was reported: the partial line is not trusted
    void dropPartial()
    {
        if (ready_ || len_ == 0)
        {
            return; // at a line boundary
        }
        len_ = 0;
        skip_ = true;
        dropped_++;
    }

    // Everything waiting is discarded (power-on / -off)
    void reset()
    {
        len_ = 0;
        ready_ = skip_ = false;
    }

    const char *line() const { return buf_; }
    size_t length() const { return len_; }
    bool partial() const { return !ready_ && len_ > 0; }
    uint32_t tooLong() const { return tooLong_; }
    uint32_t dropped() const { return dropped_; }

private:
    char buf_[CAP] = {};
    size_t len_ = 0;
    bool ready_ = false; // buf_ holds a complete line / the prompt
    bool skip_ = false;  // drop up to the next line end
    uint32_t tooLong_ = 0;
    uint32_t dropped_ = 0;
};
