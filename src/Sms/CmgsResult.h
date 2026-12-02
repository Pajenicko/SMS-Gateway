/**
 * SMS Gateway Pro
 *
 * CmgsResult - what one AT+CMGS part came to, from what the modem task
 * observed (pure C++, unit-tested natively in test/test_at_parse). The
 * codes are classified by Sms/CmsClass.h.
 *
 * - The PDU went out (the prompt came, PDU + Ctrl-Z were written):
 *   Sent only with "+CMGS: <mr>" AND the final OK (M0: +CMGS also comes
 *   before an error; an OK without +CMGS may be a stale answer). A +CMS
 *   ERROR code on a clean stream is classified; everything else (OK without
 *   MR, ERROR, +CME, timeout, a modem reboot, a UART error on the way) is
 *   Ambiguous: it may have been sent.
 * - No prompt (nothing written but the command): the modem task sent ESC,
 *   drained and probed with AT. Not sent (Retry, or Permanent for a +CMS
 *   code that refuses the PDU) only when it is sure the modem is not left
 *   in the prompt: the probe answered OK and the stream was clean. Else
 *   Ambiguous. A modem reboot before the prompt: nothing was written,
 *   not sent.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include "CmsClass.h"

namespace CmgsResult
{
enum class Final : unsigned char
{
    Ok,
    Error,
    Cme,
    Cms,
    Timeout,
    Reboot, // *ATREADY while waiting
};

struct Observed
{
    bool pduWritten = false; // the prompt came and PDU + Ctrl-Z were written
    Final fin = Final::Timeout;
    int code = -1;           // +CMS / +CME code (-1 = none / not numeric)
    int mr = -1;             // from "+CMGS: <mr>" (-1 = none)
    bool dirty = false;      // a UART error while the part was in progress
    bool recovered = false;  // no prompt: after ESC the AT probe answered OK
};

inline CmsClass::Result decide(const Observed &o)
{
    using R = CmsClass::Result;
    if (!o.pduWritten)
    {
        if (o.fin == Final::Reboot)
        {
            return R::NotSentRetry;
        }
        if (o.dirty || !o.recovered)
        {
            return R::Ambiguous;
        }
        return o.fin == Final::Cms ? CmsClass::beforePrompt(o.code) : R::NotSentRetry;
    }
    if (o.fin == Final::Ok)
    {
        return o.mr >= 0 ? R::Sent : R::Ambiguous;
    }
    if (o.dirty || o.fin != Final::Cms)
    {
        return R::Ambiguous;
    }
    return CmsClass::classify(o.code);
}
} // namespace CmgsResult
