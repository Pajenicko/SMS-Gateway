/**
 * SMS Gateway Pro
 *
 * StatusReport - the key a status report is matched with to a sent part
 * (design 3.5): the TP-MR, the recipient in normalised international form
 * (TP-RA may come in national form) and the SMSC times. M3 compares it
 * with its table of parts waiting for a report; M2 only decodes and shows
 * it. Pure C++, unit-tested natively (test/test_at_parse).
 *
 * Status (TS 23.040 9.2.3.15): 0x00..0x1F "short message transaction
 * completed" - delivered (0x00), but also forwarded without confirmation
 * (0x01) or replaced (0x02): counted as delivered as 23.040 groups them;
 * the raw TP-ST stays in Key::status for anyone who needs the detail;
 * 0x20..0x3F temporary error, the SC still tries, 0x40..0x7F permanent
 * error, 0x60..0x7F temporary error, the SC stopped trying (both final:
 * undelivered).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstdint>

#include "Numbers.h"
#include "Pdu.h"

namespace StatusReport
{
enum class Outcome : uint8_t
{
    Delivered, // 0x00..0x1F
    Pending,   // 0x20..0x3F: the SC keeps trying (not final)
    Failed,    // 0x40..0x7F and reserved values: final, undelivered
};

inline Outcome outcome(uint8_t status)
{
    if (status <= 0x1F)
    {
        return Outcome::Delivered;
    }
    if (status <= 0x3F)
    {
        return Outcome::Pending;
    }
    return Outcome::Failed;
}

inline const char *outcomeName(Outcome o)
{
    return o == Outcome::Delivered ? "delivered" : o == Outcome::Pending ? "pending" : "failed";
}

struct Key
{
    uint8_t mr = 0;
    char recipient[Numbers::MAX_TEXT] = ""; // "+420..." ("" = not a plain number)
    int64_t sctsUtc = 0;      // SMSC received the submission (0 = invalid stamp)
    int64_t dischargeUtc = 0; // delivered / failed at (0 = invalid stamp)
    uint8_t status = 0;
    Outcome outcome = Outcome::Failed;
};

// m must be a decoded STATUS-REPORT; cc / nationalDigits as Numbers::normalize
inline bool key(const Pdu::Decoded &m, const char *cc, size_t nationalDigits, Key &k)
{
    k = Key();
    if (m.kind != Pdu::Kind::StatusReport)
    {
        return false;
    }
    k.mr = m.mr;
    if (!m.address.alphanumeric)
    {
        Numbers::normalize(m.address.text, m.address.ton(), cc, nationalDigits, k.recipient, sizeof(k.recipient));
    }
    k.sctsUtc = m.scts.epochUtc();
    k.dischargeUtc = m.dischargeTime.epochUtc();
    k.status = m.status;
    k.outcome = outcome(m.status);
    return true;
}
} // namespace StatusReport
