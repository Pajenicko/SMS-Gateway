/**
 * SMS Gateway Pro
 *
 * PinPolicy - what the modem task does after it sent AT+CPIN=<pin> (pure
 * C++, unit-tested natively in test/test_at_parse). The reference's rule
 * stays: the PIN is sent once per power-on, a refusal is kept (NVS) and
 * the PIN is never sent again until the admin saves it again - a PUK lock
 * costs more than a modem that waits for the admin.
 *
 * - OK: go on (the SIM unlocks).
 * - Refused (wrong PIN, a bare ERROR): keep the refusal, block.
 * - Transient (SIM busy / failure / not inserted: the PIN was not
 *   checked): power cycle, the PIN may be sent at the next start.
 * - Lost (no answer): ask AT+CPIN?. READY = the PIN was accepted: clear
 *   both flags (RAM and NVS) and go on. Anything else or no answer: the
 *   attempt may have counted - keep it as a refusal and block.
 * - LostReboot (the modem restarted during the entry): nothing can be
 *   asked now - keep it as a refusal (fail-safe) and power cycle; the next
 *   start asks AT+CPIN? first: READY clears both flags (a lost answer is
 *   pending), a PIN request stays blocked without sending.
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

namespace PinPolicy
{
enum class Outcome : uint8_t
{
    Ok,
    Refused,
    Transient,
    Lost,
    LostReboot,
};

enum class Next : uint8_t
{
    Continue,
    Block,
    PowerCycle,
};

struct Action
{
    bool keepRefusal; // set the RAM flag and the NVS flag
    bool clearFlags;  // clear both (the PIN was accepted after all)
    Next next;
};

// readyAfter: AT+CPIN? asked after a lost answer said READY (only for Lost)
inline Action decide(Outcome o, bool readyAfter = false)
{
    switch (o)
    {
    case Outcome::Ok:
        return {false, false, Next::Continue};
    case Outcome::Refused:
        return {true, false, Next::Block};
    case Outcome::Transient:
        return {false, false, Next::PowerCycle};
    case Outcome::Lost:
        return readyAfter ? Action{false, true, Next::Continue} : Action{true, false, Next::Block};
    case Outcome::LostReboot:
        return {true, false, Next::PowerCycle};
    }
    return {true, false, Next::Block};
}

// At a later start: AT+CPIN? said READY while a lost answer was pending
// (this boot): the PIN was accepted, the flags are cleared
inline bool clearOnReady(bool lostPending)
{
    return lostPending;
}
} // namespace PinPolicy
