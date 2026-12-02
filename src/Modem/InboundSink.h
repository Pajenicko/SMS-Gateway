/**
 * SMS Gateway Pro
 *
 * InboundSink - where the modem task hands every record it reads from the
 * modem storage (design 3.4, store-then-delete): received messages (and
 * their parts) and status reports.
 *
 * 1. The modem task reads a PDU (CMGL / CMGR) and validates it (Sms/Pdu.h).
 * 2. deliver(): the sink takes a copy (it must not block; false = no room
 *    now, the record is offered again at the next scan).
 * 3. The sink stores it durably and calls ModemTask::ack() with the
 *    record's storage, index and hash.
 * 4. Only then the modem task deletes it from the modem (AT+CMGD), and
 *    only if that index still holds the same record.
 *
 * M2 has no durable store yet (StoreTask comes in M3): the sink never
 * acknowledges, nothing is deleted from the modem, and the modem task's
 * seen table (Modem/SeenTable.h) keeps repeated scans from handing the
 * same record over twice.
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

#include "../Sms/Pdu.h"

namespace Modem
{
enum class Storage : uint8_t
{
    ME = 0,     // modem memory (AT+CPMS="ME","ME","ME")
    SM = 1,     // SIM
    Direct = 2, // +CMT / +CDS routed to the terminal (not stored; nothing to delete)
};

inline const char *storageName(Storage s)
{
    return s == Storage::ME ? "ME" : s == Storage::SM ? "SM" : "direct";
}

struct InboundRecord
{
    Storage storage;
    uint16_t index;      // index in that storage (Direct: 0)
    uint8_t stat;        // <stat> of +CMGL / +CMGR (0 unread, 1 read)
    uint32_t hash;       // SeenTable::hashOf(the TPDU): ack() names the record with it
    const uint8_t *tpdu; // the TPDU (no SMSC address); valid during deliver() only
    size_t tpduLen;
    const Pdu::Decoded *decoded; // decoded fields (no text: the sink decodes the TPDU when it needs it)
    uint32_t readAtMs;   // millis() when it was read
};

// deliver() runs in the modem task between modem commands and outside
// the flash permit (records read with CMGR after the permit is released;
// +CMT / +CDS kept and handed over from the task loop): it must not block
// (M3: post to the StoreTask queue) and must not take the flash permit
class InboundSink
{
public:
    virtual ~InboundSink() = default;
    // Modem task. Copies what it needs; true = taken (an ack follows once
    // it is stored), false = no room now (offered again at the next scan)
    virtual bool deliver(const InboundRecord &record) = 0;
};
} // namespace Modem
