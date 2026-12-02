/**
 * SMS Gateway Pro
 *
 * Events - the notification events of the webhook and e-mail channels
 * (design 5.5, 5.7): their numbers (stored in the state log: never
 * renumber), names (the "type" of the webhook payload) and the filter
 * classes the settings select.
 *
 * Pure C++, unit-tested natively (test/test_notify_queue).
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

namespace Notify
{
// Event types. 1..8 are queued (state log records WhqAdd); heartbeat and
// test are made by the notification task when it sends them (never
// queued, never retried, event_id 0)
enum class Ev : uint8_t
{
    None = 0,
    SmsReceived = 1,     // ref = inbox id
    SmsStatus = 2,       // ref = outgoing message id (rendered with its state at send time)
    ModemDown = 3,
    ModemUp = 4,
    SimError = 5,
    StorageFull = 6,     // aux = StorageReason
    StorageModemFull = 7,
    QueueFull = 8,
    Heartbeat = 9,
    Test = 10,
};
constexpr uint8_t EV_QUEUED_MAX = 8;

// storage.full: why (aux)
enum class StorageReason : uint8_t
{
    Partition = 1, // the LittleFS partition is >= 90 % used
    WriteError = 2, // a storage write failed (alarm storage.error)
};

inline const char *evName(Ev e)
{
    switch (e)
    {
    case Ev::SmsReceived:
        return "sms.received";
    case Ev::SmsStatus:
        return "sms.status";
    case Ev::ModemDown:
        return "modem.down";
    case Ev::ModemUp:
        return "modem.up";
    case Ev::SimError:
        return "sim.error";
    case Ev::StorageFull:
        return "storage.full";
    case Ev::StorageModemFull:
        return "storage.modem_full";
    case Ev::QueueFull:
        return "queue.full";
    case Ev::Heartbeat:
        return "heartbeat";
    case Ev::Test:
        return "test";
    default:
        return "unknown";
    }
}

// Filter classes of the settings (one bit each)
constexpr uint8_t F_RECEIVED = 1; // sms.received
constexpr uint8_t F_STATUS = 2;   // sms.status
constexpr uint8_t F_SYSTEM = 4;   // modem.down / up, sim.error, storage.*, queue.full
constexpr uint8_t F_ALL = F_RECEIVED | F_STATUS | F_SYSTEM;

inline uint8_t evClass(Ev e)
{
    switch (e)
    {
    case Ev::SmsReceived:
        return F_RECEIVED;
    case Ev::SmsStatus:
        return F_STATUS;
    case Ev::ModemDown:
    case Ev::ModemUp:
    case Ev::SimError:
    case Ev::StorageFull:
    case Ev::StorageModemFull:
    case Ev::QueueFull:
        return F_SYSTEM;
    default:
        return 0;
    }
}

// The channels over the one event queue (design 5.7): each has its own
// cursor and delivery state; the task serves them one after the other
enum Channel : uint8_t
{
    CH_WEBHOOK = 0,
    CH_SMTP = 1,
    CHANNELS = 2,
};

inline const char *channelName(uint8_t c)
{
    return c == CH_WEBHOOK ? "webhook" : c == CH_SMTP ? "smtp" : "?";
}
} // namespace Notify
