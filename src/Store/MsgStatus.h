/**
 * SMS Gateway Pro
 *
 * MsgStatus - part states and the status of an outgoing message computed
 * from its parts (design 3.5, the message-state table). Pure C++,
 * exhaustively unit-tested natively (test/test_msg_status).
 *
 * The first row of the table (top down) that matches decides:
 *
 * | Condition                                                         | Status         | Final |
 * |-------------------------------------------------------------------|----------------|-------|
 * | canceled before anything was sent                                 | canceled       | yes   |
 * | a part sending, or some sent and others still queued (backoff)    | sending        | no    |
 * | nothing sent, no part unknown, waiting                            | queued         | no    |
 * | nothing confirmed sent, a part unknown                            | unknown        | yes   |
 * | nothing confirmed sent, the first part failed / expired           | failed/expired | yes   |
 * | some sent, the rest failed/expired/unknown/skipped/canceled       | partially_sent | yes   |
 * | all sent, a report 0x40..0x7F                                     | undelivered    | yes   |
 * | all sent, every report 0x00..0x1F                                 | delivered      | yes   |
 * | all sent, no report asked                                         | sent           | yes   |
 * | all sent, reports missing or 0x20..0x3F                           | sent           | no until report_deadline |
 *
 * Report states per part (the sidecar byte, Store/Records.h): a TP-ST
 * value 0x00..0x7F, or AWAITING / NONE (not asked or the part not sent) /
 * DROPPED (the pending-report table dropped it: full table or the
 * segment evicted - the message stays a final "sent").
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

namespace Store
{
enum class Part : uint8_t
{
    Queued = 0, // waiting (also in retry backoff)
    Sending = 1, // persisted before AT+CMGS
    Sent = 2,
    Failed = 3,
    Expired = 4,
    Unknown = 5, // ambiguous result, never retried automatically
    Skipped = 6, // an earlier part failed / expired / was unknown
    Canceled = 7,
};

inline const char *partName(Part p)
{
    switch (p)
    {
    case Part::Queued:
        return "queued";
    case Part::Sending:
        return "sending";
    case Part::Sent:
        return "sent";
    case Part::Failed:
        return "failed";
    case Part::Expired:
        return "expired";
    case Part::Unknown:
        return "unknown";
    case Part::Skipped:
        return "skipped";
    case Part::Canceled:
        return "canceled";
    }
    return "?";
}

// Report byte of a part (sidecar / snapshot)
namespace Report
{
constexpr uint8_t NONE = 0xFE;     // no report asked, or the part was not sent
constexpr uint8_t AWAITING = 0xFF; // asked, nothing final yet
constexpr uint8_t DROPPED = 0xFD;  // the pending table dropped it (final "sent")
inline bool isStatus(uint8_t b)
{
    return b <= 0x7F;
}
inline bool delivered(uint8_t b)
{
    return b <= 0x1F;
}
inline bool pending(uint8_t b)
{
    return b >= 0x20 && b <= 0x3F;
}
inline bool failed(uint8_t b)
{
    return b >= 0x40 && b <= 0x7F;
}
} // namespace Report

enum class Status : uint8_t
{
    Queued,
    Sending,
    Sent,
    Delivered,
    Undelivered,
    PartiallySent,
    Failed,
    Expired,
    Unknown,
    Canceled,
};

inline const char *statusName(Status s)
{
    switch (s)
    {
    case Status::Queued:
        return "queued";
    case Status::Sending:
        return "sending";
    case Status::Sent:
        return "sent";
    case Status::Delivered:
        return "delivered";
    case Status::Undelivered:
        return "undelivered";
    case Status::PartiallySent:
        return "partially_sent";
    case Status::Failed:
        return "failed";
    case Status::Expired:
        return "expired";
    case Status::Unknown:
        return "unknown";
    case Status::Canceled:
        return "canceled";
    }
    return "?";
}

struct StatusResult
{
    Status status;
    bool final;
};

// parts[0..n) part states, reports[0..n) report bytes (nullptr = none
// known), reportAsked = the message asked for reports, deadlinePassed =
// report_deadline is over (sent_at + validity + 1 h)
inline StatusResult messageStatus(const Part *parts, size_t n, const uint8_t *reports, bool reportAsked,
                                  bool deadlinePassed)
{
    size_t sent = 0, queued = 0, sending = 0, unknown = 0, canceled = 0;
    Part firstFinalBad = Part::Queued; // first failed / expired part
    bool haveBad = false;
    for (size_t i = 0; i < n; i++)
    {
        switch (parts[i])
        {
        case Part::Sent:
            sent++;
            break;
        case Part::Queued:
            queued++;
            break;
        case Part::Sending:
            sending++;
            break;
        case Part::Unknown:
            unknown++;
            break;
        case Part::Canceled:
            canceled++;
            break;
        case Part::Failed:
        case Part::Expired:
            if (!haveBad)
            {
                haveBad = true;
                firstFinalBad = parts[i];
            }
            break;
        case Part::Skipped:
            break;
        }
    }
    if (n == 0)
    {
        return {Status::Failed, true};
    }
    // 1. canceled before anything was sent
    if (canceled && sent == 0 && sending == 0 && unknown == 0)
    {
        return {Status::Canceled, true};
    }
    // 2. sending
    if (sending || (sent && queued))
    {
        return {Status::Sending, false};
    }
    // 3. nothing sent, nothing unknown, waiting
    if (sent == 0 && unknown == 0 && queued)
    {
        return {Status::Queued, false};
    }
    if (sent == 0)
    {
        // 4. unknown
        if (unknown)
        {
            return {Status::Unknown, true};
        }
        // 5. the first part failed / expired
        if (haveBad)
        {
            return {firstFinalBad == Part::Expired ? Status::Expired : Status::Failed, true};
        }
        return {Status::Failed, true}; // only skipped parts: cannot happen (kept failed)
    }
    // 6. some sent, the rest final otherwise
    if (sent < n)
    {
        return {Status::PartiallySent, true};
    }
    // All sent
    if (!reportAsked)
    {
        return {Status::Sent, true}; // 9
    }
    bool anyFailed = false, allDelivered = true, anyOpen = false;
    for (size_t i = 0; i < n; i++)
    {
        const uint8_t r = reports ? reports[i] : Report::AWAITING;
        if (Report::failed(r))
        {
            anyFailed = true;
        }
        if (!Report::delivered(r))
        {
            allDelivered = false;
        }
        if (r == Report::AWAITING || Report::pending(r))
        {
            anyOpen = true;
        }
    }
    if (anyFailed)
    {
        return {Status::Undelivered, true}; // 7
    }
    if (allDelivered)
    {
        return {Status::Delivered, true}; // 8
    }
    // 10: missing / pending reports (a dropped one only: final)
    return {Status::Sent, !anyOpen || deadlinePassed};
}
} // namespace Store
