/**
 * SMS Gateway Pro
 *
 * CmsClass - what the result of one AT+CMGS part means for the queue
 * (design 3.5, M0). Pure C++, unit-tested natively (test/test_at_parse).
 *
 * Only the final result decides (M0: "+CMGS: <mr>" also comes before a
 * "+CMS ERROR"): OK = Sent (with the MR of the +CMGS line). An error the
 * modem gave before the prompt "> " means nothing was transmitted:
 * NotSentRetry (or NotSentPermanent for a refused command / PDU). After
 * the PDU went out, the +CMS ERROR code is looked up below:
 *
 * - NotSentRetry: the network / SMSC refused the submission for a
 *   temporary reason, or the SIM / network was not usable: retried with a
 *   backoff, at most RETRY_MAX attempts in all. 38 "network out of order"
 *   at most 2 (M0: the network answers it at once for an invalid national
 *   number, e.g. "+4209").
 * - NotSentPermanent: the number or the message is refused (M0: 21 for
 *   "+999123456789"), or the PDU / command is wrong: failed.
 * - Ambiguous: it may have been sent (timeout, 332 network timeout, plain
 *   ERROR, an unknown code): "unknown", never retried automatically.
 *
 * Codes (TS 27.005 3.2.5): 0..127 = RP-cause (TS 24.011 E.2), 128..255 =
 * TP-FCS (TS 23.040 9.2.3.22), 300..500 = ME / network codes of 27.005,
 * 512+ = manufacturer specific (ambiguous).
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

namespace CmsClass
{
enum class Result : uint8_t
{
    Sent,
    NotSentRetry,
    NotSentPermanent,
    Ambiguous,
};

inline const char *name(Result r)
{
    switch (r)
    {
    case Result::Sent:
        return "sent";
    case Result::NotSentRetry:
        return "not_sent_retry";
    case Result::NotSentPermanent:
        return "not_sent_permanent";
    case Result::Ambiguous:
        return "ambiguous";
    }
    return "?";
}

constexpr uint8_t RETRY_MAX = 5;   // attempts in all for a retryable code
constexpr uint8_t RETRY_MAX_38 = 2; // ... for 38 network out of order

// +CMS ERROR code after the PDU was transmitted
inline Result classify(int code)
{
    switch (code)
    {
    // Temporary: the submission was refused, nothing reached the SMSC
    case 27:  // destination out of service
    case 38:  // network out of order (max 2 attempts)
    case 41:  // temporary failure
    case 42:  // congestion
    case 47:  // resources unavailable, unspecified
    case 192: // SC busy
    case 194: // SC system failure
    case 310: // SIM not inserted
    case 311: // SIM PIN required
    case 312: // PH-SIM PIN required
    case 313: // SIM failure
    case 314: // SIM busy
    case 315: // SIM wrong
    case 316: // SIM PUK required
    case 317: // SIM PIN2 required
    case 318: // SIM PUK2 required
    case 330: // SMSC address unknown
    case 331: // no network service
        return Result::NotSentRetry;
    // Permanent: the number / message / service is refused
    case 1:   // unassigned (unallocated) number
    case 8:   // operator determined barring
    case 10:  // call barred
    case 21:  // short message transfer rejected
    case 28:  // unidentified subscriber
    case 29:  // facility rejected
    case 30:  // unknown subscriber
    case 50:  // requested facility not subscribed
    case 69:  // requested facility not implemented
    case 95:  // invalid message, unspecified
    case 96:  // invalid mandatory information
    case 97:  // message type non-existent or not implemented
    case 98:  // message not compatible with the protocol state
    case 99:  // information element non-existent or not implemented
    case 128: // telematic interworking not supported
    case 129: // short message type 0 not supported
    case 130: // cannot replace short message
    case 143: // unspecified TP-PID error
    case 144: // data coding scheme not supported
    case 145: // message class not supported
    case 159: // unspecified TP-DCS error
    case 176: // TPDU not supported
    case 193: // no SC subscription
    case 195: // invalid SME address
    case 196: // destination SME barred
    case 197: // SM rejected - duplicate SM
    case 198: // TP-VPF not supported
    case 199: // TP-VP not supported
    case 302: // operation not allowed
    case 303: // operation not supported
    case 304: // invalid PDU mode parameter
    case 305: // invalid text mode parameter
        return Result::NotSentPermanent;
    default:
        // 332 network timeout, 300 ME failure, 500 unknown, 111 / 127
        // protocol / interworking errors, manufacturer codes, ...
        return Result::Ambiguous;
    }
}

// An error before the prompt "> " (nothing was transmitted): the command
// or PDU length was refused (permanent) or the modem was not ready (retry)
inline Result beforePrompt(int cmsCode)
{
    const Result r = classify(cmsCode);
    return r == Result::NotSentPermanent ? r : Result::NotSentRetry;
}

// Attempts allowed in all for a retryable code
inline uint8_t maxAttempts(int code)
{
    return code == 38 ? RETRY_MAX_38 : RETRY_MAX;
}
} // namespace CmsClass
