/**
 * SMS Gateway Pro
 *
 * UplinkPolicy - the pure rules of Network/Uplink.cpp, kept free of Arduino
 * for the native tests (test/test_uplink_policy).
 *
 * Access point (design 2 / 6.1):
 * - No admin password yet (a fresh device): an OPEN setup AP while there is
 *   no local access (no Ethernet link and no connected WiFi station).
 *   Debounced: no local access for restoreDelay (also from boot: the PHY
 *   needs a few seconds to link) starts it, local access for stopDelay
 *   stops it. A setup AP that is running when the password gets set keeps
 *   running until local access appears (the admin is configuring the
 *   network over it), it is never started again.
 * - Admin password set: never an AP on a link loss. When the setting
 *   "Recovery AP after boot" is on (default off), a WPA2 recovery AP runs
 *   for recoveryWindow after every boot, whatever the link (a wrong static
 *   address or VLAN is fixed by a power cycle), and stays up while a client
 *   is associated, at most until recoveryCap after boot. Its passphrase is
 *   random, made on the device (Network/ApPassphrase.h). Otherwise a wrong
 *   static address is recovered with the serial console "reset-network".
 * The REST API is refused on any AP client (Web/WebServer.cpp).
 * The WiFi driver (~30 kB of internal RAM) is loaded only while the AP or
 * the station needs it.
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

namespace UplinkPolicy
{
// The station runs when WiFi is enabled and has an SSID
inline bool stationWanted(bool wifiEnabled, bool hasSsid)
{
    return wifiEnabled && hasSsid;
}

enum class Ap : uint8_t
{
    Off,
    Setup,    // open, first setup
    Recovery, // WPA2, after boot
};

struct ApInput
{
    bool hasPassword;
    bool recoveryEnabled;  // setting "Recovery AP after boot"
    bool passphraseStored; // the recovery passphrase is in NVS
    bool localAccess;      // Ethernet link or a connected station
    Ap running;            // what runs now
    uint32_t now;          // millis() (wraps: only differences are taken)
    uint64_t uptimeMs;     // time since boot, 64-bit (never wraps): the recovery window
    uint32_t localChangedAt; // when local access last changed (0 at boot)
    uint32_t restoreDelay; // no local access this long -> setup AP
    uint32_t stopDelay;    // local access this long -> no setup AP
    uint32_t recoveryWindow; // recovery AP this long after boot
    uint32_t recoveryCap;    // ... or while a client is associated, at most this long
    unsigned apClients;      // clients associated with the running AP
};

// uint32_t: millis() arithmetic wraps, so only differences of now are
// taken; the recovery window is compared with the 64-bit uptime (millis()
// itself would read "within the window" again 49.7 days after boot)
inline Ap apWanted(const ApInput &in)
{
    const uint32_t since = in.now - in.localChangedAt;
    if (!in.hasPassword || in.running == Ap::Setup)
    {
        if (in.localAccess)
        {
            return in.running == Ap::Setup && since < in.stopDelay ? Ap::Setup : Ap::Off;
        }
        return in.running == Ap::Setup || since >= in.restoreDelay ? Ap::Setup : Ap::Off;
    }
    if (!in.recoveryEnabled || !in.passphraseStored)
    {
        return Ap::Off;
    }
    if (in.uptimeMs < in.recoveryWindow)
    {
        return Ap::Recovery;
    }
    // An admin is connected: kept, up to the cap
    return in.running == Ap::Recovery && in.apClients > 0 && in.uptimeMs < in.recoveryCap ? Ap::Recovery : Ap::Off;
}

inline bool driverWanted(bool stationWanted, Ap ap)
{
    return stationWanted || ap != Ap::Off;
}
} // namespace UplinkPolicy
