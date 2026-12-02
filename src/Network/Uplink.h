/**
 * SMS Gateway Pro
 *
 * Uplink - network interfaces: Ethernet first, an optional WiFi station
 * (off by default), and the access point / captive portal for the first
 * setup only (Network/UplinkPolicy.h).
 *
 * - Ethernet (LAN8720A): the 50 MHz oscillator on GPIO0 is gated by
 *   ETH_OSC_EN_PIN (2k2 pull-down: off during boot, GPIO0 is a strap pin).
 *   Start: oscillator on, 10 ms, ETH.begin(); on failure the oscillator
 *   goes off again. DHCP or a static address. Route priority above the
 *   station, so a connected cable carries traffic.
 * - WiFi station: only when enabled with an SSID; reconnects every 60 s
 *   while down. Credentials are never persisted by the WiFi library (NVS
 *   writes outside the flash write permit).
 * - Access point "SMS-GW-XXXXXX" (from the MAC):
 *   an open setup AP on a device without an admin password and without
 *   local network, or (setting, default off) a WPA2 recovery AP after every
 *   boot (Network/UplinkPolicy.h). Address 10.217.88.1/24 (config.h). DNS answers every name with the AP address
 *   (captive portal). The REST API is always refused on the AP
 *   (isSoftApClient(), Web/WebServer.cpp).
 * - The WiFi driver is deinitialised whenever neither the AP nor the
 *   station needs it (returns ~21-30 kB of internal RAM).
 * - DNS: lwIP keeps one global server list that every interface overwrites
 *   when it gets an address, so the servers are remembered per interface
 *   and re-applied for the active one (checked every 2 s), and the default
 *   route is set to the active interface the same way.
 * - Time: SNTP is (re)started when the gateway goes online.
 *
 * Reduced from the expLORA gateway firmware (no LTE data, no recovery AP
 * timers).
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2025
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <ETH.h>
#include <atomic>
#include <functional>

#include "../Data/Logging.h"
#include "../Storage/ConfigManager.h"
#include "EthRecovery.h"
#include "LinkLog.h"
#include "UplinkPolicy.h"

class Uplink
{
public:
    enum class Type : uint8_t
    {
        None,
        Ethernet,
        WiFi,
    };

    Uplink(ConfigManager &config, Logger &log);

    // setup(): Ethernet, the station if configured; never blocks for a link
    void begin();

    // loop()
    void process();

    bool isOnline() const { return active != Type::None; }
    Type getActive() const { return active; }
    const char *getActiveName() const;
    IPAddress getLocalIP() const;

    // Ethernet (any task)
    bool ethernetLinkUp() const;
    IPAddress getEthernetIP() const;
    IPAddress getEthernetGateway() const;
    int ethernetSpeed() const;

    // Station (any task)
    bool stationWanted() const { return stationOn; }
    bool stationHasIP() const;
    IPAddress getStationIP() const;

    // Access point (any task; the address is cached, no driver call)
    bool isApActive() const { return apActive.load(); }
    // Stations on the running access point (polled once a second), the most since boot
    unsigned apStations() const { return apClientsNow.load(); }
    unsigned apStationsMax() const { return apClientsMax.load(); }

    // Ethernet recovery (M7, Network/EthRecovery.h) for /diag/heap: the
    // current reason (or healthy), the resets asked / done / failed, link
    // losses, frames received, the gateway's ARP state (static address) and
    // the last register reading (BMSR only from the last reset)
    struct EthDiag
    {
        const char *state;
        uint32_t phyResets, resetsDone, resetsFailed, linkLosses, rxFrames, rxOwn, rxCtl;
        bool gatewayResolved;
        uint16_t phy[9];
        uint32_t phyAgeMs;
        uint32_t fixStackFree;
    };
    EthDiag ethDiag() const;
#if defined(SMSGW_BENCH_TESTS)
    // Bench: a PHY reset now; inject 1 = the first driver start fails, 2 = both
    void benchResetEthernet(uint8_t inject);
#endif
    bool isRecoveryAp() const { return apActive.load() && apRunning == UplinkPolicy::Ap::Recovery; }
    bool isCaptive() const { return captive.load(); }
    IPAddress getApIP() const { return IPAddress((uint32_t)apIp.load()); }
    const String &getApName() const { return apName; }
    bool wifiDriverRunning() const;

    // Time
    static bool ntpSynced() { return lastTimeSync != 0; } // any task
    // The modem task set the clock from the mobile network (AT+CCLK) while
    // NTP had not synced (any task)
    static void noteNetworkTime();
    bool isTimeValid() const;
    bool isTimeStale() const;
    String getTimeStatus() const;

    // Called when the captive portal turns on or off (loop task)
    void setCaptiveCallback(std::function<void(bool)> callback) { captiveCallback = callback; }

private:
    ConfigManager &config;
    Logger &logger;
    String apName;
    bool stationOn = false; // read once in begin(): a change applies with a restart
    bool recoveryOn = true; // "Recovery AP after boot", read once in begin()
    std::atomic<UplinkPolicy::Ap> apRunning{UplinkPolicy::Ap::Off};
    bool localWasUp = false;
    unsigned apClients = 0;
    std::atomic<unsigned> apClientsNow{0}, apClientsMax{0}; // copies for /diag/heap
    uint32_t lastClientPoll = 0;
    uint32_t lastEntropyMix = 0;
    uint32_t localChangedAt = 0;
    String ssid, password;  // copies for reconnects

    std::atomic<bool> apActive{false};
    std::atomic<uint32_t> apIp{0};
    std::atomic<bool> captive{false};
    uint32_t lastApAttempt = 0;
    uint32_t apFailures = 0;

    bool ethernetStarted = false;
    bool linkWasUp = false;
    LinkLog linkLog;
    bool ethHadIp = false;
    EthRecovery::Policy ethRecovery;
    std::atomic<uint32_t> ethResetsAsked{0}, ethLinkLosses{0};
    bool ethStatic = false;
    std::atomic<bool> ethGatewayResolved{false};
    const char *volatile ethState = "healthy";
    uint32_t lastPhyPoll = 0, lastArpProbe = 0;
    void recoverEthernet();
    void probeGateway();

    bool stationWasConnected = false;
    uint32_t lastWifiAttempt = 0;

    Type active = Type::None;

    static volatile bool timeSyncedFlag;
    static volatile uint32_t lastTimeSync;
    static volatile uint32_t networkTimeAt;
    bool timeSyncLogged = false;
    bool staleLogged = false;

    std::function<void(bool)> captiveCallback;

    // DNS servers per Type, captured on each GOT_IP event (event task)
    static constexpr size_t TYPE_COUNT = 3;
    IPAddress dnsServers[TYPE_COUNT][2];
    portMUX_TYPE dnsMux = portMUX_INITIALIZER_UNLOCKED;
    volatile bool dnsDirty = false;
    uint32_t lastDnsCheck = 0;

    void onGotIp(Type type, NetworkInterface &ifc);
    void applyDefaultRoute();
    void applyDns(bool onlyIfCleared);
    NetworkInterface *interfaceFor(Type type) const;

    bool ethernetHasIP() const;
    void startEthernet();
    void processEthernet(uint32_t now);
    void processStation(uint32_t now);
    void processAp(uint32_t now);
    void startAp(UplinkPolicy::Ap mode);
    void stopAp();
    bool stopDriver();
    void selectActive();
    void startTimeSync();
    static void onTimeSync(struct timeval *tv);
};

extern Uplink *uplink;
