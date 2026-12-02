/**
 * SMS Gateway Pro
 *
 * Uplink - see Uplink.h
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

#include "Uplink.h"
#include "../Hardware/HeapGuard.h"

#include <esp_heap_caps.h>
#include <esp_mac.h>
#include <esp_sntp.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <esp_eth_driver.h>
#include <driver/gpio.h>
#include <lwip/etharp.h>
#include <esp_netif_net_stack.h>

#include "../config.h"
#include "../Security/SecureRandom.h"

// No Ethernet link this long (also from boot) starts the setup AP
static constexpr uint32_t AP_RESTORE_DELAY = 10000;
// Local access this long stops it
static constexpr uint32_t AP_STOP_DELAY = 5000;
// The WPA2 recovery AP runs this long after every boot (setting on), longer
// while a client is associated, but never past the cap
static constexpr uint32_t AP_RECOVERY_WINDOW = 5 * 60000;
static constexpr uint32_t AP_RECOVERY_CAP = 30 * 60000;
// Retry interval when the AP fails to start (logged at 1-3, then powers of two)
static constexpr uint32_t AP_RETRY_INTERVAL = 5000;
// Station reconnect attempt interval
static constexpr uint32_t WIFI_RECONNECT_INTERVAL = 60000;
// The global DNS list is compared with the active interface's servers this often
static constexpr uint32_t DNS_CHECK_INTERVAL = 2000;
// Above WiFi STA (100), so a connected cable carries traffic
static constexpr int ETH_ROUTE_PRIO = 150;

// --- the PHY over MDIO and the PHY reset (M7 Ethernet recovery) --------------------------
// MDIO has no lock in the MAC driver. The driver polls the PHY's link from
// an esp_timer callback; our periodic register reading runs in the same
// esp_timer task (one user at a time). A PHY reset runs in its own small
// task ("ethfix": esp_eth_start waits up to 4 s for auto-negotiation, which
// must block neither loop() nor the esp_timer task): it stops our timer and
// the driver (no link check after esp_eth_stop; a check already running is
// given 50 ms to finish), owns MDIO while phyBusy, and starts the driver
// again before it lets the timer run.
// The periodic reading leaves BMSR out: its link-down bit latches until
// read, and the driver relies on seeing it; BMSR is read only at a reset.
static constexpr uint8_t PHY_REG_LIST[9] = {0x00, 0x01, 0x04, 0x05, 0x06, 0x11, 0x12, 0x1B, 0x1F};
static constexpr uint8_t PHY_OP_DUMP = 1;
static esp_timer_handle_t phyTimer = nullptr;
static esp_eth_handle_t phyEth = nullptr;
static std::atomic<uint8_t> phyOps{0};
static std::atomic<bool> phyBusy{false};
static uint16_t phyRegs[9];
static std::atomic<uint32_t> phyReadAt{0};
static portMUX_TYPE phyMux = portMUX_INITIALIZER_UNLOCKED;
static constexpr uint32_t PHY_POLL_MS = 10000;
static constexpr uint32_t ARP_PROBE_MS = 10000;
static std::atomic<uint32_t> ethRxFrames{0};    // frames from other stations the MAC handed to the stack
static std::atomic<uint32_t> ethRxOwn{0};       // frames with our own source address (an echo)
static std::atomic<uint32_t> ethRxCtl{0};       // link-local control frames (STP, EAPOL, LLDP): counted, freed
static uint8_t ethOwnMac[6];
static std::atomic<bool> ethFixLogRegs{true};   // log the registers at this reset (not every capped one)
#if defined(SMSGW_BENCH_TESTS)
static std::atomic<uint8_t> ethFixInject{0};    // bench: 1 = the first start fails, 2 = both fail
#endif
// The task's stack and TCB are static: no 3 kB block taken out of the heap at boot
static constexpr uint32_t ETHFIX_STACK = 3072;
static StackType_t ethFixStack[ETHFIX_STACK];
static StaticTask_t ethFixTcb;
static TaskHandle_t ethFixTask = nullptr;
static std::atomic<bool> ethFixRunning{false};
static std::atomic<uint32_t> ethFixDone{0}, ethFixFailed{0};

static bool phyRead(uint32_t reg, uint32_t &v)
{
    esp_eth_phy_reg_rw_data_t d = {reg, &v};
    return esp_eth_ioctl(phyEth, ETH_CMD_READ_PHY_REG, &d) == ESP_OK;
}

// All registers but BMSR (index 1), unless `withBmsr` (only where the driver is stopped)
static void phyReadAll(uint16_t *r, bool withBmsr)
{
    for (size_t i = 0; i < 9; i++)
    {
        uint32_t v = 0xFFFF;
        if (i != 1 || withBmsr)
        {
            phyRead(PHY_REG_LIST[i], v);
            r[i] = (uint16_t)v;
        }
    }
}

static void phyTimerCb(void *)
{
    const uint8_t ops = phyOps.exchange(0);
    if (!phyEth || phyBusy || !(ops & PHY_OP_DUMP))
    {
        return;
    }
    uint16_t r[9];
    portENTER_CRITICAL(&phyMux);
    memcpy(r, phyRegs, sizeof(r));
    portEXIT_CRITICAL(&phyMux);
    phyReadAll(r, false);
    if (phyBusy)
    {
        return; // a reset began meanwhile: this reading is not trusted
    }
    portENTER_CRITICAL(&phyMux);
    memcpy(phyRegs, r, sizeof(r));
    portEXIT_CRITICAL(&phyMux);
    phyReadAt = millis() | 1;
}

static void phyRequest(uint8_t op)
{
    phyOps |= op;
    if (phyTimer && !phyBusy)
    {
        esp_timer_start_once(phyTimer, 1000); // in 1 ms; when armed already, the op rides along
    }
}

// The input path of the Ethernet driver: counts the frames (the recovery's
// "nothing received" test), then hands them to the stack as the IDF glue
// does (esp_netif_receive; without L2 TAP the glue does nothing more).
// Installed right after ETH.begin, which has started the driver already: a
// frame in that moment goes through the glue's path (one pointer write)
#if CONFIG_ESP_NETIF_L2_TAP
#error "ethInput replaces the glue's input path and does not filter L2 TAP frames"
#endif
static esp_err_t ethInput(esp_eth_handle_t, uint8_t *buffer, uint32_t length, void *priv, void *)
{
    // Our own frames coming back (bench: the phantom link echoes the
    // gateway's own broadcasts) are no sign of a live link
    if (length >= 12 && memcmp(buffer + 6, ethOwnMac, 6) == 0)
    {
        ethRxOwn++;
    }
    else
    {
        ethRxFrames++;
    }
    // 01:80:C2:00:00:xx (STP, EAPOL, LLDP): a sign of life for the
    // recovery, of no use to lwIP - freed here
    if (length >= 6 && buffer[0] == 0x01 && buffer[1] == 0x80 && buffer[2] == 0xC2 && buffer[3] == 0 && buffer[4] == 0)
    {
        ethRxCtl++;
        free(buffer);
        return ESP_OK;
    }
    return esp_netif_receive((esp_netif_t *)priv, buffer, length, nullptr);
}

// The MAC takes three link-local group addresses through its address filter
// (no all-multicast receive): a spanning-tree port that does not forward
// yet sends BPDUs, an 802.1X port EAPOL, most switches LLDP. The filter
// registers keep them across a driver stop / start; added once
static int addControlFilters()
{
    static const uint8_t addrs[3][6] = {{0x01, 0x80, 0xC2, 0, 0, 0x00},
                                        {0x01, 0x80, 0xC2, 0, 0, 0x03},
                                        {0x01, 0x80, 0xC2, 0, 0, 0x0E}};
    int added = 0;
    for (const auto &a : addrs)
    {
        added += esp_eth_ioctl(phyEth, ETH_CMD_ADD_MAC_FILTER, (void *)a) == ESP_OK;
    }
    return added;
}

static void ethFixLoop(void *arg)
{
    Logger *log = (Logger *)arg;
    for (;;)
    {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        phyBusy = true;
        if (phyTimer)
        {
            esp_timer_stop(phyTimer);
        }
        const esp_err_t stop = esp_eth_stop(phyEth);
        vTaskDelay(pdMS_TO_TICKS(50)); // a link check already running finishes
        uint16_t r[9];
        phyReadAll(r, true);
        if (ethFixLogRegs)
        {
            char regs[96];
            snprintf(regs, sizeof(regs),
                     "BMCR %04x BMSR %04x ANAR %04x ANLPAR %04x ANER %04x 11 %04x 12 %04x 1B %04x 1F %04x", r[0], r[1],
                     r[2], r[3], r[4], r[5], r[6], r[7], r[8]);
            log->warning(String("Ethernet recovery: PHY before the reset ") + regs);
        }
        portENTER_CRITICAL(&phyMux);
        memcpy(phyRegs, r, sizeof(r));
        portEXIT_CRITICAL(&phyMux);
        // nRST at least 100 us low (LAN8720A), then time for its internal
        // reset before MDIO. GPIO12 is a boot strap only while the chip resets
        gpio_set_direction((gpio_num_t)ETH_NRST_PIN, GPIO_MODE_OUTPUT);
        gpio_set_level((gpio_num_t)ETH_NRST_PIN, 0);
        esp_rom_delay_us(200);
        gpio_set_level((gpio_num_t)ETH_NRST_PIN, 1);
        vTaskDelay(pdMS_TO_TICKS(100));
#if defined(SMSGW_BENCH_TESTS)
        const uint8_t inject = ethFixInject.exchange(0);
#else
        constexpr uint8_t inject = 0;
#endif
        esp_err_t start = esp_eth_start(phyEth);
        if (inject)
        {
            start = esp_eth_start(phyEth); // bench: started already -> a real error (and the IDF's error log)
        }
        if (start != ESP_OK)
        {
            // stop (the state machine back to stopped) and start once more
            vTaskDelay(pdMS_TO_TICKS(200));
            esp_eth_stop(phyEth);
            vTaskDelay(pdMS_TO_TICKS(50));
            start = esp_eth_start(phyEth);
            if (inject == 2)
            {
                start = esp_eth_start(phyEth);
            }
            if (start != ESP_OK)
            {
                // both failed: leave the driver stopped (no "started without
                // the link timer"); the link stays down and the policy's next
                // reset (Down, inside the streak) tries again
                esp_eth_stop(phyEth);
            }
        }
        phyBusy = false;
        if (start == ESP_OK)
        {
            ethFixDone++;
        }
        else
        {
            ethFixFailed++;
            log->error("Ethernet recovery: driver stop " + String((int)stop) + ", start " + String((int)start) +
                       " - the next attempt follows the backoff");
        }
        phyRequest(PHY_OP_DUMP);
        ethFixRunning = false;
    }
}

struct ArpProbe
{
    esp_netif_t *nif;
    uint32_t gw;
    bool resolved;
};

// tcpip thread (esp_netif_tcpip_exec): is the gateway in the ARP table? If
// not, ask for it (the answer is seen at the next probe)
static esp_err_t arpProbe(void *ctx)
{
    ArpProbe *p = (ArpProbe *)ctx;
    struct netif *n = (struct netif *)esp_netif_get_netif_impl(p->nif);
    if (!n)
    {
        return ESP_FAIL;
    }
    ip4_addr_t gw;
    gw.addr = p->gw;
    struct eth_addr *mac = nullptr;
    const ip4_addr_t *ip = nullptr;
    p->resolved = etharp_find_addr(n, &gw, &mac, &ip) >= 0;
    etharp_request(n, &gw); // refreshes the entry (or asks for the first time)
    return ESP_OK;
}

volatile bool Uplink::timeSyncedFlag = false;
volatile uint32_t Uplink::lastTimeSync = 0;
volatile uint32_t Uplink::networkTimeAt = 0;

Uplink::Uplink(ConfigManager &cfg, Logger &log) : config(cfg), logger(log)
{
    // Station MAC from eFuse (valid before the WiFi driver starts)
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    char name[32];
    snprintf(name, sizeof(name), AP_NAME_PREFIX "%02X%02X%02X", mac[3], mac[4], mac[5]);
    apName = name;
}

bool Uplink::wifiDriverRunning() const
{
    wifi_mode_t mode;
    return esp_wifi_get_mode(&mode) == ESP_OK;
}

// Stop and deinitialise the WiFi driver. Arduino deinitialises only a
// started driver: one left initialised by a failed esp_wifi_start() is
// started first (station mode: it sends nothing until a connect)
bool Uplink::stopDriver()
{
    if (!wifiDriverRunning())
    {
        return true;
    }
    if (WiFi.getMode() == WIFI_OFF && !WiFi.mode(WIFI_STA))
    {
        return false;
    }
    return WiFi.mode(WIFI_OFF) && !wifiDriverRunning();
}

void Uplink::begin()
{
    // Credentials live in our own settings: the WiFi library must not write
    // them to NVS on every mode change (a flash write outside the permit)
    WiFi.persistent(false);
    sntp_set_time_sync_notification_cb(onTimeSync);

    const ConfigCodec::Settings s = config.settings();
    stationOn = UplinkPolicy::stationWanted(s.wifiEnabled, s.wifiSsid[0] != '\0');
    recoveryOn = s.recoveryAp;
    ssid = s.wifiSsid;
    password = s.wifiPassword;

    Network.onEvent([this](arduino_event_id_t event, arduino_event_info_t)
                    {
        switch (event)
        {
        case ARDUINO_EVENT_WIFI_STA_GOT_IP:
            onGotIp(Type::WiFi, WiFi.STA);
            break;
        case ARDUINO_EVENT_ETH_GOT_IP:
            onGotIp(Type::Ethernet, ETH);
            break;
        default:
            break;
        } });

    startEthernet();

    if (stationOn)
    {
        logger.info("WiFi station enabled - connecting to \"" + ssid + "\"");
        WiFi.mode(WIFI_STA);
        WiFi.begin(ssid.c_str(), password.c_str());
        lastWifiAttempt = millis();
    }
    else
    {
        logger.info("WiFi station off");
    }
    localChangedAt = millis();
    selectActive();
}

extern uint32_t gwLoopStep; // src/main.cpp (a breadcrumb for a task watchdog reset)

void Uplink::process()
{
    const uint32_t now = millis();
    gwLoopStep = 11;
    processEthernet(now);
    gwLoopStep = 12;
    processStation(now);

    gwLoopStep = 13;
    const bool wasOnline = isOnline();
    selectActive();
    gwLoopStep = 14;
    if (dnsDirty)
    {
        applyDns(false);
        applyDefaultRoute();
    }
    else if (now - lastDnsCheck >= DNS_CHECK_INTERVAL)
    {
        lastDnsCheck = now;
        applyDns(true);
        applyDefaultRoute();
    }
    gwLoopStep = 15;
    if (!wasOnline && isOnline())
    {
        startTimeSync();
    }

    gwLoopStep = 16;
    processAp(now);
    gwLoopStep = 17;

    if (timeSyncedFlag && !timeSyncLogged)
    {
        timeSyncLogged = true;
        logger.setTimeInitialized(true);
        logger.info("NTP time synchronized");
    }
    if (timeSyncLogged && isTimeStale() != staleLogged)
    {
        staleLogged = !staleLogged;
        if (staleLogged)
        {
            logger.warning("No successful NTP sync for " + String(TIME_STALE_AFTER_S / 3600) + " h");
        }
    }
}

void Uplink::startEthernet()
{
    // The RMII reference clock comes from an external oscillator on GPIO0,
    // gated by ETH_OSC_EN_PIN (pulled down, so GPIO0 is free for boot strapping)
    pinMode(ETH_OSC_EN_PIN, OUTPUT);
    digitalWrite(ETH_OSC_EN_PIN, HIGH);
    delay(10);

    // EMAC receive task: at most 1.1 kB of the default 4 kB stack used
    ETH.setTaskStackSize(3072);
    if (!ETH.begin(ETH_PHY_LAN8720, ETH_PHY_ADDRESS, ETH_MDC_PIN, ETH_MDIO_PIN, ETH_NRST_PIN, ETH_CLOCK_GPIO0_IN))
    {
        logger.error("Failed to start Ethernet");
        digitalWrite(ETH_OSC_EN_PIN, LOW);
        return;
    }
    ETH.setRoutePrio(ETH_ROUTE_PRIO);
    ethernetStarted = true;
    phyEth = ETH.handle();
    const esp_timer_create_args_t args = {phyTimerCb, nullptr, ESP_TIMER_TASK, "phy", false};
    if (esp_timer_create(&args, &phyTimer) != ESP_OK)
    {
        phyTimer = nullptr;
        logger.error("Ethernet: no PHY timer (no register readings)");
    }
    esp_eth_ioctl(phyEth, ETH_CMD_G_MAC_ADDR, ethOwnMac);
    if (esp_eth_update_input_path_info(phyEth, ethInput, ETH.netif()) != ESP_OK)
    {
        logger.error("Ethernet: receive counter not installed");
    }
    const int filters = addControlFilters();
    if (filters != 3)
    {
        logger.warning("Ethernet: " + String(filters) + " of 3 control-frame filters (STP / EAPOL / LLDP) added");
    }
    // The PHY reset task (measured in /diag/heap stackFree "ethfix": 2,052 B
    // used over all forced failure paths with a 4 kB stack)
    ethFixTask = xTaskCreateStaticPinnedToCore(ethFixLoop, "ethfix", ETHFIX_STACK, &logger, 2, ethFixStack,
                                               &ethFixTcb, 0);
    if (!ethFixTask)
    {
        logger.error("Ethernet: no recovery task (no PHY resets)");
    }

    const ConfigCodec::Settings s = config.settings();
    ethStatic = s.ethStatic;
    if (s.ethStatic)
    {
        IPAddress ip, mask, gateway, dns1, dns2;
        ip.fromString(s.ethIp);
        mask.fromString(s.ethMask);
        gateway.fromString(s.ethGateway);
        if (!dns1.fromString(s.ethDns1))
        {
            dns1 = gateway;
        }
        dns2.fromString(s.ethDns2);
        if (ETH.config(ip, gateway, mask, dns1, dns2))
        {
            logger.info("Ethernet static address " + ip.toString() + ", gateway " + gateway.toString() + ", DNS " +
                        dns1.toString());
        }
        else
        {
            logger.error("Ethernet static address configuration failed, using DHCP");
        }
    }
    logger.info(String("Ethernet started (") + (s.ethStatic ? "static" : "DHCP") + "), waiting for link");
}

void Uplink::probeGateway()
{
    const IPAddress gw = ETH.gatewayIP();
    esp_netif_t *nif = ETH.netif();
    if (!nif || (uint32_t)gw == 0 || !ethernetHasIP())
    {
        ethGatewayResolved = false;
        return;
    }
    ArpProbe p = {nif, (uint32_t)gw, false};
    if (esp_netif_tcpip_exec(arpProbe, &p) == ESP_OK)
    {
        ethGatewayResolved = p.resolved;
    }
}

void Uplink::recoverEthernet()
{
    if (!ethFixTask)
    {
        return;
    }
    // Compact once the backoff is long: the decision line once per hour (every
    // 6th reset at the 10 min cap); the link lines are always logged
    // (LinkLog); the counters are in /diag/heap
    bool idle = false;
    if (!ethFixRunning.compare_exchange_strong(idle, true))
    {
        return; // a reset runs already (the policy does not ask then; a bench reset may)
    }
    const uint32_t n = ethRecovery.phyResets(), streak = ethRecovery.streak();
    const bool full = streak <= EthRecovery::FAST_TRIES || n % 6 == 0;
    ethFixLogRegs = streak == 1 || n % 6 == 0; // the registers: the first of a streak, then hourly
    if (full)
    {
        const uint32_t age = phyReadAt ? (millis() - phyReadAt) / 1000 : 0;
        logger.warning(String("Ethernet recovery: ") + EthRecovery::Policy::reasonName(ethRecovery.lastReason()) +
                       " - resetting the PHY (reset " + String((unsigned long)n) + ", streak " +
                       String((unsigned long)streak) + (streak > EthRecovery::FAST_TRIES ? ", decisions logged hourly" : "") +
                       ", last register reading " + String((unsigned long)age) + " s ago)");
    }
    xTaskNotifyGive(ethFixTask);
}

#if defined(SMSGW_BENCH_TESTS)
void Uplink::benchResetEthernet(uint8_t inject)
{
    bool idle = false;
    if (ethFixTask && ethFixRunning.compare_exchange_strong(idle, true))
    {
        ethFixInject = inject;
        logger.warning("BENCH: Ethernet PHY reset" + String(inject ? " with a forced start failure" : ""));
        ethFixLogRegs = true;
        xTaskNotifyGive(ethFixTask);
    }
}
#endif

Uplink::EthDiag Uplink::ethDiag() const
{
    EthDiag d;
    d.state = ethState;
    d.phyResets = ethResetsAsked;
    d.resetsDone = ethFixDone;
    d.resetsFailed = ethFixFailed;
    d.linkLosses = ethLinkLosses;
    d.rxFrames = ethRxFrames;
    d.rxOwn = ethRxOwn;
    d.rxCtl = ethRxCtl;
    d.gatewayResolved = ethGatewayResolved;
    portENTER_CRITICAL(&phyMux);
    memcpy(d.phy, phyRegs, sizeof(d.phy));
    portEXIT_CRITICAL(&phyMux);
    const uint32_t at = phyReadAt;
    d.phyAgeMs = at ? millis() - at : 0;
    d.fixStackFree = ethFixTask ? uxTaskGetStackHighWaterMark(ethFixTask) : 0;
    return d;
}

void Uplink::processEthernet(uint32_t now)
{
    if (!ethernetStarted)
    {
        return;
    }
    const bool link = ETH.linkUp();
    // Every link transition is logged; only a flapping link is summed up
    // once a minute (Network/LinkLog.h). The summary covers the transitions
    // counted before this pass: its state is the one after the last of them
    const LinkLog::Summary sum = linkLog.poll(now);
    if (sum.count)
    {
        logger.warning("Ethernet link flapping: " + String((unsigned long)sum.count) +
                       (sum.count == 1 ? " transition" : " transitions") + " not logged one by one in the last " +
                       String((unsigned long)(sum.spanMs / 1000)) + " s, link " + (linkWasUp ? "up" : "down") +
                       " after the last");
    }
    if (link != linkWasUp)
    {
        linkWasUp = link;
        const bool own = linkLog.transition(now);
        if (link)
        {
            if (own)
            {
                logger.info("Ethernet link up (" + String(ETH.linkSpeed()) + " Mb/s " +
                            (ETH.fullDuplex() ? "FD" : "HD") + ")");
            }
        }
        else
        {
            ethLinkLosses++;
            if (own)
            {
                logger.warning("Ethernet link down");
            }
        }
        phyRequest(PHY_OP_DUMP);
    }
    const bool ip = ethernetHasIP();
    if (ip != ethHadIp)
    {
        ethHadIp = ip;
        if (ip)
        {
            logger.info("Ethernet IP " + ETH.localIP().toString() + ", gateway " + ETH.gatewayIP().toString());
        }
        lastArpProbe = now - ARP_PROBE_MS; // probe at once
    }
    if (now - lastPhyPoll >= PHY_POLL_MS)
    {
        lastPhyPoll = now;
        phyRequest(PHY_OP_DUMP);
    }
    // The gateway's ARP only with a static address (the rule applies only
    // there); the probe is also the traffic that shows a live quiet link
    if (ethStatic && now - lastArpProbe >= ARP_PROBE_MS)
    {
        lastArpProbe = now;
        gwLoopStep = 170;
        probeGateway();
    }
    EthRecovery::Input in;
    in.link = link;
    in.hasIp = ip;
    in.staticIp = ethStatic;
    in.gatewayResolved = ethGatewayResolved;
    in.rxFrames = ethRxFrames;
    in.rxOwn = ethRxOwn;
    in.resetRunning = ethFixRunning;
    const EthRecovery::Action a = ethRecovery.step(in, now);
    ethState = EthRecovery::Policy::reasonName(ethRecovery.reason());
    if (a != EthRecovery::Action::None)
    {
        ethResetsAsked = ethRecovery.phyResets();
        recoverEthernet();
    }
}

void Uplink::processStation(uint32_t now)
{
    if (!stationOn)
    {
        return;
    }
    const bool connected = WiFi.STA.hasIP();
    if (connected != stationWasConnected)
    {
        stationWasConnected = connected;
        if (connected)
        {
            logger.info("WiFi connected, IP " + WiFi.STA.localIP().toString());
        }
        else
        {
            logger.warning("WiFi disconnected");
        }
    }
    if (!connected && now - lastWifiAttempt > WIFI_RECONNECT_INTERVAL)
    {
        lastWifiAttempt = now;
        logger.info("WiFi: reconnecting");
        WiFi.begin(ssid.c_str(), password.c_str());
    }
}

void Uplink::processAp(uint32_t now)
{
    // Local access: an Ethernet link or a connected station
    const bool local = ethernetLinkUp() || stationHasIP();
    if (local != localWasUp)
    {
        localWasUp = local;
        localChangedAt = now;
    }
    // Clients of the running AP: polled at most once a second (a driver call)
    if (apRunning == UplinkPolicy::Ap::Off)
    {
        apClients = 0;
    }
    else if (now - lastClientPoll >= 1000)
    {
        lastClientPoll = now;
        gwLoopStep = 161;
        apClients = WiFi.softAPgetStationNum();
        gwLoopStep = 162;
        if (apClients > apClientsMax)
        {
            apClientsMax = apClients;
        }
        // The radio runs: esp_random() is a true RNG now - mixed into the
        // secrets generator once a minute
        if (now - lastEntropyMix >= 60000)
        {
            lastEntropyMix = now;
            SecureRandom::mixHardware();
        }
    }
    gwLoopStep = 163;
    UplinkPolicy::ApInput in;
    in.hasPassword = config.hasAdminPassword();
    in.recoveryEnabled = recoveryOn;
    in.passphraseStored = config.hasApPassphrase();
    in.localAccess = local;
    in.running = apRunning;
    in.now = now;
    in.uptimeMs = (uint64_t)(esp_timer_get_time() / 1000);
    in.localChangedAt = localChangedAt;
    in.restoreDelay = AP_RESTORE_DELAY;
    in.stopDelay = AP_STOP_DELAY;
    in.recoveryWindow = AP_RECOVERY_WINDOW;
    in.recoveryCap = AP_RECOVERY_CAP;
    in.apClients = apClients;
    apClientsNow = apClients;
    const UplinkPolicy::Ap want = UplinkPolicy::apWanted(in);
    gwLoopStep = 164;

    if (apRunning != UplinkPolicy::Ap::Off && want != apRunning)
    {
        logger.info(apRunning == UplinkPolicy::Ap::Recovery ? "Recovery access point stopped"
                                                            : "Local network access - setup access point stopped");
        stopAp();
    }
    if (want != UplinkPolicy::Ap::Off && apRunning == UplinkPolicy::Ap::Off &&
        (apFailures == 0 || now - lastApAttempt >= AP_RETRY_INTERVAL))
    {
        lastApAttempt = now;
        startAp(want);
    }
    if (want == UplinkPolicy::Ap::Off)
    {
        apFailures = 0;
    }
    if (!UplinkPolicy::driverWanted(stationOn, want) && apRunning == UplinkPolicy::Ap::Off && wifiDriverRunning())
    {
        if (stopDriver())
        {
            logger.info("WiFi driver stopped");
        }
    }

    const bool wantCaptive = apActive.load();
    if (wantCaptive != captive.load())
    {
        captive = wantCaptive;
        if (captiveCallback)
        {
            captiveCallback(wantCaptive);
        }
    }
}

void Uplink::startAp(UplinkPolicy::Ap mode)
{
    // The text only here, when the AP starts
    const String passphrase = mode == UplinkPolicy::Ap::Recovery ? config.apPassphrase() : String();
    const wifi_mode_t m = stationOn ? WIFI_AP_STA : WIFI_AP;
    if (WiFi.getMode() != m)
    {
        WiFi.mode(m);
    }
    // Recovery: WPA2 with the random passphrase; setup: open. Channel 6, at
    // most 4 clients, the unusual subnet of config.h
    const IPAddress ip(AP_IP_A, AP_IP_B, AP_IP_C, AP_IP_D);
    const bool ok = WiFi.getMode() != WIFI_OFF && WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0)) &&
                    WiFi.softAP(apName.c_str(), mode == UplinkPolicy::Ap::Recovery ? passphrase.c_str() : nullptr, 6,
                                0, 4);
    if (ok)
    {
        apFailures = 0;
        apIp = (uint32_t)WiFi.softAPIP();
        apRunning = mode;
        apActive = true;
        HeapGuard::extraReserve() = HeapGuard::AP_RESERVE; // stricter admissions while it runs
        if (mode == UplinkPolicy::Ap::Recovery)
        {
            logger.info("Recovery access point " + apName + " (WPA2, passphrase on the System page) for " +
                        String(AP_RECOVERY_WINDOW / 60000) + " min after boot (longer while a client is connected, at most " +
                        String(AP_RECOVERY_CAP / 60000) + " min), IP " + ip.toString());
        }
        else
        {
            logger.warning("No admin password and no local network - open setup access point " + apName +
                           " started, IP " + ip.toString());
        }
        return;
    }
    const uint32_t n = ++apFailures;
    if (n <= 3 || (n & (n - 1)) == 0)
    {
        logger.error("Failed to start the access point (8-bit heap " +
                     String((unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT)) + " B free, attempt " + String(n) +
                     ")");
    }
}

// Web handlers (another task) read apActive and the AP address: both are
// cleared before the driver tears the AP down
void Uplink::stopAp()
{
    apActive = false;
    HeapGuard::extraReserve() = 0;
    apIp = 0;
    apRunning = UplinkPolicy::Ap::Off;
    WiFi.softAPdisconnect(true);
}

void Uplink::selectActive()
{
    Type next = Type::None;
    if (ethernetHasIP())
    {
        next = Type::Ethernet;
    }
    else if (stationHasIP())
    {
        next = Type::WiFi;
    }
    if (next != active)
    {
        active = next;
        dnsDirty = true;
        if (active != Type::None)
        {
            logger.info(String("Uplink: ") + getActiveName() + ", IP " + getLocalIP().toString());
        }
        else
        {
            logger.warning("Uplink: offline");
        }
    }
}

// Event task: the global DNS list now holds this interface's servers
void Uplink::onGotIp(Type type, NetworkInterface &ifc)
{
    IPAddress main = ifc.dnsIP(0);
    IPAddress backup = ifc.dnsIP(1);
    portENTER_CRITICAL(&dnsMux);
    dnsServers[(size_t)type][0] = main;
    dnsServers[(size_t)type][1] = backup;
    portEXIT_CRITICAL(&dnsMux);
    dnsDirty = true;
}

void Uplink::applyDns(bool onlyIfCleared)
{
    if (!onlyIfCleared)
    {
        dnsDirty = false;
    }
    NetworkInterface *ifc = interfaceFor(active);
    if (!ifc || (onlyIfCleared && ifc->dnsIP(0) != IPAddress()))
    {
        return;
    }
    portENTER_CRITICAL(&dnsMux);
    IPAddress main = dnsServers[(size_t)active][0];
    IPAddress backup = dnsServers[(size_t)active][1];
    portEXIT_CRITICAL(&dnsMux);
    if (main == IPAddress() || ifc->dnsIP(0) == main)
    {
        return;
    }
    ifc->dnsIP(0, main);
    if (backup != IPAddress())
    {
        ifc->dnsIP(1, backup);
    }
    logger.info(String("DNS: ") + main.toString() + " (" + getActiveName() + ")");
}

// An Ethernet netif without a cable stays "up" for ESP-IDF's route choice:
// the default route is set explicitly to the active interface
void Uplink::applyDefaultRoute()
{
    NetworkInterface *ifc = interfaceFor(active);
    if (ifc && !ifc->isDefault() && ifc->setDefault())
    {
        logger.info(String("Default route: ") + getActiveName());
    }
}

NetworkInterface *Uplink::interfaceFor(Type type) const
{
    switch (type)
    {
    case Type::Ethernet:
        return &ETH;
    case Type::WiFi:
        return &WiFi.STA;
    default:
        return nullptr;
    }
}

bool Uplink::ethernetLinkUp() const
{
    return ethernetStarted && ETH.linkUp();
}

bool Uplink::ethernetHasIP() const
{
    // hasIP() stays true without a link for a static address
    return ethernetStarted && ETH.linkUp() && ETH.hasIP();
}

IPAddress Uplink::getEthernetIP() const
{
    return ethernetHasIP() ? ETH.localIP() : IPAddress();
}

IPAddress Uplink::getEthernetGateway() const
{
    return ethernetHasIP() ? ETH.gatewayIP() : IPAddress();
}

int Uplink::ethernetSpeed() const
{
    return ethernetLinkUp() ? (int)ETH.linkSpeed() : 0;
}

bool Uplink::stationHasIP() const
{
    return stationOn && WiFi.STA.hasIP();
}

IPAddress Uplink::getStationIP() const
{
    return stationHasIP() ? WiFi.STA.localIP() : IPAddress();
}

const char *Uplink::getActiveName() const
{
    switch (active)
    {
    case Type::Ethernet:
        return "Ethernet";
    case Type::WiFi:
        return "WiFi";
    default:
        return "none";
    }
}

IPAddress Uplink::getLocalIP() const
{
    switch (active)
    {
    case Type::Ethernet:
        return getEthernetIP();
    case Type::WiFi:
        return getStationIP();
    default:
        return IPAddress();
    }
}

void Uplink::startTimeSync()
{
    // Accept an NTP server announced by DHCP in the first slot
    esp_sntp_servermode_dhcp(true);
    const String tz = config.posixTimezone();
    configTzTime(tz.c_str(), NTP_SERVER_1, NTP_SERVER_2, NTP_SERVER_3);
}

// SNTP task
void Uplink::onTimeSync(struct timeval *tv)
{
    lastTimeSync = (uint32_t)(tv ? tv->tv_sec : time(nullptr));
    timeSyncedFlag = true;
}

void Uplink::noteNetworkTime()
{
    networkTimeAt = (uint32_t)time(nullptr);
}

bool Uplink::isTimeValid() const
{
    return time(nullptr) > 1700000000; // after 2023-11
}

bool Uplink::isTimeStale() const
{
    return lastTimeSync == 0 || time(nullptr) - (time_t)lastTimeSync > TIME_STALE_AFTER_S;
}

String Uplink::getTimeStatus() const
{
    if (!isTimeValid())
    {
        return "not synchronized";
    }
    struct tm now;
    time_t t = time(nullptr);
    localtime_r(&t, &now);
    char text[64];
    size_t n = strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &now);
    if (lastTimeSync == 0)
    {
        // Set from the mobile network time (Modem/ModemTask.h), no NTP yet
        const long netAge = networkTimeAt ? (long)(t - (time_t)networkTimeAt) : 0;
        snprintf(text + n, sizeof(text) - n, " (from the mobile network %ld min ago, no NTP yet)", netAge / 60);
        return String(text);
    }
    long age = (long)(t - (time_t)lastTimeSync);
    snprintf(text + n, sizeof(text) - n, age < 7200 ? " (synced %ld min ago)" : " (synced %ld h ago)",
             age < 7200 ? age / 60 : age / 3600);
    return String(text);
}
